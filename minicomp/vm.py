"""
vm.py - Phase 6: the virtual machine that executes the bytecode.

It is a classic stack machine: an operand stack for values, and a call
stack of Frames (one per active function call).

Safety limits (important for a security-minded compiler):
  * max_steps      - stops infinite loops instead of hanging forever
  * max_call_depth - stops runaway recursion (stack exhaustion)
  * 64-bit ints    - integer overflow is reported, not silently grown
  * max string len - stops memory blow-up via repeated concatenation
  * array bounds   - every a[i] is checked (no out-of-bounds read/write,
                     CWE-125 / CWE-787)
  * shift amounts  - shifting by >= the bit width is an error, not undefined
                     behaviour as in C (CWE-1335)
  * unsigned types wrap around on purpose (mod 2**bits), like C and Rust
  * contracts    - requires / ensures / assert compile to CHECK, which stops
                     the program if the condition is false (a failed
                     'requires' also names the caller's line)
  * output goes through a write callback, never to a shell or file directly
The VM only understands our own opcodes, so a Torjane program can never
run Python code, open files, or reach the network.
"""

import math
import sys
from typing import Callable, List

from . import codegen as op
from .codegen import CompiledProgram, CodeObject
from .errors import MiniRuntimeError, SourceLocation
from .mtypes import BIG_BITS, BIG_LIMIT, TYPE_NAMES, bits, wrap
from .optimizer import INT_MAX, INT_MIN, int_div, int_mod, rotate

MAX_STRING_RUNTIME = 1_000_000


class Frame:
    """State of one function call."""
    __slots__ = ("code", "ip", "slots")

    def __init__(self, code: CodeObject, args: List[object]):
        self.code = code
        self.ip = 0
        self.slots = args + [None] * (code.num_slots - len(args))


_BIG_BUILTINS = ("powmod", "invmod", "gcd", "isqrt", "bitlen")


def _big_builtin(name: str, args: list) -> int:
    """Number theory for 'big' integers; bad inputs raise ValueError (-> runtime error)."""
    if name == "powmod":
        b, e, m = args
        if e < 0:
            raise ValueError("powmod: the exponent must not be negative (use invmod)")
        if m <= 0:
            raise ValueError("powmod: the modulus must be positive")
        return pow(b, e, m)
    if name == "invmod":
        a, m = args
        if m <= 0:
            raise ValueError("invmod: the modulus must be positive")
        if math.gcd(a, m) != 1:
            raise ValueError(f"invmod: {a} has no inverse mod {m} (they share a factor)")
        return pow(a, -1, m)
    if name == "gcd":
        return math.gcd(*args)
    if name == "isqrt":
        if args[0] < 0:
            raise ValueError("isqrt of a negative number")
        return math.isqrt(args[0])
    return args[0].bit_length()                 # bitlen


def _ct_builtin(name: str, args: list):
    """The constant-time helpers.  In the VM each one is ONE instruction, so
    the timing test (which counts instructions) sees no difference between
    inputs; the C backend uses branch-free code (c_backend.py)."""
    if name == "ct_equal":
        a, b = args
        diff = 0
        for x, y in zip(a, b):          # always every element, no early exit
            diff |= int(x) ^ int(y)
        return diff == 0
    if name == "ct_select":
        c, a, b = args
        return a if c else b
    table, i = args                     # ct_lookup (index already checked)
    value = table[0]
    for k, v in enumerate(table):
        if k == i:
            value = v
    return value


def _fmt(value) -> str:
    """Format values the Torjane way (true/false, not True/False)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[" + ", ".join(_fmt(v) for v in value) + "]"
    return str(value)


def hex_text(value: int, type_name: str) -> str:
    """hex(): zero-padded to the type's width; 'int' shows its 64-bit pattern.
    A 'big' is shown with as many digits as it needs (and a '-' if negative)."""
    if type_name == "big":
        return format(value, "x")
    width = bits(type_name) // 4
    return format(wrap(value, "u64") if type_name == "int" else value, f"0{width}x")


# Bit masks indexed by type code, so the hot loop avoids a function call.
_MASKS = {code: (1 << bits(name)) - 1 for code, name in TYPE_NAMES.items()
          if name in ("u8", "u32", "u64")}
_INT_CODE = 1
_BIG_CODE = 7


class VM:
    def __init__(self, program: CompiledProgram,
                 write: Callable[[str], None] = None,
                 max_steps: int = 10_000_000,
                 max_call_depth: int = 1_000,
                 profiler=None):
        self.program = program
        # Optional observer for risk.py: gets record(function, index, length)
        # for every array access.  None (the default) costs one check per access.
        self.profiler = profiler
        self.failed_in = None      # name of the function a runtime error happened in
        self.write = write or (lambda s: sys.stdout.write(s + "\n"))
        self.max_steps = max_steps
        self.max_call_depth = max_call_depth
        self.steps = 0
        self.last_value = None

    def run(self) -> None:
        try:
            self._run()
        except MiniRuntimeError:
            raise
        except (TypeError, IndexError, KeyError, ValueError, AttributeError) as exc:
            # The compiler never produces code that gets here, and the .mbc
            # verifier checks stack depth, but not value *types*.  A crafted
            # file could still, say, add a string to an int.  Report that as
            # a clean runtime error instead of a Python crash (fail safe).
            raise MiniRuntimeError(f"corrupt bytecode ({type(exc).__name__})") from None

    def _run(self) -> None:
        stack: List[object] = []
        frames: List[Frame] = [Frame(self.program.main, [])]
        functions = self.program.functions

        # Local variable aliases make the hot loop faster in CPython.
        frame = frames[-1]
        code, consts, slots = frame.code.code, frame.code.constants, frame.slots
        push, pop = stack.append, stack.pop
        steps, max_steps = 0, self.max_steps

        def fail(message: str, line: int):
            self.steps = steps
            self.failed_in = frame.code.name     # 'frame' is the current call
            if getattr(frame.code, "library", ""):
                # Inside library code (`use ...`) its line numbers mean nothing
                # in the user's file: report the user's line that called it.
                for caller in reversed(frames[:-1]):
                    if not getattr(caller.code, "library", ""):
                        line = caller.code.code[caller.ip - 1][2]
                        break
                # (The C backend does the same, so 'bench' compares equal.)
            raise MiniRuntimeError(message, SourceLocation(line, 0) if line else None)

        def check_int(value: int, line: int) -> int:
            if value < INT_MIN or value > INT_MAX:
                fail("integer overflow (result does not fit in 64 bits)", line)
            return value

        def check_big(value: int, line: int) -> int:
            if not -BIG_LIMIT < value < BIG_LIMIT:
                fail(f"big integer too large (more than {BIG_BITS} bits)", line)
            return value

        def check_shift(amount: int, type_code: int, line: int) -> None:
            width = bits(TYPE_NAMES[type_code])
            if not 0 <= amount < width:
                fail(f"shift amount {amount} is out of range for "
                     f"{TYPE_NAMES[type_code]} (must be 0..{width - 1})", line)

        prof = self.profiler

        def check_index(array: list, i: int, line: int) -> None:
            if prof is not None:
                prof.record(frame.code.name, i, len(array))
            if not 0 <= i < len(array):
                fail(f"array index {i} is out of bounds for length {len(array)}", line)

        while True:
            opcode, arg, line = code[frame.ip]
            frame.ip += 1
            steps += 1
            if steps > max_steps:
                fail(f"step limit of {max_steps:,} exceeded (possible infinite loop)", line)

            if opcode == op.CONST:
                push(consts[arg])
            elif opcode == op.LOAD:
                push(slots[arg])
            elif opcode == op.STORE:
                slots[arg] = pop()
            elif opcode == op.POP:
                pop()
            elif opcode == op.ADD:
                b = pop(); push(check_int(pop() + b, line))
            elif opcode == op.SUB:
                b = pop(); push(check_int(pop() - b, line))
            elif opcode == op.MUL:
                b = pop(); push(check_int(pop() * b, line))
            elif opcode in (op.DIV, op.MOD):
                b, a = pop(), pop()
                if b == 0:
                    fail("division by zero" if opcode == op.DIV else "modulo by zero", line)
                push(check_int(int_div(a, b) if opcode == op.DIV else int_mod(a, b), line))
            elif opcode == op.NEG:
                push(check_int(-pop(), line))
            elif opcode == op.NOT:
                push(not pop())
            elif opcode == op.CONCAT:
                b = pop(); a = pop()
                if len(a) + len(b) > MAX_STRING_RUNTIME:
                    fail("string too long", line)
                push(a + b)
            elif opcode == op.EQ:
                b = pop(); push(pop() == b)
            elif opcode == op.NE:
                b = pop(); push(pop() != b)
            elif opcode == op.LT:
                b = pop(); push(pop() < b)
            elif opcode == op.LE:
                b = pop(); push(pop() <= b)
            elif opcode == op.GT:
                b = pop(); push(pop() > b)
            elif opcode == op.GE:
                b = pop(); push(pop() >= b)
            elif opcode == op.JUMP:
                frame.ip = arg
            elif opcode == op.JUMP_IF_FALSE:
                if not pop():
                    frame.ip = arg
            elif opcode == op.JUMP_IF_FALSE_OR_POP:      # used by 'and'
                if not stack[-1]:
                    frame.ip = arg
                else:
                    pop()
            elif opcode == op.JUMP_IF_TRUE_OR_POP:       # used by 'or'
                if stack[-1]:
                    frame.ip = arg
                else:
                    pop()
            elif opcode == op.PRINT:
                self.write(_fmt(pop()))
            elif opcode == op.CALL:
                callee = functions[arg]
                if len(frames) >= self.max_call_depth:
                    fail(f"maximum call depth of {self.max_call_depth} exceeded "
                         f"(runaway recursion in '{callee.name}'?)", line)
                n = callee.num_params
                args = stack[len(stack) - n:] if n else []
                del stack[len(stack) - n:]
                frame = Frame(callee, args)
                frames.append(frame)
                code, consts, slots = callee.code, callee.constants, frame.slots
            elif opcode in (op.RETURN, op.RETURN_NONE):
                result = pop() if opcode == op.RETURN else None
                frames.pop()
                frame = frames[-1]
                code, consts, slots = frame.code.code, frame.code.constants, frame.slots
                if opcode == op.RETURN:
                    push(result)
            elif opcode == op.CALL_BUILTIN:
                name, argc = arg
                if name in ("len", "str"):
                    value = pop()
                    push(len(value) if name == "len" else _fmt(value))
                elif name == "ascii":
                    code_point = pop()
                    push(chr(code_point) if 32 <= code_point <= 126 else ".")
                elif name in _BIG_BUILTINS:
                    args = stack[len(stack) - argc:]
                    del stack[len(stack) - argc:]
                    try:
                        push(check_big(_big_builtin(name, args), line))
                    except ValueError as exc:
                        fail(str(exc), line)
                else:
                    args = stack[len(stack) - argc:]
                    del stack[len(stack) - argc:]
                    if name == "ct_lookup":
                        check_index(args[0], args[1], line)
                    push(_ct_builtin(name, args))
            # ---- M1: unsigned arithmetic (wraps), bit operations, casts ----
            elif opcode == op.ADD_U:
                b = pop(); r = pop() + b
                push(r & _MASKS[arg] if arg != _BIG_CODE else check_big(r, line))
            elif opcode == op.SUB_U:
                b = pop(); r = pop() - b
                push(r & _MASKS[arg] if arg != _BIG_CODE else check_big(r, line))
            elif opcode == op.MUL_U:
                b = pop(); r = pop() * b
                push(r & _MASKS[arg] if arg != _BIG_CODE else check_big(r, line))
            elif opcode in (op.DIV_U, op.MOD_U):
                b, a = pop(), pop()
                if b == 0:
                    fail("division by zero" if opcode == op.DIV_U else "modulo by zero", line)
                if arg == _BIG_CODE:          # big is signed: round toward zero, like int
                    push(int_div(a, b) if opcode == op.DIV_U else int_mod(a, b))
                else:
                    push(a // b if opcode == op.DIV_U else a % b)   # both >= 0
            elif opcode == op.BAND:
                b = pop(); push(pop() & b)
            elif opcode == op.BOR:
                b = pop(); push(pop() | b)
            elif opcode == op.BXOR:
                b = pop(); push(pop() ^ b)
            elif opcode == op.SHL:
                b, a = pop(), pop()
                check_shift(b, arg, line)
                if arg == _BIG_CODE:
                    push(check_big(a << b, line))
                else:
                    push(check_int(a << b, line) if arg == _INT_CODE else (a << b) & _MASKS[arg])
            elif opcode == op.SHR:
                b, a = pop(), pop()
                check_shift(b, arg, line)
                push(a >> b)          # arithmetic shift for int, logical for unsigned
            elif opcode == op.BNOT:
                a = pop()
                push(~a if arg in (_INT_CODE, _BIG_CODE) else a ^ _MASKS[arg])
            elif opcode in (op.ROTL, op.ROTR):
                b, a = pop(), pop()
                push(rotate(a, b, TYPE_NAMES[arg], opcode == op.ROTL))
            elif opcode == op.CAST:
                push(wrap(int(pop()), TYPE_NAMES[arg]))
            elif opcode == op.HEX:
                push(hex_text(pop(), TYPE_NAMES[arg]))
            # ---- M1: arrays ----
            elif opcode == op.INDEX:
                i, a = pop(), pop()
                check_index(a, i, line)
                push(a[i])
            elif opcode == op.STORE_INDEX:
                v, i, a = pop(), pop(), pop()
                check_index(a, i, line)
                a[i] = v
            elif opcode == op.ARRAY_LIT:
                values = stack[len(stack) - arg:]
                del stack[len(stack) - arg:]
                push(values)
            elif opcode == op.ARRAY_FILL:
                push([pop()] * arg)
            elif opcode == op.ARRAY_COPY:
                push(list(pop()))
            elif opcode == op.ARRAY_ASSIGN:
                slots[arg][:] = pop()
            elif opcode == op.CHECK:
                if pop() is not True:
                    message = consts[arg]
                    # A failed 'requires' is the CALLER's mistake: say where it
                    # was called from (the caller's current instruction).
                    if message.startswith("requires") and len(frames) > 1:
                        caller = frames[-2]
                        message += f" (called from line {caller.code.code[caller.ip - 1][2]})"
                    fail(message, line)
            elif opcode == op.HALT:
                self.steps = steps
                # The value left on the stack (if any): lets tools call one
                # function directly and read its result (see timing.py).
                self.last_value = stack[-1] if stack else None
                return
            else:
                fail(f"invalid opcode {opcode}", line)
