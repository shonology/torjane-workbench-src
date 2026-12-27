"""
codegen.py - Phase 5: translate the (checked, optimized) AST into bytecode.

The target is a small *stack machine*.  For example  x = a + 2 * b  becomes:

    LOAD   a        ; push a
    CONST  2        ; push 2
    LOAD   b        ; push b
    MUL             ; pop 2 and b, push 2*b
    ADD             ; pop a and 2*b, push the sum
    STORE  x        ; pop the result into x

Efficiency choices:
  * Variables are resolved to numbered *slots* at compile time, so the VM
    indexes a list instead of looking names up in a dictionary.
  * Opcodes are small integers, so the VM's dispatch is cheap.
  * Constants are de-duplicated into a per-function constant pool.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from . import ast_nodes as ast
from .mtypes import TYPE_CODES, TYPE_NAMES, array_info, is_unsigned

# ---------------------------------------------------------------- opcodes
OPCODE_NAMES = (
    "CONST", "LOAD", "STORE", "POP",
    "ADD", "SUB", "MUL", "DIV", "MOD", "NEG", "NOT", "CONCAT",
    "EQ", "NE", "LT", "LE", "GT", "GE",
    "JUMP", "JUMP_IF_FALSE", "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP",
    "CALL", "CALL_BUILTIN", "RETURN", "RETURN_NONE", "PRINT", "HALT",
    # --- added in M1 (bytecode format v2) ---------------------------------
    # Typed integer ops: the operand is a type code (see mtypes.TYPE_CODES)
    # that tells the VM the bit width to wrap or check against.
    "ADD_U", "SUB_U", "MUL_U",              # unsigned, wrapping
    "DIV_U", "MOD_U",                       # unsigned (no int64 overflow check)
    "BAND", "BOR", "BXOR",                  # & | ^   (no operand needed)
    "SHL", "SHR", "BNOT", "ROTL", "ROTR",   # << >> ~ rotl() rotr()
    "CAST", "HEX",                          # 'as' conversion, hex() builtin
    # Arrays
    "INDEX", "STORE_INDEX",                 # a[i]   and   a[i] = v
    "ARRAY_LIT", "ARRAY_FILL",              # [x, y, z]   and   [v; n]
    "ARRAY_COPY", "ARRAY_ASSIGN",           # let b = a;  and   b = a;
    # --- added for contracts (bytecode format v3) ---------------------------
    # CHECK k: pop a bool; if it is false, stop with the error message stored
    # in constant k.  requires, ensures and assert all compile to
    #     <condition>  CHECK "message"
    "CHECK",
)
# Give each opcode a small integer value: CONST = 0, LOAD = 1, ...
(CONST, LOAD, STORE, POP,
 ADD, SUB, MUL, DIV, MOD, NEG, NOT, CONCAT,
 EQ, NE, LT, LE, GT, GE,
 JUMP, JUMP_IF_FALSE, JUMP_IF_FALSE_OR_POP, JUMP_IF_TRUE_OR_POP,
 CALL, CALL_BUILTIN, RETURN, RETURN_NONE, PRINT, HALT,
 ADD_U, SUB_U, MUL_U,
 DIV_U, MOD_U,
 BAND, BOR, BXOR,
 SHL, SHR, BNOT, ROTL, ROTR,
 CAST, HEX,
 INDEX, STORE_INDEX,
 ARRAY_LIT, ARRAY_FILL,
 ARRAY_COPY, ARRAY_ASSIGN,
 CHECK) = range(len(OPCODE_NAMES))

# Opcodes whose operand is a type code.
TYPED_OPS = frozenset({ADD_U, SUB_U, MUL_U, DIV_U, MOD_U, SHL, SHR, BNOT, ROTL, ROTR, CAST, HEX})

BINARY_OPS = {"+": ADD, "-": SUB, "*": MUL, "/": DIV, "%": MOD,
              "&": BAND, "|": BOR, "^": BXOR,
              "==": EQ, "!=": NE, "<": LT, "<=": LE, ">": GT, ">=": GE}
UNSIGNED_OPS = {"+": ADD_U, "-": SUB_U, "*": MUL_U, "/": DIV_U, "%": MOD_U}
SHIFT_OPS = {"<<": SHL, ">>": SHR}

# An instruction is (opcode, argument, source_line).  The line lets the VM
# report runtime errors at the right place in the user's source.
Instruction = Tuple[int, object, int]


@dataclass
class CodeObject:
    """Compiled bytecode for one function (or for the top-level program)."""
    name: str
    num_params: int
    code: List[Instruction] = field(default_factory=list)
    constants: List[object] = field(default_factory=list)
    num_slots: int = 0
    slot_names: List[str] = field(default_factory=list)   # for the disassembler
    param_types: List[str] = field(default_factory=list)  # e.g. ["int", "int"]
    return_type: str = "void"
    library: str = ""          # from `use NAME`: runtime errors point at the caller


@dataclass
class CompiledProgram:
    main: CodeObject
    functions: List[CodeObject]


class CodeGenerator:
    def __init__(self):
        self.function_index: Dict[str, int] = {}

    def generate(self, program: ast.Program) -> CompiledProgram:
        for i, fn in enumerate(program.functions):
            self.function_index[fn.name] = i
        functions = [self._function(fn) for fn in program.functions]
        main = CodeObject("<main>", 0)
        _FunctionCompiler(main, self.function_index).compile_body(program.statements, is_main=True)
        return CompiledProgram(main, functions)

    def _function(self, fn: ast.FunctionDecl) -> CodeObject:
        code = CodeObject(fn.name, len(fn.params),
                          param_types=[p.type for p in fn.params], return_type=fn.return_type,
                          library=fn.library)
        fc = _FunctionCompiler(code, self.function_index)
        for p in fn.params:              # parameters occupy the first slots
            fc.declare(p.name)
        fc.fn = fn
        if fn.ensures and fn.return_type != "void":
            # A hidden local that holds the return value while 'ensures' checks
            # it.  Its name 'result' shows up in the disassembly.
            fc.result_slot = fc.declare("result")
        # 'requires' is checked first, before any of the body runs.
        for clause in fn.requires:
            fc.check(clause.condition, contract_message(fn.name, clause),
                     clause.location.line)
        fc.compile_body(fn.body.body, is_main=False)
        return code


def contract_message(fn_name: str, clause: ast.Contract) -> str:
    """Error text for a failed requires / ensures.  The VM and the C backend
    use the same text, so both backends report the same error."""
    return f"{clause.kind} failed in '{fn_name}': {clause.text}"


def assert_message(s: ast.AssertStmt) -> str:
    return f"assert failed: {s.message if s.message is not None else s.text}"


class _FunctionCompiler:
    """Compiles the statements of a single function into one CodeObject."""

    def __init__(self, code: CodeObject, function_index: Dict[str, int]):
        self.out = code
        self.function_index = function_index
        self.scopes: List[Dict[str, int]] = [{}]
        self.const_index: Dict[tuple, int] = {}
        self.fn: ast.FunctionDecl = None     # None while compiling <main>
        self.result_slot: int = -1           # hidden 'result' local (ensures only)

    # ------------------------------------------------------------ contracts
    def check(self, condition: ast.Expr, message: str, line: int) -> None:
        """<condition>  CHECK message   - stop with `message` if it is false."""
        self.expr(condition)
        self.emit(CHECK, self.constant(message), line)

    def _ensures(self) -> None:
        """Check every 'ensures' clause.  'result' resolves to the hidden slot."""
        if not self.fn or not self.fn.ensures:
            return
        self.scopes.append({"result": self.result_slot} if self.result_slot >= 0 else {})
        for clause in self.fn.ensures:
            self.check(clause.condition, contract_message(self.fn.name, clause),
                       clause.location.line)
        self.scopes.pop()

    def emit_return(self, value, line: int) -> None:
        """A 'return' statement, with the function's 'ensures' checked first.

            return x;   becomes   <x> STORE result  <ensures...>  LOAD result  RETURN
        """
        if value is None:
            self._ensures()
            self.emit(RETURN_NONE, None, line)
            return
        self.expr(value)
        if self.fn and self.fn.ensures:
            self.emit(STORE, self.result_slot, line)
            self._ensures()
            self.emit(LOAD, self.result_slot, line)
        self.emit(RETURN, None, line)

    # ------------------------------------------------------------ helpers
    def emit(self, op: int, arg=None, line: int = 0) -> int:
        self.out.code.append((op, arg, line))
        return len(self.out.code) - 1          # position, used to patch jumps

    def patch(self, pos: int, target: int) -> None:
        op, _, line = self.out.code[pos]
        self.out.code[pos] = (op, target, line)

    def here(self) -> int:
        return len(self.out.code)

    def constant(self, value) -> int:
        # Key on (type, value) so True and 1 are stored separately.
        key = (type(value), value)
        if key not in self.const_index:
            self.const_index[key] = len(self.out.constants)
            self.out.constants.append(value)
        return self.const_index[key]

    def declare(self, name: str) -> int:
        # Every declaration gets a fresh slot, which makes shadowing in
        # nested blocks trivially correct.
        slot = self.out.num_slots
        self.out.num_slots += 1
        self.out.slot_names.append(name)
        self.scopes[-1][name] = slot
        return slot

    def resolve(self, name: str) -> int:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        # The semantic checker guarantees this never happens.
        raise KeyError(name)

    # ------------------------------------------------------------ statements
    def compile_body(self, stmts: List[ast.Stmt], is_main: bool) -> None:
        for s in stmts:
            self.stmt(s)
        last_line = stmts[-1].location.line if stmts else 0
        if not is_main and self._ends_with_return():
            return      # a trailing RETURN_NONE would be dead code
        if is_main:
            self.emit(HALT, None, last_line)
        else:
            self.emit_return(None, last_line)   # falling off the end of a void fn

    def _ends_with_return(self) -> bool:
        """True if the last instruction returns and nothing jumps past it."""
        code = self.out.code
        if not code or code[-1][0] not in (RETURN, RETURN_NONE):
            return False
        end = len(code)
        jumps = (JUMP, JUMP_IF_FALSE, JUMP_IF_FALSE_OR_POP, JUMP_IF_TRUE_OR_POP)
        return not any(op in jumps and arg == end for op, arg, _ in code)

    def stmt(self, s: ast.Stmt) -> None:
        line = s.location.line
        if isinstance(s, ast.LetStmt):
            self.value(s.value, copy=True)
            self.emit(STORE, self.declare(s.name), line)
        elif isinstance(s, ast.AssignStmt):
            self.value(s.value, copy=False)
            if array_info(s.value.type):
                # Copy *into* the existing array, so that assigning to an array
                # parameter changes the caller's array (same as C's memcpy).
                self.emit(ARRAY_ASSIGN, self.resolve(s.name), line)
            else:
                self.emit(STORE, self.resolve(s.name), line)
        elif isinstance(s, ast.IndexAssignStmt):
            self.emit(LOAD, self.resolve(s.name), line)
            self.expr(s.index)
            self.expr(s.value)
            self.emit(STORE_INDEX, None, line)
        elif isinstance(s, ast.PrintStmt):
            self.expr(s.value)
            self.emit(PRINT, None, line)
        elif isinstance(s, ast.ExprStmt):
            self.expr(s.expr)
            if s.expr.type != "void":
                self.emit(POP, None, line)  # discard unused result
        elif isinstance(s, ast.ReturnStmt):
            self.emit_return(s.value, line)
        elif isinstance(s, ast.AssertStmt):
            self.check(s.condition, assert_message(s), line)
        elif isinstance(s, ast.Block):
            self.scopes.append({})
            for inner in s.body:
                self.stmt(inner)
            self.scopes.pop()
        elif isinstance(s, ast.IfStmt):
            #     <cond>; JUMP_IF_FALSE else; <then>; JUMP end; else: <else>; end:
            self.expr(s.condition)
            jump_else = self.emit(JUMP_IF_FALSE, None, line)
            self.stmt(s.then_block)
            if s.else_block is not None:
                jump_end = self.emit(JUMP, None, line)
                self.patch(jump_else, self.here())
                self.stmt(s.else_block)
                self.patch(jump_end, self.here())
            else:
                self.patch(jump_else, self.here())
        elif isinstance(s, ast.WhileStmt):
            #     start: <cond>; JUMP_IF_FALSE end; <body>; JUMP start; end:
            start = self.here()
            self.expr(s.condition)
            jump_end = self.emit(JUMP_IF_FALSE, None, line)
            self.stmt(s.body)
            self.emit(JUMP, start, line)
            self.patch(jump_end, self.here())
        else:
            raise TypeError(f"unknown statement {type(s).__name__}")

    def value(self, e: ast.Expr, copy: bool) -> None:
        """Compile the right-hand side of 'let' / '='.  Array literals are
        only allowed here.  'let b = a;' copies a (arrays are values when
        stored, references when passed to a function, as in C)."""
        line = e.location.line
        if isinstance(e, ast.ArrayLiteral):
            for x in e.elements:
                self.expr(x)
            self.emit(ARRAY_LIT, len(e.elements), line)
        elif isinstance(e, ast.ArrayRepeat):
            self.expr(e.value)
            self.emit(ARRAY_FILL, e.count, line)
        else:
            self.expr(e)
            if copy and array_info(e.type):
                self.emit(ARRAY_COPY, None, line)

    # ------------------------------------------------------------ expressions
    def expr(self, e: ast.Expr) -> None:
        line = e.location.line
        if isinstance(e, (ast.IntLiteral, ast.BoolLiteral, ast.StringLiteral)):
            self.emit(CONST, self.constant(e.value), line)
        elif isinstance(e, ast.Name):
            self.emit(LOAD, self.resolve(e.ident), line)
        elif isinstance(e, ast.Unary):
            self.expr(e.operand)
            if e.op == "~":
                self.emit(BNOT, TYPE_CODES[e.type], line)
            elif e.op == "-" and e.type == "big":         # -x  as  x * -1  (no 64-bit check)
                self.emit(CONST, self.constant(-1), line)
                self.emit(MUL_U, TYPE_CODES["big"], line)
            else:
                self.emit(NEG if e.op == "-" else NOT, None, line)
        elif isinstance(e, ast.Cast):
            self.expr(e.value)
            if e.value.type != e.target:
                self.emit(CAST, TYPE_CODES[e.target], line)
        elif isinstance(e, ast.Index):
            self.expr(e.array)
            self.expr(e.index)
            self.emit(INDEX, None, line)
        elif isinstance(e, ast.Binary):
            if e.op in ("and", "or"):
                # Short-circuit: only evaluate the right side when needed.
                self.expr(e.left)
                op = JUMP_IF_FALSE_OR_POP if e.op == "and" else JUMP_IF_TRUE_OR_POP
                jump = self.emit(op, None, line)
                self.expr(e.right)
                self.patch(jump, self.here())
                return
            self.expr(e.left)
            self.expr(e.right)
            if e.op == "+" and e.type == "string":
                self.emit(CONCAT, None, line)
            elif e.op in SHIFT_OPS:
                self.emit(SHIFT_OPS[e.op], TYPE_CODES[e.type], line)
            elif e.op in UNSIGNED_OPS and (is_unsigned(e.type) or e.type == "big"):
                self.emit(UNSIGNED_OPS[e.op], TYPE_CODES[e.type], line)
            else:
                self.emit(BINARY_OPS[e.op], None, line)
        elif isinstance(e, ast.Call):
            for a in e.args:
                self.expr(a)
            if e.callee in ("len", "str") or (e.callee not in self.function_index and e.callee in
                                              ("ascii", "ct_equal", "ct_select", "ct_lookup", "powmod",
                                               "invmod", "gcd", "isqrt", "bitlen")):
                self.emit(CALL_BUILTIN, (e.callee, len(e.args)), line)
            elif e.callee == "hex":
                self.emit(HEX, TYPE_CODES[e.args[0].type], line)
            elif e.callee in ("rotl", "rotr"):
                self.emit(ROTL if e.callee == "rotl" else ROTR, TYPE_CODES[e.type], line)
            else:
                self.emit(CALL, self.function_index[e.callee], line)
        else:
            raise TypeError(f"unknown expression {type(e).__name__}")


def disassemble(program: CompiledProgram) -> str:
    """Human-readable listing of the bytecode (used by --emit bytecode)."""
    parts = []
    for code in [program.main] + program.functions:
        parts.append(f"== {code.name} (params={code.num_params}, slots={code.num_slots}) ==")
        for i, (op, arg, line) in enumerate(code.code):
            name = OPCODE_NAMES[op]
            shown = ""
            if name in ("CONST", "CHECK"):
                shown = repr(code.constants[arg])
            elif name in ("LOAD", "STORE", "ARRAY_ASSIGN"):
                shown = f"{arg} ({code.slot_names[arg]})"
            elif name == "CALL":
                shown = program.functions[arg].name
            elif op in TYPED_OPS:
                shown = TYPE_NAMES[arg]
            elif arg is not None:
                shown = str(arg)
            parts.append(f"  {i:4d}  line {line:<4d} {name:<22} {shown}")
    return "\n".join(parts)
