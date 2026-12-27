"""
bytecode_format.py - Save compiled programs as a binary file (.mbc) and load
them back *safely*.

Why a real binary format?  Tools like Ghidra and IDA work on bytes, not on
the compiler's in-memory objects.  Writing bytes and then disassembling those
bytes lets you see exactly what a reverse engineer sees.

File layout (all integers little-endian):

    magic        4 bytes   b"MINI"
    version      u8        3   (versions 1 and 2, made before contracts, still load)
    nfuncs       u16       number of functions (index 0 is <main>)
    for each function:
        name         str8   (u8 length + UTF-8 bytes)
        nparams      u8
        param types  type * nparams
        return type  type
        nslots       u16
        slot names   str8 * nslots     (debug info)
        nconsts      u16
        constants    tag u8 + payload  (0=int i64, 1=bool u8, 2=string u32 len + UTF-8,
                                        3=u64 value above the i64 range)
        code size    u32
        code         bytes             (see instruction encoding below)
        nlines       u32
        line table   (u32 offset, u32 line) * nlines   (debug info)

A "type" is one byte: 0=void 1=int 2=bool 3=string 4=u8 5=u32 6=u64.
If its top bit is set (0x80 | element type) it is an array and a u32
length follows.

Instruction encoding: 1 opcode byte, then the operand (if any):
    CONST, LOAD, STORE, CALL, ARRAY_ASSIGN, CHECK u16   (CHECK: a string constant)
    JUMP, JUMP_IF_*                               u32   byte offset in the function
    ARRAY_LIT, ARRAY_FILL                         u32   element count
    ADD_U SUB_U MUL_U DIV_U MOD_U SHL SHR BNOT ROTL ROTR
    CAST HEX                                      u8    type code (the bit width)
    CALL_BUILTIN                                  u8 builtin id, u8 argc
    everything else                               no operand

SECURITY: a .mbc file may come from anywhere, so the loader treats it as
untrusted input.  It checks every length and index (no out-of-bounds reads),
rejects unknown opcodes, makes sure jumps land on instruction boundaries, and
runs a *stack verifier* (like the Java bytecode verifier) that proves the
stack can never underflow.  Only verified code reaches the VM.
"""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import codegen as op
from .codegen import CodeObject, CompiledProgram, OPCODE_NAMES, TYPED_OPS
from .mtypes import (INT_MAX, MAX_ARRAY_LEN, SCALAR_TYPES, TYPE_CODES, TYPE_NAMES,
                     array_info, array_type)

MAGIC = b"MINI"
VERSION = 3
SUPPORTED_VERSIONS = (1, 2, 3)
LAST_V1_OPCODE = op.HALT          # version 1 files may only use opcodes up to HALT
LAST_V2_OPCODE = op.ARRAY_ASSIGN  # version 2 files have no CHECK (contracts) yet
LAST_OPCODE = {1: LAST_V1_OPCODE, 2: LAST_V2_OPCODE, 3: len(OPCODE_NAMES) - 1}
MAX_FILE_SIZE = 16 * 1024 * 1024
MAX_FUNCTIONS = 4096

BUILTIN_IDS = {"len": 0, "str": 1, "ct_equal": 2, "ct_select": 3, "ct_lookup": 4,
               "powmod": 5, "invmod": 6, "gcd": 7, "isqrt": 8, "bitlen": 9,
               "ascii": 10}
BUILTIN_ARGC = {"len": 1, "str": 1, "ct_equal": 2, "ct_select": 3, "ct_lookup": 2,
                "powmod": 3, "invmod": 2, "gcd": 2, "isqrt": 1, "bitlen": 1,
                "ascii": 1}
BUILTIN_NAMES = {v: k for k, v in BUILTIN_IDS.items()}
ARRAY_FLAG = 0x80

U16_OPS = {op.CONST, op.LOAD, op.STORE, op.CALL, op.ARRAY_ASSIGN, op.CHECK}
U32_OPS = {op.ARRAY_LIT, op.ARRAY_FILL}
JUMP_OPS = {op.JUMP, op.JUMP_IF_FALSE, op.JUMP_IF_FALSE_OR_POP, op.JUMP_IF_TRUE_OR_POP}
TERMINATORS = {op.RETURN, op.RETURN_NONE, op.HALT, op.JUMP}

# Which type codes each typed instruction accepts.
_INT_CODES = {TYPE_CODES[t] for t in ("int", "u8", "u32", "u64", "big")}
_UNSIGNED_CODES = {TYPE_CODES[t] for t in ("u8", "u32", "u64")}
_BIG = {TYPE_CODES["big"]}
ALLOWED_TYPE_OPERANDS = {o: (_UNSIGNED_CODES | _BIG if o in (op.ADD_U, op.SUB_U, op.MUL_U,
                                                             op.DIV_U, op.MOD_U)
                              else _UNSIGNED_CODES if o in (op.ROTL, op.ROTR)
                              else _INT_CODES)
                         for o in TYPED_OPS}
BIG_CONST_BYTES = 520              # a 4096-bit two's-complement value + sign: at most 513


def instruction_size(opcode: int) -> int:
    if opcode in U16_OPS:
        return 3
    if opcode in JUMP_OPS or opcode in U32_OPS:
        return 5
    if opcode == op.CALL_BUILTIN:
        return 3
    if opcode in TYPED_OPS:
        return 2
    return 1


class BytecodeError(Exception):
    """The file is malformed or failed verification."""


# =================================================================== writing
def _str8(text: str) -> bytes:
    data = text.encode("utf-8")
    if len(data) > 255:
        raise BytecodeError(f"name too long: {text[:20]}...")
    return struct.pack("<B", len(data)) + data


def _encode_type(t: str) -> bytes:
    info = array_info(t)
    if info:
        return struct.pack("<BI", ARRAY_FLAG | TYPE_CODES[info[0]], info[1])
    return struct.pack("<B", TYPE_CODES[t])


def assemble(program: CompiledProgram) -> bytes:
    """Encode a compiled program into bytes."""
    out = bytearray(MAGIC)
    codes = [program.main] + program.functions
    out += struct.pack("<BH", VERSION, len(codes))
    for code in codes:
        out += _str8(code.name)
        out += struct.pack("<B", code.num_params)
        for t in code.param_types:
            out += _encode_type(t)
        out += _encode_type(code.return_type)
        out += struct.pack("<H", code.num_slots)
        for name in code.slot_names:
            out += _str8(name)

        out += struct.pack("<H", len(code.constants))
        for c in code.constants:
            if isinstance(c, bool):           # check bool first: bool is a subclass of int
                out += struct.pack("<BB", 1, int(c))
            elif isinstance(c, int) and (c > 2 ** 64 - 1 or c < -(2 ** 63)):   # 'big'
                data = c.to_bytes((c.bit_length() + 8) // 8, "little", signed=True)
                out += struct.pack("<BH", 4, len(data)) + data
            elif isinstance(c, int) and c > INT_MAX:      # u64 literal
                out += struct.pack("<BQ", 3, c)
            elif isinstance(c, int):
                out += struct.pack("<Bq", 0, c)
            else:
                data = c.encode("utf-8")
                out += struct.pack("<BI", 2, len(data)) + data

        # Instruction index -> byte offset, needed to encode jump targets.
        offsets, pos = [], 0
        for opcode, _, _ in code.code:
            offsets.append(pos)
            pos += instruction_size(opcode)
        offsets.append(pos)   # "one past the end" is a valid jump target too

        body = bytearray()
        lines = []
        for (opcode, arg, line), offset in zip(code.code, offsets):
            lines.append((offset, line))
            body.append(opcode)
            if opcode in U16_OPS:
                body += struct.pack("<H", arg)
            elif opcode in U32_OPS:
                body += struct.pack("<I", arg)
            elif opcode in TYPED_OPS:
                body += struct.pack("<B", arg)
            elif opcode in JUMP_OPS:
                body += struct.pack("<I", offsets[arg])
            elif opcode == op.CALL_BUILTIN:
                body += struct.pack("<BB", BUILTIN_IDS[arg[0]], arg[1])
        out += struct.pack("<I", len(body)) + body
        out += struct.pack("<I", len(lines))
        for offset, line in lines:
            out += struct.pack("<II", offset, line)
    return bytes(out)


# =================================================================== reading
@dataclass
class DecodedInstruction:
    offset: int          # byte offset inside the function
    raw: bytes           # the exact bytes (shown in the listing)
    opcode: int
    operand: object      # int, (builtin_name, argc) or None
    line: int


@dataclass
class DecodedFunction:
    name: str
    param_types: List[str]
    return_type: str
    slot_names: List[str]
    constants: List[object]
    code_size: int
    instructions: List[DecodedInstruction] = field(default_factory=list)
    max_stack: int = 0   # filled in by the verifier


class _Reader:
    """Bounds-checked reader: every read verifies enough bytes remain."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise BytecodeError(f"unexpected end of file at byte {self.pos}")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def unpack(self, fmt: str):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def str8(self) -> str:
        (n,) = self.unpack("<B")
        try:
            return self.take(n).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BytecodeError("invalid UTF-8 in name") from exc


def _type(code: int) -> str:
    if code not in TYPE_NAMES:
        raise BytecodeError(f"unknown type code {code}")
    return TYPE_NAMES[code]


def _read_type(r: "_Reader") -> str:
    (code,) = r.unpack("<B")
    if not code & ARRAY_FLAG:
        return _type(code)
    elem = _type(code & ~ARRAY_FLAG)
    (length,) = r.unpack("<I")
    if elem not in SCALAR_TYPES or not 1 <= length <= MAX_ARRAY_LEN:
        raise BytecodeError("invalid array type")
    return array_type(elem, length)


def decode(data: bytes) -> List[DecodedFunction]:
    """Parse and verify a .mbc file.  Raises BytecodeError if anything is wrong."""
    if len(data) > MAX_FILE_SIZE:
        raise BytecodeError("file too large")
    r = _Reader(data)
    if r.take(4) != MAGIC:
        raise BytecodeError("not a Torjane bytecode file (bad magic number)")
    version, nfuncs = r.unpack("<BH")
    if version not in SUPPORTED_VERSIONS:
        raise BytecodeError(f"unsupported version {version}")
    if not 1 <= nfuncs <= MAX_FUNCTIONS:
        raise BytecodeError(f"invalid function count {nfuncs}")

    functions: List[DecodedFunction] = []
    for _ in range(nfuncs):
        name = r.str8()
        (nparams,) = r.unpack("<B")
        param_types = [_read_type(r) for _ in range(nparams)]
        ret = _read_type(r)
        if array_info(ret):
            raise BytecodeError(f"{name}: functions cannot return arrays")
        (nslots,) = r.unpack("<H")
        if nparams > nslots:
            raise BytecodeError(f"{name}: more parameters than slots")
        slot_names = [r.str8() for _ in range(nslots)]
        (nconsts,) = r.unpack("<H")
        constants: List[object] = []
        for _ in range(nconsts):
            (tag,) = r.unpack("<B")
            if tag == 0:
                constants.append(r.unpack("<q")[0])
            elif tag == 1:
                (b,) = r.unpack("<B")
                if b > 1:
                    raise BytecodeError("invalid bool constant")
                constants.append(bool(b))
            elif tag == 3 and version >= 2:
                (v,) = r.unpack("<Q")
                if v <= INT_MAX:
                    raise BytecodeError("u64 constant tag used for a small value")
                constants.append(v)
            elif tag == 4 and version >= 3:
                (n,) = r.unpack("<H")
                if not 1 <= n <= BIG_CONST_BYTES:
                    raise BytecodeError("big constant has an invalid size")
                v = int.from_bytes(r.take(n), "little", signed=True)
                if -(2 ** 63) <= v <= 2 ** 64 - 1:
                    raise BytecodeError("big constant tag used for a small value")
                constants.append(v)
            elif tag == 2:
                (n,) = r.unpack("<I")
                try:
                    constants.append(r.take(n).decode("utf-8"))
                except UnicodeDecodeError as exc:
                    raise BytecodeError("invalid UTF-8 in string constant") from exc
            else:
                raise BytecodeError(f"unknown constant tag {tag}")
        (code_size,) = r.unpack("<I")
        code = r.take(code_size)
        (nlines,) = r.unpack("<I")
        if nlines > code_size:
            raise BytecodeError("line table larger than code")
        line_table = dict(r.unpack("<II") for _ in range(nlines))
        fn = DecodedFunction(name, param_types, ret, slot_names, constants, code_size)
        fn.instructions = _decode_code(fn, code, line_table, LAST_OPCODE[version])
        functions.append(fn)

    if r.pos != len(data):
        raise BytecodeError("trailing bytes after the last function")
    if functions[0].param_types:
        raise BytecodeError("<main> must not take parameters")
    for fn in functions:
        _check_operands(fn, functions)
        verify_stack(fn, functions)
    return functions


def _decode_code(fn: DecodedFunction, code: bytes, line_table: Dict[int, int],
                 last_opcode: int):
    instructions = []
    pos = 0
    while pos < len(code):
        opcode = code[pos]
        if opcode > last_opcode:
            raise BytecodeError(f"{fn.name}: invalid opcode 0x{opcode:02x} at offset {pos}")
        size = instruction_size(opcode)
        if pos + size > len(code):
            raise BytecodeError(f"{fn.name}: truncated instruction at offset {pos}")
        raw = code[pos:pos + size]
        if opcode in U16_OPS:
            operand = struct.unpack("<H", raw[1:])[0]
        elif opcode in U32_OPS:
            operand = struct.unpack("<I", raw[1:])[0]
        elif opcode in TYPED_OPS:
            operand = raw[1]
        elif opcode in JUMP_OPS:
            operand = struct.unpack("<I", raw[1:])[0]
        elif opcode == op.CALL_BUILTIN:
            if raw[1] not in BUILTIN_NAMES:
                raise BytecodeError(f"{fn.name}: unknown builtin id {raw[1]}")
            operand = (BUILTIN_NAMES[raw[1]], raw[2])
        else:
            operand = None
        instructions.append(DecodedInstruction(pos, raw, opcode, operand,
                                               line_table.get(pos, 0)))
        pos += size
    if not instructions:
        raise BytecodeError(f"{fn.name}: empty function")
    return instructions


def _check_operands(fn: DecodedFunction, functions: List[DecodedFunction]) -> None:
    boundaries = {ins.offset for ins in fn.instructions}
    for ins in fn.instructions:
        o, a = ins.opcode, ins.operand
        where = f"{fn.name}+0x{ins.offset:x}"
        if o in (op.CONST, op.CHECK) and a >= len(fn.constants):
            raise BytecodeError(f"{where}: constant index {a} out of range")
        if o == op.CHECK and not isinstance(fn.constants[a], str):
            raise BytecodeError(f"{where}: CHECK message must be a string constant")
        if o in TYPED_OPS and a not in ALLOWED_TYPE_OPERANDS[o]:
            raise BytecodeError(f"{where}: invalid type operand {a} for "
                                f"{OPCODE_NAMES[o]}")
        if o in U32_OPS and not 1 <= a <= MAX_ARRAY_LEN:
            raise BytecodeError(f"{where}: array length {a} out of range")
        if o in (op.LOAD, op.STORE, op.ARRAY_ASSIGN) and a >= len(fn.slot_names):
            raise BytecodeError(f"{where}: slot {a} out of range")
        if o == op.CALL and not 1 <= a + 1 < len(functions):
            raise BytecodeError(f"{where}: call to unknown function {a}")
        if o in JUMP_OPS and a not in boundaries:
            raise BytecodeError(f"{where}: jump into the middle of an instruction")
        if o == op.CALL_BUILTIN and a[1] != BUILTIN_ARGC[a[0]]:
            raise BytecodeError(f"{where}: builtin '{a[0]}' takes exactly "
                                f"{BUILTIN_ARGC[a[0]]} argument(s)")
    if fn.instructions[-1].opcode not in TERMINATORS:
        raise BytecodeError(f"{fn.name}: code can run off the end of the function")


def stack_effect(ins: DecodedInstruction, functions: List[DecodedFunction]) -> Tuple[int, int]:
    """Return (values popped, values pushed) for one instruction."""
    o = ins.opcode
    if o in (op.CONST, op.LOAD):
        return 0, 1
    if o in (op.STORE, op.POP, op.PRINT, op.JUMP_IF_FALSE, op.RETURN, op.ARRAY_ASSIGN,
             op.CHECK):
        return 1, 0
    if o in (op.ADD_U, op.SUB_U, op.MUL_U, op.DIV_U, op.MOD_U, op.BAND, op.BOR, op.BXOR,
             op.SHL, op.SHR, op.ROTL, op.ROTR, op.INDEX):
        return 2, 1
    if o in (op.BNOT, op.CAST, op.HEX, op.ARRAY_FILL, op.ARRAY_COPY):
        return 1, 1
    if o == op.STORE_INDEX:
        return 3, 0
    if o == op.ARRAY_LIT:
        return ins.operand, 1
    if o in (op.NEG, op.NOT):
        return 1, 1
    if op.ADD <= o <= op.GE and o not in (op.NEG, op.NOT):
        return 2, 1
    if o == op.CALL:
        callee = functions[ins.operand + 1]
        return len(callee.param_types), 0 if callee.return_type == "void" else 1
    if o == op.CALL_BUILTIN:
        return ins.operand[1], 1
    if o in (op.JUMP_IF_FALSE_OR_POP, op.JUMP_IF_TRUE_OR_POP):
        return 1, 0   # on fall-through; the jump keeps the value (handled below)
    return 0, 0       # JUMP, RETURN_NONE, HALT


def verify_stack(fn: DecodedFunction, functions: List[DecodedFunction]) -> None:
    """Prove the operand stack never underflows and has one depth per point.

    We follow every possible path (a worklist over the control-flow graph)
    and record the stack depth at each instruction.  If two paths reach the
    same instruction with different depths, the code is rejected.
    """
    index = {ins.offset: i for i, ins in enumerate(fn.instructions)}
    depth_at: Dict[int, int] = {0: 0}
    work = [0]
    max_depth = 0
    while work:
        i = work.pop()
        ins = fn.instructions[i]
        depth = depth_at[i]
        pops, pushes = stack_effect(ins, functions)
        if depth < pops:
            raise BytecodeError(f"{fn.name}+0x{ins.offset:x}: stack underflow")
        after = depth - pops + pushes
        max_depth = max(max_depth, after, depth)

        successors = []
        if ins.opcode in JUMP_OPS:
            # The "or-pop" jumps keep their value on the stack when they jump.
            jump_depth = depth if ins.opcode in (op.JUMP_IF_FALSE_OR_POP,
                                                 op.JUMP_IF_TRUE_OR_POP) else after
            target = ins.operand
            if target not in index:
                raise BytecodeError(f"{fn.name}+0x{ins.offset:x}: jump past the end")
            successors.append((index[target], jump_depth))
        if ins.opcode not in TERMINATORS:
            if i + 1 >= len(fn.instructions):
                raise BytecodeError(f"{fn.name}: falls off the end")
            successors.append((i + 1, after))
        for j, d in successors:
            if j in depth_at:
                if depth_at[j] != d:
                    raise BytecodeError(f"{fn.name}+0x{fn.instructions[j].offset:x}: "
                                        "inconsistent stack depth")
            else:
                depth_at[j] = d
                work.append(j)
    fn.max_stack = max_depth


def to_program(functions: List[DecodedFunction]) -> CompiledProgram:
    """Convert verified decoded functions back into VM code objects."""
    def convert(fn: DecodedFunction) -> CodeObject:
        index = {ins.offset: i for i, ins in enumerate(fn.instructions)}
        code = []
        for ins in fn.instructions:
            arg = index[ins.operand] if ins.opcode in JUMP_OPS else ins.operand
            code.append((ins.opcode, arg, ins.line))
        return CodeObject(fn.name, len(fn.param_types), code, list(fn.constants),
                          len(fn.slot_names), list(fn.slot_names),
                          list(fn.param_types), fn.return_type)
    converted = [convert(f) for f in functions]
    return CompiledProgram(converted[0], converted[1:])


def load(data: bytes) -> Tuple[CompiledProgram, List[DecodedFunction]]:
    functions = decode(data)
    return to_program(functions), functions
