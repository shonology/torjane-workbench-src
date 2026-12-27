"""
disassembler.py - A Ghidra-style listing of Torjane bytecode.

It works on the *bytes* of a .mbc file (see bytecode_format.py), the same way
Ghidra works on the bytes of a real executable.  The listing shows:

  * a function header box with the recovered signature and local variables
  * address | raw bytes | mnemonic | operands     for every instruction
  * labels (LAB_xxxxxxxx) at jump targets, with XREFs showing who jumps there
    (j = jump) and function entries showing who calls them (c = call)
  * source-line comments, when the original .tj source is available
  * an analysis summary: call graph, loops (back-edges), recursion,
    and the maximum operand-stack depth proven by the verifier

Address map: <main> starts at 0x1000, the next function at 0x2000, and so on.
"""

from collections import defaultdict
from typing import Dict, List, Optional

from . import codegen as op
from .bytecode_format import JUMP_OPS, DecodedFunction
from .codegen import OPCODE_NAMES, TYPED_OPS
from .mtypes import TYPE_NAMES, pretty

INDENT = " " * 29   # column where labels and comments start, like Ghidra


def base_address(index: int) -> int:
    return 0x1000 * (index + 1)


def _signature(fn: DecodedFunction) -> str:
    params = ", ".join(f"{pretty(t)} {fn.slot_names[i]}" for i, t in enumerate(fn.param_types))
    return f"{fn.return_type} {fn.name}({params or 'void'})"


def _operand_text(ins, fn: DecodedFunction, functions, base: int) -> str:
    o, a = ins.opcode, ins.operand
    if o == op.CONST:
        value = fn.constants[a]
        if isinstance(value, bool):
            return "true" if value else "false"
        return repr(value) if isinstance(value, str) else str(value)
    if o in (op.LOAD, op.STORE, op.ARRAY_ASSIGN):
        return fn.slot_names[a]
    if o in TYPED_OPS:
        return TYPE_NAMES[a]
    if o in (op.ARRAY_LIT, op.ARRAY_FILL):
        return f"{a}  ; elements"
    if o in JUMP_OPS:
        return f"LAB_{base + a:08x}"
    if o == op.CALL:
        return functions[a + 1].name
    if o == op.CALL_BUILTIN:
        return f"{a[0]}  ; builtin"
    if o == op.CHECK:
        # Show the message, so a reader sees which contract this guard enforces.
        return f"{fn.constants[a]!r}  ; contract guard"
    return ""


def disassemble_bytes(functions: List[DecodedFunction],
                      source: Optional[str] = None,
                      file_label: str = "program.mbc") -> str:
    src_lines = source.splitlines() if source else []
    out: List[str] = []

    # ---- cross references (who jumps / calls where) -----------------------
    jump_xrefs: Dict[int, List[str]] = defaultdict(list)    # target addr -> sources
    call_xrefs: Dict[int, List[str]] = defaultdict(list)    # function index -> sources
    call_graph: Dict[str, set] = defaultdict(set)
    back_edges: Dict[str, int] = defaultdict(int)
    for fi, fn in enumerate(functions):
        base = base_address(fi)
        for ins in fn.instructions:
            here = f"{base + ins.offset:08x}"
            if ins.opcode in JUMP_OPS:
                jump_xrefs[base + ins.operand].append(f"{here}(j)")
                if ins.operand <= ins.offset:
                    back_edges[fn.name] += 1
            elif ins.opcode == op.CALL:
                call_xrefs[ins.operand + 1].append(f"{here}(c)")
                call_graph[fn.name].add(functions[ins.operand + 1].name)

    total_bytes = sum(f.code_size for f in functions)
    out.append("//")
    out.append(f"// Listing: {file_label}   format MINI v2   "
               f"{len(functions)} function(s), {total_bytes} bytes of code")
    out.append("//")

    # ---- defined strings (Ghidra's "Defined Strings" window) --------------
    strings = [(fn.name, i, c) for fn in functions for i, c in enumerate(fn.constants)
               if isinstance(c, str)]
    if strings:
        out.append("// ---- Defined strings ----")
        for fname, i, value in strings:
            out.append(f"//   {fname}:const[{i}]  {value!r}")
        out.append("//")

    # ---- one block per function -------------------------------------------
    for fi, fn in enumerate(functions):
        base = base_address(fi)
        out.append("")
        out.append(INDENT + "*" * 60)
        out.append(INDENT + "*" + "FUNCTION".center(58) + "*")
        out.append(INDENT + "*" * 60)
        out.append(INDENT + _signature(fn))
        out.append(f"{'':13}{fn.return_type:<8}{'<RETURN>'}")
        for si, name in enumerate(fn.slot_names):
            kind = (f"{pretty(fn.param_types[si]):<8}param" if si < len(fn.param_types)
                    else f"{'':8}local")
            out.append(f"{'':13}{kind:<14}slot_{si:<4} {name}")
        xrefs = call_xrefs.get(fi, [])
        header = f"{INDENT}{fn.name}"
        if xrefs:
            header = f"{header:<75}XREF[{len(xrefs)}]: {', '.join(xrefs)}"
        out.append(header)

        last_line = None
        for ins in fn.instructions:
            addr = base + ins.offset
            if addr in jump_xrefs:
                refs = jump_xrefs[addr]
                out.append(f"{INDENT}{'LAB_%08x' % addr:<46}XREF[{len(refs)}]: {', '.join(refs)}")
            if ins.line and ins.line != last_line:
                text = src_lines[ins.line - 1].strip() if 0 < ins.line <= len(src_lines) else ""
                out.append(f"{INDENT};; line {ins.line}: {text}")
                last_line = ins.line
            raw = " ".join(f"{b:02x}" for b in ins.raw)
            mnemonic = OPCODE_NAMES[ins.opcode]
            operand = _operand_text(ins, fn, functions, base)
            comment = ""
            if ins.opcode in JUMP_OPS and ins.operand <= ins.offset:
                comment = "; loop back-edge"
            out.append(f"        {addr:08x} {raw:<16} {mnemonic:<22}{operand:<20}{comment}".rstrip())

    # ---- analysis summary -------------------------------------------------
    out.append("")
    out.append("// ---- Analysis summary ----")
    for fn in functions:
        callees = sorted(call_graph.get(fn.name, ()))
        flags = []
        if fn.name in call_graph.get(fn.name, ()):
            flags.append("RECURSIVE")
        if back_edges.get(fn.name):
            flags.append(f"{back_edges[fn.name]} loop(s)")
        guards = sum(ins.opcode == op.CHECK for ins in fn.instructions)
        if guards:
            flags.append(f"{guards} contract guard(s)")
        out.append(f"//   {fn.name:<14} {len(fn.instructions):>4} instr  {fn.code_size:>5} bytes  "
                   f"max stack {fn.max_stack:<3} calls: {', '.join(callees) or '-'}"
                   f"{'  [' + ', '.join(flags) + ']' if flags else ''}")
    return "\n".join(out)
