"""
binary.py - the Binary view: security checks on REAL executables (ELF and PE).

    python -m minicomp binary  program.exe          # Windows PE (.exe / .dll)
    python -m minicomp binary  ./program            # Linux ELF
    python -m minicomp binary  ./program --disasm main
    python -m minicomp binary-diff  file.c          # what did the optimizer remove?

Why a binary view?  Source code is what the programmer *meant*; the binary is
what actually runs.  They differ: the compiler may drop a memset() that wipes
a password (CWE-14), a build may forget the hardening flags, and a secret can
end up as a plain string inside the file.  Only the binary shows these.

What it checks
--------------
1. Hardening (like the 'checksec' tool), each one a protection that makes
   memory bugs harder to exploit (CWE-693, protection mechanism failure):
     ELF: NX (non-executable stack), PIE, RELRO (partial / full), stack
          canary, FORTIFY_SOURCE, RPATH/RUNPATH
     PE:  ASLR (DYNAMIC_BASE + relocations), high-entropy ASLR, DEP (NX_COMPAT),
          Control Flow Guard, stack cookie (/GS or -fstack-protector)
2. Risky imported functions: gets, strcpy, sprintf, system, ...
3. Secrets inside the file: private keys, cloud and API tokens, "password=..."
   They are shown REDACTED (first characters only), so a report, a log or the
   AI agent never repeats the secret itself.
4. (binary-diff) Source vs binary: the C file is compiled with -O0 and -O2 and
   GCC's own optimized-code dump tells which memset/bzero calls disappeared.

Safety: the file is only READ, never run.  Its size is limited, and a
malformed file gives a clear error instead of a crash.  The parsers are the
widely used pure-Python libraries pyelftools and pefile (pip install
pyelftools pefile); capstone (pip install capstone) is only needed for --disasm.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_BINARY_BYTES = 200 * 1024 * 1024      # refuse files larger than 200 MB
MAX_STRING_HITS = 50                       # per report
MIN_STRING = 6                             # shortest printable run that counts as a string
DISASM_MAX_INSTRUCTIONS = 400

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"


# ================================================================ data
@dataclass
class Check:
    name: str                 # "NX", "PIE", ...
    status: str               # "yes" | "partial" | "no" | "n/a"
    detail: str = ""


@dataclass
class BinaryFinding:
    rule: str                 # BIN001 ...
    cwe: str
    severity: str             # "error" | "warning" | "note"
    message: str
    hint: str = ""
    where: str = ""           # section / symbol / offset, if known


@dataclass
class BinaryReport:
    path: str
    format: str = "unknown"   # "ELF" | "PE"
    arch: str = ""
    bits: int = 0
    kind: str = ""            # "executable" | "shared library" | "object" ...
    checks: List[Check] = field(default_factory=list)
    findings: List[BinaryFinding] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    error: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


class BinaryError(Exception):
    pass


# ================================================================ entry point
def is_binary_file(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head.startswith(ELF_MAGIC) or head.startswith(PE_MAGIC)


def analyze_binary(path: str) -> BinaryReport:
    """Read `path` (never run it) and check it.  Errors go into report.error."""
    report = BinaryReport(path)
    try:
        size = os.path.getsize(path)
        if size > MAX_BINARY_BYTES:
            raise BinaryError(f"file is larger than {MAX_BINARY_BYTES // (1024 * 1024)} MB")
        with open(path, "rb") as fh:
            data = fh.read()
        if data.startswith(ELF_MAGIC):
            _analyze_elf(path, data, report)
        elif data.startswith(PE_MAGIC):
            _analyze_pe(data, report)
        else:
            raise BinaryError("not an ELF or PE file (unknown format)")
        _check_imports(report)
        _scan_secrets(data, report)
    except BinaryError as exc:
        report.error = str(exc)
    except ImportError as exc:
        report.error = (f"missing Python package ({exc.name}); install it with: "
                        "pip install pyelftools pefile")
    except Exception as exc:          # malformed input must never crash the tool
        report.error = f"could not parse the file ({type(exc).__name__}: {exc})"
    return report


# ================================================================ ELF
def _analyze_elf(path: str, data: bytes, report: BinaryReport) -> None:
    import io
    from elftools.elf.elffile import ELFFile
    from elftools.elf.dynamic import DynamicSection

    elf = ELFFile(io.BytesIO(data))
    report.format, report.bits = "ELF", elf.elfclass
    report.arch = elf.get_machine_arch()
    etype = elf["e_type"]
    segments = list(elf.iter_segments())
    seg_types = {s["p_type"] for s in segments}
    has_interp = "PT_INTERP" in seg_types

    # Dynamic section: flags, needed libraries, rpath.
    flags, flags_1, bind_now, rpaths = 0, 0, False, []
    for sec in elf.iter_sections():
        if isinstance(sec, DynamicSection):
            for tag in sec.iter_tags():
                if tag.entry.d_tag == "DT_FLAGS":
                    flags = tag.entry.d_val
                elif tag.entry.d_tag == "DT_FLAGS_1":
                    flags_1 = tag.entry.d_val
                elif tag.entry.d_tag == "DT_BIND_NOW":
                    bind_now = True
                elif tag.entry.d_tag in ("DT_RPATH", "DT_RUNPATH"):
                    rpaths.append(getattr(tag, "rpath", None) or getattr(tag, "runpath", ""))
    bind_now = bind_now or bool(flags & 0x8) or bool(flags_1 & 0x1)   # DF_BIND_NOW, DF_1_NOW
    is_pie_flag = bool(flags_1 & 0x08000000)                           # DF_1_PIE

    if etype == "ET_EXEC":
        report.kind = "executable"
    elif etype == "ET_DYN":
        report.kind = "executable" if (has_interp or is_pie_flag) else "shared library"
    elif etype == "ET_REL":
        report.kind = "object file"
    else:
        report.kind = str(etype)

    symbols = _elf_symbols(elf)
    report.imports = sorted(symbols["undefined"])

    # ---- NX
    stack = next((s for s in segments if s["p_type"] == "PT_GNU_STACK"), None)
    if report.kind == "object file":
        report.checks.append(Check("NX", "n/a", "object files are not loaded directly"))
    elif stack is None:
        report.checks.append(Check("NX", "no", "no PT_GNU_STACK header: the stack may be "
                                   "executable"))
    elif stack["p_flags"] & 0x1:
        report.checks.append(Check("NX", "no", "the stack is marked executable"))
    else:
        report.checks.append(Check("NX", "yes", "the stack is not executable"))
    # ---- PIE
    if report.kind == "executable":
        pie = etype == "ET_DYN"
        report.checks.append(Check("PIE", "yes" if pie else "no",
                                   "loads at a random address (ASLR)" if pie else
                                   "always loads at the same address"))
    else:
        report.checks.append(Check("PIE", "n/a", report.kind))
    # ---- RELRO
    if "PT_GNU_RELRO" in seg_types:
        report.checks.append(Check("RELRO", "yes" if bind_now else "partial",
                                   "full: the GOT is read-only" if bind_now else
                                   "partial: the GOT is still writable (link with -z now)"))
    elif report.kind != "object file":
        report.checks.append(Check("RELRO", "no", "no read-only relocations"))
    # ---- canary, fortify
    names = symbols["all"]
    canary = "__stack_chk_fail" in names or "__stack_chk_guard" in names
    report.checks.append(Check("Canary", "yes" if canary else "no",
                               "uses -fstack-protector" if canary else
                               "no __stack_chk_fail: no stack canaries found"))
    fortified = sorted(n for n in names if re.fullmatch(r"__\w+_chk", n)
                       and n != "__stack_chk_fail")
    report.checks.append(Check("FORTIFY", "yes" if fortified else "no",
                               f"{len(fortified)} checked functions, e.g. {fortified[0]}"
                               if fortified else "no __*_chk functions"))
    report.checks.append(Check("Symbols", "yes" if symbols["has_symtab"] else "no",
                               "not stripped (easier to reverse)" if symbols["has_symtab"]
                               else "stripped"))
    for rp in rpaths:
        bad = [p for p in rp.split(":") if p and not p.startswith(("/", "$ORIGIN"))]
        report.checks.append(Check("RPATH", "no" if bad else "yes",
                                   f"library search path {rp!r}"))
        if bad:
            report.findings.append(BinaryFinding(
                "BIN007", "CWE-426", "warning",
                f"relative library search path {bad[0]!r}: a library planted in the "
                "current folder could be loaded", "use absolute paths or $ORIGIN", "DT_RUNPATH"))
    _hardening_findings(report)


def _elf_symbols(elf) -> Dict[str, object]:
    from elftools.elf.sections import SymbolTableSection
    all_names, undefined, has_symtab = set(), set(), False
    for sec in elf.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        if sec.name == ".symtab":
            has_symtab = True
        for sym in sec.iter_symbols():
            name = sym.name.split("@")[0]
            if not name:
                continue
            all_names.add(name)
            if sym["st_shndx"] == "SHN_UNDEF":
                undefined.add(name)
    return {"all": all_names, "undefined": undefined, "has_symtab": has_symtab}


# ================================================================ PE
_DLL = {"HIGH_ENTROPY_VA": 0x0020, "DYNAMIC_BASE": 0x0040, "NX_COMPAT": 0x0100,
        "NO_SEH": 0x0400, "GUARD_CF": 0x4000}


def _analyze_pe(data: bytes, report: BinaryReport) -> None:
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
    ])
    report.format = "PE"
    machine = pe.FILE_HEADER.Machine
    report.arch = {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64"}.get(machine, hex(machine))
    report.bits = 64 if pe.OPTIONAL_HEADER.Magic == 0x20b else 32
    report.kind = "DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "executable"
    dll = pe.OPTIONAL_HEADER.DllCharacteristics

    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name:
                imports.append(imp.name.decode("ascii", "replace"))
    report.imports = sorted(set(imports))

    relocs = len(getattr(pe, "DIRECTORY_ENTRY_BASERELOC", [])) > 0
    aslr = bool(dll & _DLL["DYNAMIC_BASE"])
    if aslr and not relocs and report.kind == "executable":
        report.checks.append(Check("ASLR", "partial", "DYNAMIC_BASE is set but the "
                                   "relocations were stripped, so Windows cannot move it"))
    else:
        report.checks.append(Check("ASLR", "yes" if aslr else "no",
                                   "DYNAMIC_BASE" if aslr else "always loads at the same address"))
    if report.bits == 64:
        hi = bool(dll & _DLL["HIGH_ENTROPY_VA"])
        report.checks.append(Check("High-entropy ASLR", "yes" if hi else "no",
                                   "64-bit address randomisation" if hi else
                                   "only low-entropy randomisation"))
    nx = bool(dll & _DLL["NX_COMPAT"])
    report.checks.append(Check("DEP/NX", "yes" if nx else "no",
                               "NX_COMPAT" if nx else "data pages may be executable"))
    cfg = bool(dll & _DLL["GUARD_CF"])
    report.checks.append(Check("CFG", "yes" if cfg else "no",
                               "Control Flow Guard" if cfg else
                               "no Control Flow Guard (MSVC /guard:cf; MinGW has no CFG)"))
    cookie = "__stack_chk_fail" in imports or "__security_check_cookie" in imports
    load_config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    if load_config is not None and getattr(load_config.struct, "SecurityCookie", 0):
        cookie = True
    report.checks.append(Check("Canary", "yes" if cookie else "no",
                               "stack cookies (/GS or -fstack-protector)" if cookie else
                               "no stack cookie found"))
    fortified = sorted(n for n in imports if re.fullmatch(r"__\w+_chk", n)
                       and n != "__stack_chk_fail")
    report.checks.append(Check("FORTIFY", "yes" if fortified else "no",
                               f"{len(fortified)} checked functions" if fortified else
                               "no __*_chk functions (MinGW: -D_FORTIFY_SOURCE=2 -O2)"))
    pe.close()
    _hardening_findings(report)


# ================================================================ shared rules
_HARDENING_RULES = {
    # check name -> (rule, how to fix with GCC/MinGW, with MSVC)
    "NX": ("BIN001", "link with -z noexecstack"),
    "DEP/NX": ("BIN001", "link with -Wl,--nxcompat (MinGW) or /NXCOMPAT (MSVC)"),
    "PIE": ("BIN002", "compile with -fPIE and link with -pie"),
    "ASLR": ("BIN002", "link with -Wl,--dynamicbase (MinGW) or /DYNAMICBASE (MSVC)"),
    "High-entropy ASLR": ("BIN002", "link with -Wl,--high-entropy-va or /HIGHENTROPYVA"),
    "Canary": ("BIN003", "compile with -fstack-protector-strong (MSVC: /GS)"),
    "RELRO": ("BIN004", "link with -Wl,-z,relro,-z,now"),
    "FORTIFY": ("BIN005", "compile with -O2 -D_FORTIFY_SOURCE=2"),
    "CFG": ("BIN006", "MSVC: /guard:cf (not available in MinGW GCC)"),
}


def _hardening_findings(report: BinaryReport) -> None:
    for check in report.checks:
        if check.name not in _HARDENING_RULES or check.status not in ("no", "partial"):
            continue
        rule, fix = _HARDENING_RULES[check.name]
        severity = "note" if check.name in ("CFG", "FORTIFY", "High-entropy ASLR") \
            or check.status == "partial" else "warning"
        report.findings.append(BinaryFinding(
            rule, "CWE-693", severity, f"{check.name}: {check.detail}", fix, check.name))


# Risky C library functions (the classic "banned functions" lists).
_RISKY = {
    "gets": ("CWE-242", "error", "gets() cannot limit its input: always a buffer overflow risk",
             "use fgets(buf, sizeof buf, stdin)"),
    "strcpy": ("CWE-120", "warning", "strcpy() does not check the destination size",
               "use snprintf or a length-checked copy"),
    "strcat": ("CWE-120", "warning", "strcat() does not check the destination size",
               "use snprintf or strncat with the remaining space"),
    "sprintf": ("CWE-120", "warning", "sprintf() does not check the buffer size",
                "use snprintf(buf, sizeof buf, ...)"),
    "vsprintf": ("CWE-120", "warning", "vsprintf() does not check the buffer size",
                 "use vsnprintf"),
    "system": ("CWE-78", "note", "system() runs a shell: dangerous with any outside input",
               "run the program directly (execve / CreateProcess) with fixed arguments"),
    "popen": ("CWE-78", "note", "popen() runs a shell", "avoid the shell; pass fixed arguments"),
    "WinExec": ("CWE-78", "note", "WinExec() runs a command line", "use CreateProcess"),
    "mktemp": ("CWE-377", "warning", "mktemp() creates predictable temporary file names",
               "use mkstemp"),
    "tmpnam": ("CWE-377", "warning", "tmpnam() creates predictable temporary file names",
               "use mkstemp / tmpfile"),
    "rand": ("CWE-338", "note", "rand() is not a cryptographic random generator",
             "for keys and nonces use getrandom / BCryptGenRandom"),
}


def _check_imports(report: BinaryReport) -> None:
    for name in report.imports:
        base = name.lstrip("_")
        if base in _RISKY:
            cwe, sev, msg, fix = _RISKY[base]
            report.findings.append(BinaryFinding("BIN008", cwe, sev, msg, fix, f"import {name}"))


# ================================================================ secrets
_SECRET_PATTERNS = [
    ("private key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
     "CWE-321"),
    ("AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "CWE-798"),
    ("GitHub token", re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "CWE-798"),
    ("Slack token", re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "CWE-798"),
    ("JSON Web Token", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
     "CWE-798"),
    ("password or key in a setting",
     re.compile(rb"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[=:]\s*"
                rb"['\"]?([\x21\x23-\x26\x28-\x3a\x3c-\x7e]{4,})"), "CWE-798"),
]


def redact(text: str, keep: int = 4) -> str:
    """'hunter2-secret' -> 'hunt…(14 chars)'.  Reports never contain a whole secret."""
    if len(text) <= keep:
        return "…"
    return f"{text[:keep]}…({len(text)} chars)"


def extract_strings(data: bytes, minimum: int = MIN_STRING) -> List[Tuple[int, str]]:
    """(offset, text) of printable ASCII runs and UTF-16LE runs (Windows strings)."""
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minimum, data):
        out.append((m.start(), m.group().decode("ascii")))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data):
        out.append((m.start(), m.group().decode("utf-16-le", "replace")))
    return out


def _scan_secrets(data: bytes, report: BinaryReport) -> None:
    """Look for secrets inside the printable strings of the file (ASCII and
    UTF-16).  Working on whole strings, not raw bytes, keeps a match from
    running on into binary data and gives one finding per secret."""
    hits, seen = 0, set()
    for offset, text in extract_strings(data):
        raw = text.encode("ascii", "replace")
        for label, pattern, cwe in _SECRET_PATTERNS:
            for m in pattern.finditer(raw):
                value = (m.group(1) if m.groups() else m.group()).decode("ascii", "replace")
                if (label, value) in seen:
                    continue
                seen.add((label, value))
                hits += 1
                if hits > MAX_STRING_HITS:
                    return
                # A key header names the kind of key but holds no secret itself.
                shown = value if label == "private key" else redact(value)
                report.findings.append(BinaryFinding(
                    "BIN009", cwe,
                    "warning" if label == "password or key in a setting" else "error",
                    f"hard-coded {label} in the file: {shown}",
                    "never ship secrets inside a program; load them at run time "
                    "(environment, key store) and rotate the exposed one",
                    f"string at offset 0x{offset:x}"))


# ================================================================ disassembly
def disassemble_symbol(path: str, symbol: str,
                       limit: int = DISASM_MAX_INSTRUCTIONS) -> str:
    """Intel-syntax listing of one function (ELF: symbol table; PE: exports or
    the entry point when symbol == 'entry').  Needs capstone."""
    import capstone
    with open(path, "rb") as fh:
        data = fh.read(MAX_BINARY_BYTES + 1)
    if len(data) > MAX_BINARY_BYTES:
        raise BinaryError("file too large")
    code, address, mode, names = _locate(data, symbol)
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    lines = [f"; {symbol} at 0x{address:x} ({len(code)} bytes)"]
    for n, ins in enumerate(md.disasm(code, address)):
        if n >= limit:
            lines.append(f"; ... stopped after {limit} instructions")
            break
        note = ""
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            target = int(ins.op_str, 16)
            if target in names:
                note = f"   ; {names[target]}"
        lines.append(f"  {ins.address:08x}  {ins.bytes.hex():<20} {ins.mnemonic:<7} "
                     f"{ins.op_str}{note}")
    return "\n".join(lines)


def _locate(data: bytes, symbol: str):
    import capstone
    if data.startswith(ELF_MAGIC):
        import io
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
        elf = ELFFile(io.BytesIO(data))
        if elf.get_machine_arch() not in ("x64", "x86"):
            raise BinaryError(f"--disasm supports x86 and x64 only, not {elf.get_machine_arch()}")
        mode = capstone.CS_MODE_64 if elf.elfclass == 64 else capstone.CS_MODE_32
        names, target = {}, None
        for sec in elf.iter_sections():
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                        names[sym["st_value"]] = sym.name
                        if sym.name == symbol:
                            target = sym
        if target is None:
            raise BinaryError(f"no function named {symbol!r} in the symbol table "
                              "(is the file stripped?)")
        addr, size = target["st_value"], max(target["st_size"], 1)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= addr < seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + addr - seg["p_vaddr"]
                return data[off:off + size], addr, mode, names
        raise BinaryError("the function is not inside a loaded segment")
    import pefile
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    mode = capstone.CS_MODE_64 if pe.OPTIONAL_HEADER.Magic == 0x20b else capstone.CS_MODE_32
    base = pe.OPTIONAL_HEADER.ImageBase
    names = {}
    rva = None
    for exp in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
        if exp.name:
            names[base + exp.address] = exp.name.decode("ascii", "replace")
            if exp.name.decode("ascii", "replace") == symbol:
                rva = exp.address
    if symbol == "entry":
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if rva is None:
        raise BinaryError(f"no exported function {symbol!r} (use --disasm entry for the "
                          "entry point)")
    code = pe.get_data(rva, 4096)
    return code, base + rva, mode, names


# ================================================================ source vs binary
_ZEROING = re.compile(r"\b(?:__builtin_)?(?:memset|bzero|explicit_bzero|memset_s|"
                      r"SecureZeroMemory|RtlSecureZeroMemory)\s*\(")
_FUNC_HEADER = re.compile(r"^;; Function (\S+)")
# "[file.c:8:5]".  The file part may hold a drive colon on Windows (C:\\...).
_LINE_TAG = re.compile(r"\[([^\[\]]+?):(\d+):\d+\]")


@dataclass
class RemovedCall:
    function: str
    line: int
    text: str


def _zeroing_calls(dump: str, source_name: str) -> Dict[str, List[Tuple[int, str]]]:
    """function -> [(source line, statement)] of memset-like calls in a GCC
    '-fdump-tree-optimized-lineno' dump (the code after optimisation)."""
    out: Dict[str, List[Tuple[int, str]]] = {}
    current = None
    for raw in dump.splitlines():
        m = _FUNC_HEADER.match(raw)
        if m:
            current = m.group(1)
            out.setdefault(current, [])
            continue
        if current is None:
            continue
        clears = _ZEROING.search(raw) or (re.search(r"= \{\};", raw) and "CLOBBER" not in raw)
        if not clears:
            continue
        line = 0
        for tag in _LINE_TAG.finditer(raw):
            if os.path.basename(tag.group(1)) == source_name:
                line = int(tag.group(2))
        out[current].append((line, raw.strip()))
    return out


def find_removed_wipes(c_path: str, compiler: Optional[str] = None,
                       extra_flags: Optional[List[str]] = None) -> Tuple[List[RemovedCall], str]:
    """Compile c_path at -O0 and -O2 with GCC and report memset/bzero calls that
    the optimizer removed (dead-store elimination, CWE-14).  Returns
    (removed calls, error text).  Needs GCC: Clang has no equivalent dump."""
    gcc = compiler or shutil.which("gcc")
    if not gcc:
        return [], "binary-diff needs GCC (on Windows: MSYS2 UCRT64 gcc)"
    # An absolute path never starts with '-', so a file named like an option
    # ("-fplugin=evil.so") cannot be read by GCC as an option (argument injection).
    c_path = os.path.abspath(c_path)
    name = os.path.basename(c_path)
    counts = {}
    with tempfile.TemporaryDirectory(prefix="minicomp-bdiff-") as tmp:
        for level in ("-O0", "-O2"):
            dump = os.path.join(tmp, f"dump{level}.txt")
            # -fno-inline keeps each function's code in that function, so
            # calls can be compared function by function.
            cmd = [gcc, level, "-fno-inline", "-c", c_path, "-o", os.path.join(tmp, "out.o"),
                   f"-fdump-tree-optimized-lineno={dump}"] + list(extra_flags or [])
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return [], f"could not run {gcc}: {exc}"
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
                return [], "the C file does not compile: " + (err[0] if err else "unknown error")
            try:
                with open(dump, encoding="utf-8", errors="replace") as fh:
                    counts[level] = _zeroing_calls(fh.read(), name)
            except OSError:
                return [], "this GCC did not write an optimisation dump"
    removed: List[RemovedCall] = []
    for fn, before in counts["-O0"].items():
        after = counts["-O2"].get(fn, [])
        lost = len(before) - len(after)
        if lost <= 0:
            continue
        kept_lines = {line for line, _ in after}
        candidates = [(line, text) for line, text in before if line not in kept_lines]
        for line, text in candidates[:lost]:
            removed.append(RemovedCall(fn, line, text))
    return removed, ""


# ================================================================ text output
_STATUS = {"yes": "yes    ", "partial": "PARTIAL", "no": "NO     ", "n/a": "n/a    "}


def format_report(report: BinaryReport) -> str:
    if report.error:
        return f"{report.path}: {report.error}"
    lines = [f"{report.path}: {report.format} {report.bits}-bit {report.arch} {report.kind}",
             "", "Hardening:"]
    for c in report.checks:
        lines.append(f"  {_STATUS.get(c.status, c.status):8} {c.name:<18} {c.detail}")
    lines.append("")
    if report.findings:
        for f in report.findings:
            lines.append(f"  {f.severity:<7} {f.rule}  {f.cwe:<8} {f.message}")
            if f.hint:
                lines.append(f"          fix: {f.hint}")
    else:
        lines.append("  no findings.")
    lines.append(f"\n{len(report.findings)} finding(s).  The file was read, never run.")
    return "\n".join(lines)


def format_removed(c_path: str, removed: List[RemovedCall], error: str) -> str:
    if error:
        return f"{c_path}: {error}"
    if not removed:
        return (f"{c_path}: no memset/bzero call was removed by the optimizer (-O2).")
    lines = [f"{c_path}: the optimizer (-O2) REMOVED these wipes (CWE-14):"]
    for r in removed:
        lines.append(f"  line {r.line}  in {r.function}():  {r.text}")
    lines.append("\nThe buffer is never read again, so the compiler drops the store and the "
                 "secret stays in memory.\nFix: explicit_bzero() (glibc/BSD), SecureZeroMemory()"
                 " (Windows), memset_s() (C11 Annex K),\nor a loop through a volatile pointer.")
    return "\n".join(lines)
