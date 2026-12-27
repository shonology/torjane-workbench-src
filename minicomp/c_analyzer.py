"""c_analyzer.py - security checks on REAL C code, using Clang's own parser.

Why this exists
---------------
Torjane is our sandbox, but real attacks hit real C.  This module parses a C
file with libclang (the library behind the clang compiler, `pip install
libclang`), walks the syntax tree that Clang builds, and runs security rules
on it.  Because Clang does the parsing, we see the code exactly as a compiler
does: macros expanded, types known, no fragile regular expressions over text.

Rules (each tagged with a CWE number, like the Torjane analyzer):

    C001  CWE-120/242  unsafe library call (gets, strcpy, strcat, sprintf, scanf "%s")
    C002  CWE-134      format string that is not a literal (printf(user_text))
    C003  CWE-1284     loop or memcpy length taken from a parameter nobody checked
                       (the C version of Torjane's SEC013, the Heartbleed pattern)
    C004  CWE-208      memcmp/strcmp on a secret (password, key, MAC): early exit
                       leaks timing
    C005  CWE-680      malloc(n * size) can overflow and allocate too little
    C006  CWE-78       system()/popen() with a command that is not a literal
    C007  CWE-208      a branch depends on a value marked SECRET
    C008  CWE-208      an array index depends on a SECRET value (cache timing)
    C009  CWE-208      a division or modulo uses a SECRET value (KyberSlash)

C007-C009 are the C version of Torjane's 'secret' checker (consttime.py).
Mark secrets with a Clang annotation, which GCC also accepts and ignores:

    #define SECRET __attribute__((annotate("secret")))
    int ct_equal(SECRET const unsigned char *key, const unsigned char *guess);

Honest limits
-------------
These are heuristics on one function at a time.  They miss bugs that need
data-flow across functions, and they can flag code that is safe for reasons
the rule cannot see.  Treat every finding as "look here", not as proof.

Safety of the analyzer itself
-----------------------------
* We only PARSE the C file.  Nothing is compiled or executed.
* Input files must be regular files under MAX_C_BYTES.
* Clang is started through its library, never through a shell.  The only
  subprocess is `<compiler> -print-file-name=include` (fixed arguments) to
  find the standard headers, and it has a timeout.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

MAX_C_BYTES = 2 * 1024 * 1024          # 2 MiB: larger files are refused

# ------------------------------------------------------------------ rule tables
# C001: name -> (CWE, safer alternative)
UNSAFE_CALLS = {
    "gets":     ("CWE-242", "gets() can never be used safely; use fgets(buf, sizeof buf, stdin)"),
    "strcpy":   ("CWE-120", "strcpy() does not know the size of the destination; "
                            "use snprintf(dst, sizeof dst, \"%s\", src)"),
    "strcat":   ("CWE-120", "strcat() does not know the size of the destination; "
                            "check lengths first or use snprintf"),
    "sprintf":  ("CWE-120", "use snprintf(buf, sizeof buf, ...) so the output cannot overflow"),
    "vsprintf": ("CWE-120", "use vsnprintf(buf, sizeof buf, ...)"),
}
# scanf family: index of the format argument
SCANF_FORMAT_ARG = {"scanf": 0, "fscanf": 1, "sscanf": 1}
UNBOUNDED_SCAN = re.compile(r"%(\*?)(s|\[)")      # %s or %[ with no width

# C002: printf family -> index of the format argument
FORMAT_ARG = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "dprintf": 1,
              "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "syslog": 1}

# C003: calls whose length argument must be checked -> index of that argument
LENGTH_ARG = {"memcpy": 2, "memmove": 2, "memset": 2, "strncpy": 2, "strncat": 2,
              "read": 2, "recv": 2, "fread": 2}

# C004: comparisons that stop at the first difference
EARLY_EXIT_COMPARE = {"memcmp", "strcmp", "strncmp", "bcmp"}
SECRET_NAME = re.compile(r"pass|pwd|secret|key|token|mac|tag|digest|hmac|sig|otp|pin\b",
                         re.IGNORECASE)

# C005 and C006
ALLOCATORS = {"malloc": 0, "realloc": 1, "alloca": 0}
COMMAND_CALLS = {"system": 0, "popen": 0}

COMPARISONS = {"<", ">", "<=", ">=", "==", "!="}


# ------------------------------------------------------------------ results
@dataclass
class CFinding:
    rule: str
    cwe: str
    line: int
    column: int
    function: str
    message: str
    hint: str


@dataclass
class CReport:
    path: str
    findings: List[CFinding] = field(default_factory=list)
    functions: List[str] = field(default_factory=list)
    parse_problems: List[str] = field(default_factory=list)   # e.g. missing headers

    def to_json(self) -> str:
        """Machine-readable output (for scripts, CI, and later the AI agent)."""
        return json.dumps(asdict(self), indent=2)


class CAnalyzerError(Exception):
    """libclang is missing, or the file cannot be analyzed."""


# ------------------------------------------------------------------ setup
def _cindex():
    """Import libclang lazily, so the rest of minicomp works without it."""
    try:
        import clang.cindex as cindex
    except ImportError as exc:
        raise CAnalyzerError("real-C analysis needs libclang: pip install libclang") from exc
    return cindex


def available() -> bool:
    try:
        _cindex().Index.create()
        return True
    except Exception:          # missing package or a broken native library
        return False


def _system_include_args() -> List[str]:
    """Ask the installed C compiler where ALL its headers live, and which
    target it builds for, so Clang reads the same headers GCC would.

    The libclang package ships without headers.  On Windows it also guesses
    the Microsoft (MSVC) toolchain, so with MSYS2 it cannot find <stdio.h>
    unless we pass the MinGW header folders and target.  We read them from
    `gcc -E -v` (the "#include <...> search starts here:" list) and
    `gcc -dumpmachine`.  Fixed arguments, no shell, with a timeout."""
    from .c_backend import find_c_compiler      # reuse the safe compiler lookup
    cc = find_c_compiler()
    if not cc:
        return []
    args: List[str] = []
    try:
        machine = subprocess.run([cc, "-dumpmachine"], capture_output=True, text=True,
                                 timeout=10, check=False).stdout.strip()
        if re.fullmatch(r"[\w.-]+", machine):
            args.append("--target=" + machine)
        # "-" = read the (empty) program from stdin; works on Windows and Linux.
        verbose = subprocess.run([cc, "-xc", "-E", "-v", "-"], input="", capture_output=True,
                                 text=True, timeout=10, check=False).stderr
    except (OSError, subprocess.SubprocessError):
        return args
    inside = False
    for line in verbose.splitlines():
        if line.startswith("#include <...> search starts here:"):
            inside = True
        elif line.startswith("End of search list."):
            break
        elif inside:
            folder = os.path.normpath(line.strip())
            if os.path.isdir(folder):
                args += ["-isystem", folder]
    return args


# ------------------------------------------------------------------ AST helpers
def _children(c) -> list:
    return list(c.get_children())


def _strip(c):
    """Look through implicit casts and parentheses to the real expression."""
    while c.kind.name in ("UNEXPOSED_EXPR", "PAREN_EXPR", "CSTYLE_CAST_EXPR"):
        kids = _children(c)
        if not kids:
            break
        c = kids[-1]
    return c


def _walk(c) -> Iterable:
    """Every cursor below `c`, in source order."""
    for child in c.get_children():
        yield child
        yield from _walk(child)


def _binop(c) -> Optional[str]:
    """The operator of a BINARY_OPERATOR cursor ('<', '*', ...).

    The Python bindings do not always expose it, so we skip as many tokens
    as the left operand has and read the next one.  (Counting tokens also
    works inside macros such as assert(), where file offsets do not.)"""
    kids = _children(c)
    if len(kids) != 2:
        return None
    tokens = [t.spelling for t in c.get_tokens()]
    left = len(list(kids[0].get_tokens()))
    return tokens[left] if 0 < left < len(tokens) else None


def _param_refs(c, params: Set[str]) -> Set[str]:
    """Names of the given parameters that the expression `c` uses."""
    found = set()
    nodes = [c] + list(_walk(c))
    for n in nodes:
        if n.kind.name == "DECL_REF_EXPR" and n.spelling in params:
            ref = n.referenced
            if ref is not None and ref.kind.name == "PARM_DECL":
                found.add(n.spelling)
    return found


def _text(c) -> str:
    return " ".join(t.spelling for t in c.get_tokens())


def _args(call) -> list:
    """The argument cursors of a CALL_EXPR (the first child is the callee)."""
    return list(call.get_arguments())


def _is_literal_string(c) -> bool:
    return _strip(c).kind.name == "STRING_LITERAL"


def _is_integer_type(t) -> bool:
    return t.get_canonical().kind.name in (
        "INT", "UINT", "LONG", "ULONG", "LONGLONG", "ULONGLONG",
        "SHORT", "USHORT", "CHAR_S", "UCHAR", "SCHAR", "CHAR_U")


# ------------------------------------------------------------------ the checker
class _FunctionChecker:
    """Runs every rule over one function body."""

    def __init__(self, fn, report: CReport):
        self.fn = fn
        self.name = fn.spelling
        self.report = report
        params = [c for c in fn.get_children() if c.kind.name == "PARM_DECL"]
        # Integer parameters a caller can choose. main's argc is set by the OS
        # and always matches argv, so it is not a caller-chosen length.
        self.length_params = {p.spelling for p in params
                              if _is_integer_type(p.type) and p.spelling
                              and not (self.name == "main" and p.spelling == "argc")}
        self.checked: Set[str] = set()      # parameters compared before use
        self.reported_c003: Set[str] = set()

    def add(self, rule, cwe, cursor, message, hint):
        loc = cursor.location
        self.report.findings.append(CFinding(rule, cwe, loc.line, loc.column,
                                             self.name, message, hint))

    def run(self, body):
        for node in _walk(body):          # source order matters for C003
            kind = node.kind.name
            if kind in ("IF_STMT", "CONDITIONAL_OPERATOR"):
                self._note_check(_children(node)[0] if _children(node) else None)
            elif kind in ("FOR_STMT", "WHILE_STMT", "DO_STMT"):
                self._loop(node)
            elif kind == "CALL_EXPR":
                self._call(node)

    # --- C003 helpers
    def _note_check(self, cond):
        """An `if` (or `?:`, which assert() expands to) that compares a
        parameter counts as checking it from here on."""
        if cond is None:
            return
        for n in [cond] + list(_walk(cond)):
            if n.kind.name == "BINARY_OPERATOR" and _binop(n) in COMPARISONS:
                self.checked |= _param_refs(n, self.length_params)

    def _unchecked(self, expr) -> Set[str]:
        return _param_refs(expr, self.length_params) - self.checked

    def _loop(self, loop):
        kids = _children(loop)
        if not kids:
            return
        body = kids[0] if loop.kind.name == "DO_STMT" else kids[-1]
        header = kids[1:] if loop.kind.name == "DO_STMT" else kids[:-1]
        bound_params: Set[str] = set()
        for part in header:
            for n in [part] + list(_walk(part)):
                if n.kind.name == "BINARY_OPERATOR" and _binop(n) in COMPARISONS:
                    bound_params |= self._unchecked(n)
        if not bound_params:
            return
        writes_memory = any(n.kind.name == "ARRAY_SUBSCRIPT_EXPR"
                            for n in [body] + list(_walk(body)))
        for p in sorted(bound_params - self.reported_c003):
            if writes_memory:
                self.reported_c003.add(p)
                self.add("C003", "CWE-1284", loop,
                         f"loop indexes memory up to parameter '{p}', which is never checked",
                         f"check '{p}' against the real buffer size before the loop, "
                         f"for example: if ({p} < 0 || {p} > dst_size) return -1; "
                         f"(sizeof on a pointer parameter gives the pointer size, "
                         f"not the buffer size, so pass the size in)")

    # --- calls: C001, C002, C003, C004, C005, C006
    def _call(self, call):
        name = call.spelling
        args = _args(call)

        if name in UNSAFE_CALLS:
            cwe, hint = UNSAFE_CALLS[name]
            self.add("C001", cwe, call, f"unsafe call to {name}()", hint)
        if name in SCANF_FORMAT_ARG and len(args) > SCANF_FORMAT_ARG[name]:
            fmt = _strip(args[SCANF_FORMAT_ARG[name]])
            if fmt.kind.name == "STRING_LITERAL" and UNBOUNDED_SCAN.search(fmt.spelling):
                self.add("C001", "CWE-120", call,
                         f"{name}() reads a string with no width limit",
                         "give every %s a width one smaller than the buffer, e.g. %15s for char[16]")

        if name in FORMAT_ARG and len(args) > FORMAT_ARG[name]:
            if not _is_literal_string(args[FORMAT_ARG[name]]):
                self.add("C002", "CWE-134", call,
                         f"{name}() format string is not a literal",
                         f"if the text comes from outside, an attacker can use %n or %x; "
                         f"write {name}(..., \"%s\", text) instead")

        if name in LENGTH_ARG and len(args) > LENGTH_ARG[name]:
            for p in sorted(self._unchecked(args[LENGTH_ARG[name]]) - self.reported_c003):
                self.reported_c003.add(p)
                self.add("C003", "CWE-1284", call,
                         f"{name}() length uses parameter '{p}', which is never checked",
                         f"compare '{p}' with the destination size before calling {name}()")

        if name in EARLY_EXIT_COMPARE:
            secret = [a for a in args[:2] if SECRET_NAME.search(_text(a))]
            if secret:
                self.add("C004", "CWE-208", call,
                         f"{name}() on secret data '{_text(secret[0])}' stops at the first "
                         f"difference, so its timing leaks how much matched",
                         "use a constant-time compare: CRYPTO_memcmp (OpenSSL), "
                         "sodium_memcmp (libsodium), or OR together every byte difference")

        if name in ALLOCATORS and len(args) > ALLOCATORS[name]:
            size = args[ALLOCATORS[name]]
            for n in [size] + list(_walk(size)):
                if n.kind.name == "BINARY_OPERATOR" and _binop(n) == "*":
                    operands = [_strip(k) for k in _children(n)]
                    if not all(k.kind.name == "INTEGER_LITERAL" for k in operands):
                        self.add("C005", "CWE-680", call,
                                 f"{name}() size '{_text(size)}' is a multiplication that can "
                                 f"overflow and allocate too little",
                                 "use calloc(count, size), which checks, or test "
                                 "count > SIZE_MAX / size first")
                        break

        if name in COMMAND_CALLS and args and not _is_literal_string(args[0]):
            self.add("C006", "CWE-78", call,
                     f"{name}() runs a command built at runtime",
                     "never pass outside text to a shell; use execv() with a fixed "
                     "program and an argument list")


# ------------------------------------------------------------------ SECRET taint (C007-C009)
def _is_secret_decl(c) -> bool:
    return any(k.kind.name == "ANNOTATE_ATTR" and k.spelling == "secret"
               for k in c.get_children())


class _SecretChecker:
    """Follow SECRET values through one function (assignments only).

    Simpler than the Torjane version on purpose: it does not follow secrets
    into other functions or through 'implicit flows' (assignments inside a
    secret branch), and, as in Torjane, a call's result counts as public."""

    HINTS = {
        "C007": "do not branch on secrets: combine with masks (r = (a & m) | (b & ~m)) "
                "and decide once at the end",
        "C008": "do not index with a secret: read every entry and select with a mask",
        "C009": "do not divide secrets: use multiply-and-shift (Barrett), as the "
                "KyberSlash fix did",
    }

    def __init__(self, checker: "_FunctionChecker", body):
        self.checker = checker
        self.body = body
        self.secret: Set[str] = {c.spelling for c in checker.fn.get_children()
                                 if c.kind.name == "PARM_DECL" and _is_secret_decl(c)}
        self.seen: Set[Tuple[str, int]] = set()

    def tainted(self, e) -> bool:
        kind = e.kind.name
        if kind == "DECL_REF_EXPR":
            return e.spelling in self.secret
        if kind == "CALL_EXPR":
            return False
        return any(self.tainted(k) for k in e.get_children())

    def _names(self, e) -> str:
        names = sorted({n.spelling for n in [e] + list(_walk(e))
                        if n.kind.name == "DECL_REF_EXPR" and n.spelling in self.secret})
        return ", ".join(f"'{n}'" for n in names)

    def run(self) -> None:
        nodes = list(_walk(self.body))
        for n in nodes:                         # 'SECRET int k = ...;' inside the body
            if n.kind.name == "VAR_DECL" and _is_secret_decl(n):
                self.secret.add(n.spelling)
        if not self.secret:
            return
        changed = True
        while changed:                          # spread taint until nothing changes
            changed = False
            for n in nodes:
                target, value = None, None
                if n.kind.name == "VAR_DECL":
                    inits = [k for k in n.get_children() if k.kind.is_expression()]
                    target, value = n.spelling, (inits[0] if inits else None)
                elif (n.kind.name == "COMPOUND_ASSIGNMENT_OPERATOR"
                      or (n.kind.name == "BINARY_OPERATOR" and _binop(n) == "=")):
                    kids = _children(n)
                    refs = [k for k in [kids[0]] + list(_walk(kids[0]))
                            if k.kind.name == "DECL_REF_EXPR"]
                    if refs:
                        target, value = refs[0].spelling, kids[1]
                if (target and value is not None and target not in self.secret
                        and self.tainted(value)):
                    self.secret.add(target)
                    changed = True
        for n in nodes:
            self._check(n)

    def _emit(self, rule, node, message) -> None:
        key = (rule, node.location.line)
        if key not in self.seen:
            self.seen.add(key)
            self.checker.add(rule, "CWE-208", node, message, self.HINTS[rule])

    def _check(self, n) -> None:
        kind = n.kind.name
        kids = _children(n)
        cond = None
        if kind in ("IF_STMT", "WHILE_STMT", "CONDITIONAL_OPERATOR") and kids:
            cond = kids[0]
        elif kind == "DO_STMT" and len(kids) > 1:
            cond = kids[1]
        elif kind == "FOR_STMT" and len(kids) > 1:
            parts = [k for k in kids[:-1] if k.kind.name != "DECL_STMT"]
            if any(self.tainted(p) for p in parts):
                self._emit("C007", n, f"loop condition depends on secret "
                           f"{', '.join(self._names(p) for p in parts if self.tainted(p))}")
        if cond is not None and self.tainted(cond):
            self._emit("C007", n, f"branch depends on secret {self._names(cond)}")
        if kind == "ARRAY_SUBSCRIPT_EXPR" and len(kids) == 2 and self.tainted(kids[1]):
            self._emit("C008", n, f"array index uses secret {self._names(kids[1])}")
        if kind in ("BINARY_OPERATOR", "COMPOUND_ASSIGNMENT_OPERATOR"):
            op = _binop(n)
            if op in ("/", "%", "/=", "%=") and any(self.tainted(k) for k in kids):
                self._emit("C009", n, f"'{op}' on secret {self._names(n)} takes a "
                           f"value-dependent time on many CPUs")


# ------------------------------------------------------------------ entry points
def analyze_c_file(path: str, include_dirs: Optional[List[str]] = None,
                   defines: Optional[List[str]] = None,
                   use_system_headers: bool = True) -> CReport:
    """Parse one C file with libclang and run every rule on it."""
    if not os.path.isfile(path):
        raise CAnalyzerError(f"'{path}' is not a file")
    if os.path.getsize(path) > MAX_C_BYTES:
        raise CAnalyzerError(f"'{path}' is larger than {MAX_C_BYTES} bytes")
    cindex = _cindex()

    args = ["-std=c11", "-ferror-limit=0"]
    for d in include_dirs or []:
        args += ["-I", d]
    for d in defines or []:
        if not re.fullmatch(r"[A-Za-z_]\w*(=[\w.-]*)?", d):     # plain NAME or NAME=VALUE
            raise CAnalyzerError(f"bad -D value: {d!r}")
        args.append("-D" + d)
    if use_system_headers:
        args += _system_include_args()

    try:
        tu = cindex.Index.create().parse(path, args=args)
    except cindex.TranslationUnitLoadError as exc:
        raise CAnalyzerError(f"clang could not parse '{path}': {exc}") from exc

    report = CReport(path)
    for d in tu.diagnostics:
        if d.severity >= cindex.Diagnostic.Error:
            report.parse_problems.append(f"line {d.location.line}: {d.spelling}")

    main_file = os.path.realpath(path)
    for fn in tu.cursor.get_children():
        # Only functions defined in THIS file (not in headers it includes).
        if (fn.kind.name != "FUNCTION_DECL" or not fn.is_definition()
                or fn.location.file is None
                or os.path.realpath(fn.location.file.name) != main_file):
            continue
        report.functions.append(fn.spelling)
        body = next((c for c in fn.get_children() if c.kind.name == "COMPOUND_STMT"), None)
        if body is not None:
            checker = _FunctionChecker(fn, report)
            checker.run(body)
            _SecretChecker(checker, body).run()
    report.findings.sort(key=lambda f: (f.line, f.column, f.rule))
    return report


def format_report(report: CReport, source: Optional[str] = None) -> str:
    """Human-readable report, with the offending line under each finding."""
    lines = source.splitlines() if source else []
    out = [f"C security check: {report.path}  "
           f"({len(report.functions)} function(s), {len(report.findings)} finding(s))"]
    for f in report.findings:
        out.append(f"\n[{f.rule} {f.cwe}] line {f.line} in {f.function}(): {f.message}")
        if 1 <= f.line <= len(lines):
            code = lines[f.line - 1].replace("\t", " ")
            out.append(f"    {code}")
            out.append("    " + " " * (max(f.column, 1) - 1) + "^")
        out.append(f"    fix: {f.hint}")
    if report.parse_problems:
        out.append(f"\nNote: clang reported {len(report.parse_problems)} problem(s), "
                   f"for example: {report.parse_problems[0]}")
        out.append("      Results are best-effort. Add -I for missing headers.")
    if not report.findings:
        out.append("\nNo findings. (These are heuristics: no findings is not proof of safety.)")
    return "\n".join(out)
