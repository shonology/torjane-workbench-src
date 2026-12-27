"""
c_backend.py - Phase 5b: translate Torjane into C, then into a native program.

Why a second backend?
  * Speed.  The bytecode VM is written in Python, so every instruction costs
    many CPU instructions.  The C version is compiled by GCC/Clang with -O2
    and typically runs 50-500x faster (see 'minicomp bench').  Hash-collision
    searches and lattice crypto need that speed.
  * Real binaries.  The output is an ordinary ELF/Mach-O/PE executable that
    you can open in Ghidra, run under gdb, or test with sanitizers - the same
    tools used on real-world software.

Design (deliberately simple and readable):
  * The C code is generated from the typed, optimized AST - one C statement
    per Torjane statement - so it is easy to compare side by side.
  * Every statement is preceded by   #line N "prog.tj"   so the C compiler's
    warnings, gdb, and Ghidra's debug info all point at the *Torjane* line.
  * The program keeps Torjane's safety rules.  Checks the VM does at run
    time are compiled in as small helper functions (the "runtime" below):
        int overflow           -> __builtin_*_overflow  (GCC/Clang)
        division by zero       -> mc_div / mc_mod
        shift amount           -> mc_shl_* / mc_shr_*
        array bounds           -> mc_idx_*
        recursion depth        -> mc_enter (same 1000-frame limit as the VM)
        requires / ensures     -> mc_require / mc_check
        assert                 -> mc_check
    So the native program stops with the *same* error message and line as
    the VM.  'minicomp bench' uses this to cross-check both backends
    (differential testing).

Security of the generator itself (it writes code that a compiler will read,
so it must not be possible to inject C through a Torjane program):
  * every user identifier is mangled to  v_<name>_<n>  or  f_<name>, using
    only [A-Za-z0-9_], so names can never collide with C keywords, libc
    functions, or our runtime (which uses the reserved prefix mc_)
  * string literals are written with every byte outside a safe set escaped
    as \\ooo octal, so quotes, backslashes, newlines and '??' trigraphs in a
    string cannot end the C literal early
  * the file name in #line is reduced to [A-Za-z0-9._-]
  * the C compiler is started with an argument list (never a shell string)

Evaluation order: C does not define the order in which the operands of '+'
(or the arguments of a call) are evaluated, but Torjane does (left first).
_in_order() below forces left-to-right order whenever it could matter, so
both backends print the same output and stop at the same error.
"""

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import ast_nodes as ast
from .codegen import assert_message, contract_message
from .mtypes import UNSIGNED_BITS, array_info, bits, is_unsigned

C_TYPES = {"int": "int64_t", "u8": "uint8_t", "u32": "uint32_t", "u64": "uint64_t",
           "bool": "bool", "string": "mc_str", "void": "void"}

# --------------------------------------------------------------------------
# The C runtime: small helpers that give the native program the same safety
# checks (and the same error messages) as the VM.  Every name starts with
# "mc_" so it cannot clash with mangled user names (v_..., f_...).
# --------------------------------------------------------------------------
C_RUNTIME = r"""
#if !defined(__GNUC__) && !defined(__clang__)
#error "MiniComp's C backend needs GCC or Clang (it uses __builtin_*_overflow)"
#endif
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef MC_MAX_DEPTH
#define MC_MAX_DEPTH 1000                      /* same limit as the VM */
#endif
#define MC_MAX_STRING 1000000                  /* max characters in one string */
#define MC_STRING_BUDGET (256LL * 1024 * 1024) /* total bytes for all strings */

typedef struct { const char *p; int64_t n; int64_t chars; } mc_str;  /* bytes, characters */

static int mc_depth = 1;                       /* <main> counts as one frame */
static int64_t mc_string_bytes = 0;

/* Stop the program with a Torjane runtime error (same text as the VM). */
__attribute__((noreturn, format(printf, 2, 3)))
static void mc_trap(int64_t line, const char *fmt, ...) {
    va_list ap;
    fflush(stdout);
    if (line > 0) fprintf(stderr, "[runtime] error at line %lld: ", (long long)line);
    else fprintf(stderr, "[runtime] error: ");          /* generated helper code */
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(2);
}

/* ---- contracts: requires / ensures / assert ----
   The message is printed with "%s", never used AS the format string, so a
   '%' inside a contract's text cannot become a format-string bug (CWE-134). */
static void mc_check(bool ok, const char *msg, int64_t line) {
    if (!ok) mc_trap(line, "%s", msg);
}
/* A failed 'requires' is the caller's fault, so also name the call site. */
static void mc_require(bool ok, const char *msg, int64_t line, int64_t caller) {
    if (!ok) mc_trap(line, "%s (called from line %lld)", msg, (long long)caller);
}

static void mc_enter(const char *name, int64_t line) {
    if (mc_depth >= MC_MAX_DEPTH)
        mc_trap(line, "maximum call depth of %d exceeded (runaway recursion in '%s'?)",
                MC_MAX_DEPTH, name);
    mc_depth++;
}

/* ---- checked signed 64-bit arithmetic ('int') ---- */
#define MC_OVERFLOW "integer overflow (result does not fit in 64 bits)"
static int64_t mc_add(int64_t a, int64_t b, int64_t line) {
    int64_t r; if (__builtin_add_overflow(a, b, &r)) mc_trap(line, MC_OVERFLOW); return r;
}
static int64_t mc_sub(int64_t a, int64_t b, int64_t line) {
    int64_t r; if (__builtin_sub_overflow(a, b, &r)) mc_trap(line, MC_OVERFLOW); return r;
}
static int64_t mc_mul(int64_t a, int64_t b, int64_t line) {
    int64_t r; if (__builtin_mul_overflow(a, b, &r)) mc_trap(line, MC_OVERFLOW); return r;
}
static int64_t mc_neg(int64_t a, int64_t line) {
    if (a == INT64_MIN) mc_trap(line, MC_OVERFLOW);
    return -a;
}
static int64_t mc_div(int64_t a, int64_t b, int64_t line) {
    if (b == 0) mc_trap(line, "division by zero");
    if (a == INT64_MIN && b == -1) mc_trap(line, MC_OVERFLOW);   /* would be UB in C */
    return a / b;                                                  /* truncates toward 0 */
}
static int64_t mc_mod(int64_t a, int64_t b, int64_t line) {
    if (b == 0) mc_trap(line, "modulo by zero");
    if (b == -1) return 0;                    /* INT64_MIN % -1 is UB in C */
    return a % b;
}
/* 'mod q' reduction (Torjane 2) for 0 <= x < q*q < 2^62, in constant time:
   a Barrett estimate with m = floor(2^64 / q) is at most one q too small, and
   the final correction uses a mask instead of a branch.  No division
   instruction is used, whatever the compiler and flags (see KyberSlash). */
static int64_t mc_modq(int64_t x, uint64_t q, uint64_t m) {
    uint64_t ux = (uint64_t)x;
    uint64_t t = (uint64_t)(((unsigned __int128)ux * m) >> 64);
    uint64_t r = ux - t * q;                      /* 0 <= r < 2q */
    r -= q & (0 - (uint64_t)(r >= q));
    return (int64_t)r;
}
static uint64_t mc_udiv(uint64_t a, uint64_t b, int64_t line) {
    if (b == 0) mc_trap(line, "division by zero");
    return a / b;
}
static uint64_t mc_umod(uint64_t a, uint64_t b, int64_t line) {
    if (b == 0) mc_trap(line, "modulo by zero");
    return a % b;
}

/* ---- shifts: an out-of-range amount is UB in C, an error in Torjane ---- */
static int64_t mc_shl_i(int64_t a, int64_t b, int64_t line) {
    if (b < 0 || b > 63)
        mc_trap(line, "shift amount %lld is out of range for int (must be 0..63)", (long long)b);
    if (a > (INT64_MAX >> b) || a < (INT64_MIN >> b)) mc_trap(line, MC_OVERFLOW);
    return (int64_t)((uint64_t)a << b);
}
static int64_t mc_shr_i(int64_t a, int64_t b, int64_t line) {
    if (b < 0 || b > 63)
        mc_trap(line, "shift amount %lld is out of range for int (must be 0..63)", (long long)b);
    return a >> b;                            /* arithmetic shift on GCC/Clang */
}
static uint64_t mc_shl_u(uint64_t a, uint64_t b, int w, const char *t, int64_t line) {
    if (b >= (uint64_t)w)
        mc_trap(line, "shift amount %llu is out of range for %s (must be 0..%d)",
                (unsigned long long)b, t, w - 1);
    return a << b;                            /* the caller casts, which drops high bits */
}
static uint64_t mc_shr_u(uint64_t a, uint64_t b, int w, const char *t, int64_t line) {
    if (b >= (uint64_t)w)
        mc_trap(line, "shift amount %llu is out of range for %s (must be 0..%d)",
                (unsigned long long)b, t, w - 1);
    return a >> b;
}
static uint64_t mc_mask(int w) { return w == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << w) - 1); }
static uint64_t mc_rotl(uint64_t x, uint64_t n, int w) {
    n %= (uint64_t)w;
    if (n == 0) return x;
    return ((x << n) | (x >> (w - n))) & mc_mask(w);
}
static uint64_t mc_rotr(uint64_t x, uint64_t n, int w) {
    n %= (uint64_t)w;
    if (n == 0) return x;
    return ((x >> n) | (x << (w - n))) & mc_mask(w);
}
static int64_t mc_u2i(uint64_t x) {           /* reinterpret bits, like 'as int' */
    int64_t r; memcpy(&r, &x, sizeof r); return r;
}

/* ---- array bounds checks ---- */
static int64_t mc_idx_s(int64_t i, int64_t n, int64_t line) {
    if (i < 0 || i >= n)
        mc_trap(line, "array index %lld is out of bounds for length %lld",
                (long long)i, (long long)n);
    return i;
}
static uint64_t mc_idx_u(uint64_t i, int64_t n, int64_t line) {
    if (i >= (uint64_t)n)
        mc_trap(line, "array index %llu is out of bounds for length %lld",
                (unsigned long long)i, (long long)n);
    return i;
}

/* ---- strings (immutable; memory is released when the program exits) ---- */
static char *mc_alloc(int64_t n, int64_t line) {
    mc_string_bytes += n + 1;
    if (mc_string_bytes > MC_STRING_BUDGET) mc_trap(line, "out of memory (string budget)");
    char *p = malloc((size_t)n + 1);
    if (!p) mc_trap(line, "out of memory");
    return p;
}
static mc_str mc_concat(mc_str a, mc_str b, int64_t line) {
    if (a.chars + b.chars > MC_MAX_STRING) mc_trap(line, "string too long");
    char *p = mc_alloc(a.n + b.n, line);
    memcpy(p, a.p, (size_t)a.n);
    memcpy(p + a.n, b.p, (size_t)b.n);
    p[a.n + b.n] = '\0';
    return (mc_str){p, a.n + b.n, a.chars + b.chars};
}
static bool mc_str_eq(mc_str a, mc_str b) {
    return a.n == b.n && memcmp(a.p, b.p, (size_t)a.n) == 0;
}
static mc_str mc_from_buf(const char *buf, int64_t line) {   /* ASCII text only */
    int64_t n = (int64_t)strlen(buf);
    char *p = mc_alloc(n, line);
    memcpy(p, buf, (size_t)n + 1);
    return (mc_str){p, n, n};
}
static mc_str mc_str_i(int64_t v, int64_t line) {
    char buf[32]; snprintf(buf, sizeof buf, "%" PRId64, v); return mc_from_buf(buf, line);
}
static mc_str mc_str_u(uint64_t v, int64_t line) {
    char buf[32]; snprintf(buf, sizeof buf, "%" PRIu64, v); return mc_from_buf(buf, line);
}
static mc_str mc_str_b(bool v, int64_t line) { return mc_from_buf(v ? "true" : "false", line); }
static mc_str mc_hex(uint64_t v, int digits, int64_t line) {
    char buf[32]; snprintf(buf, sizeof buf, "%0*" PRIx64, digits, v); return mc_from_buf(buf, line);
}
/* ascii(c): printable ASCII only, anything else becomes '.' (no control codes) */
static mc_str mc_ascii(int64_t c, int64_t line) {
    char buf[2] = { (c >= 32 && c <= 126) ? (char)c : '.', 0 }; return mc_from_buf(buf, line);
}
static void mc_print_str(mc_str s) { fwrite(s.p, 1, (size_t)s.n, stdout); fputc('\n', stdout); }
static void mc_print_i(int64_t v) { printf("%" PRId64 "\n", v); }
static void mc_print_u(uint64_t v) { printf("%" PRIu64 "\n", v); }
static void mc_print_b(bool v) { puts(v ? "true" : "false"); }
"""

_SAFE_STRING_BYTES = set(range(0x20, 0x7F)) - {ord('"'), ord("\\"), ord("?")}


def c_string_literal(text: str) -> str:
    """Encode text as a C string literal that cannot break out of its quotes."""
    out = []
    for byte in text.encode("utf-8"):
        out.append(chr(byte) if byte in _SAFE_STRING_BYTES else f"\\{byte:03o}")
    return '"' + "".join(out) + '"'


def _mangle(name: str) -> str:
    """Turn any Torjane identifier (even a Unicode one) into [A-Za-z0-9_]."""
    return "".join(c if (c.isascii() and (c.isalnum() or c == "_")) else f"_u{ord(c):x}_"
                   for c in name)


def safe_filename(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path)) or "program.tj"


# A line number that cannot occur in a real file; see _library_function.
_LIBRARY_LINE = 987_654_321


def _set_lines(node, line: int, seen=None) -> None:
    """Set the line of every SourceLocation under node (used on a copy)."""
    import dataclasses
    from .errors import SourceLocation
    if seen is None:
        seen = set()
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, (list, tuple)):
        for item in node:
            _set_lines(item, line, seen)
        return
    if not dataclasses.is_dataclass(node) or isinstance(node, SourceLocation):
        return
    for f in dataclasses.fields(node):
        value = getattr(node, f.name)
        if isinstance(value, SourceLocation):
            setattr(node, f.name, dataclasses.replace(value, line=line))
        elif isinstance(value, (list, tuple)) or dataclasses.is_dataclass(value):
            _set_lines(value, line, seen)


@dataclass
class CResult:
    code: str
    notes: List[str] = field(default_factory=list)   # anything worth telling the user


class CGenerator:
    def __init__(self, filename: str = "program.tj"):
        self.filename = safe_filename(filename)
        self.lines: List[str] = []
        self.indent = 0
        self.scopes: List[Dict[str, str]] = []
        self.counter = 0
        self.notes: List[str] = []
        self.fn: Optional[ast.FunctionDecl] = None
        self.temps = 0

    # ------------------------------------------------------------ evaluation order
    @staticmethod
    def _trivial(e: ast.Expr) -> bool:
        """Literals and variable names: reading them can't fail or print."""
        return isinstance(e, (ast.IntLiteral, ast.BoolLiteral, ast.StringLiteral, ast.Name))

    def _ctype(self, t: str) -> str:
        info = array_info(t)
        return f"{C_TYPES[info[0]]} *" if info else C_TYPES[t]

    def _in_order(self, nodes: List[ast.Expr], make) -> str:
        """Build an expression from operands that C must evaluate LEFT TO RIGHT.

        C leaves the order of 'f(a, b)' and 'a + b' unspecified, but Torjane
        defines it (left first), and it matters when both sides can print or
        fail.  When two or more operands are non-trivial we evaluate them into
        temporaries inside a GNU statement expression  ({ ...; result; })
        which GCC and Clang support.  Simple cases stay as plain C.
        """
        codes = [self.expr(n) for n in nodes]
        if sum(not self._trivial(n) for n in nodes) < 2:
            return make(codes)
        decls, names = [], []
        for n, code in zip(nodes, codes):
            if self._trivial(n):
                names.append(code)
                continue
            self.temps += 1
            name = f"mc_e{self.temps}"
            decls.append(f"{self._ctype(n.type)} {name} = {code};")
            names.append(name)
        return "({ " + " ".join(decls) + " " + make(names) + "; })"

    # ------------------------------------------------------------ output
    def w(self, text: str) -> None:
        self.lines.append("    " * self.indent + text)

    def line_directive(self, line: int) -> None:
        if 0 < line != _LIBRARY_LINE:
            self.lines.append(f'#line {line} "{self.filename}"')

    # ------------------------------------------------------------ names
    def declare(self, name: str) -> str:
        self.counter += 1
        cname = f"v_{_mangle(name)}_{self.counter}"
        self.scopes[-1][name] = cname
        return cname

    def resolve(self, name: str) -> str:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        raise KeyError(name)      # the semantic checker guarantees this never happens

    @staticmethod
    def fname(name: str) -> str:
        return f"f_{_mangle(name)}"

    # ------------------------------------------------------------ program
    def generate(self, program: ast.Program) -> CResult:
        self.lines = [f"/* Generated by MiniComp from {self.filename}. Do not edit:",
                      "   change the .tj file and regenerate instead. */"]
        self.lines += C_RUNTIME.strip("\n").splitlines()
        self.lines.append("")
        self.lines.append("/* ---- prototypes (functions may call each other in any order) ---- */")
        self.user_functions = {fn.name for fn in program.functions}
        for fn in program.functions:
            self.lines.append(self._signature(fn) + ";")
        for fn in program.functions:
            self._function(fn)
        self.lines.append("")
        self.lines.append("int main(void) {")
        self.indent = 1
        self.scopes = [{}]
        self.fn = None
        for s in program.statements:
            self.stmt(s)
        self.w("return 0;")
        self.indent = 0
        self.lines.append("}")
        return CResult("\n".join(self.lines) + "\n", self.notes)

    def _param(self, p: ast.Param) -> str:
        info = array_info(p.type)
        cname = self.declare(p.name)
        if info:   # arrays are passed by reference, like C
            self.array_lengths[cname] = info[1]
            return f"{C_TYPES[info[0]]} *{cname}"
        return f"{C_TYPES[p.type]} {cname}"

    def _signature(self, fn: ast.FunctionDecl) -> str:
        self.scopes = [{}]
        self.counter = 0
        params = ["int64_t mc_line"] + [self._param(p) for p in fn.params]
        return f"static {C_TYPES[fn.return_type]} {self.fname(fn.name)}({', '.join(params)})"

    def _function(self, fn: ast.FunctionDecl) -> None:
        if fn.library:
            return self._library_function(fn)
        self.fn = fn
        self.lines.append("")
        self.line_directive(fn.location.line)
        self.lines.append(self._signature(fn) + " {")   # re-declares params in a new scope
        self.indent = 1
        self.w(f"mc_enter({c_string_literal(fn.name)}, mc_line);")
        for clause in fn.requires:            # checked before the body runs
            self.line_directive(clause.location.line)
            self.w(f"mc_require({self.expr(clause.condition)}, "
                   f"{c_string_literal(contract_message(fn.name, clause))}, "
                   f"{clause.location.line}, mc_line);")
        self.scopes.append({})
        for s in fn.body.body:
            self.stmt(s)
        self.scopes.pop()
        if fn.return_type == "void":
            self._ensures()                   # falling off the end also returns
            self.w("mc_depth--;")
        else:
            # The semantic checker proved every path returns; this keeps the
            # C compiler from warning, and fails safely if that were wrong.
            self.w("mc_trap(mc_line, \"function ended without return\");")
        self.indent = 0
        self.lines.append("}")

    def _library_function(self, fn: ast.FunctionDecl) -> None:
        """Code from `use NAME`: its line numbers belong to the library file,
        not to the user's program.  Every line number in it is replaced by
        mc_line, the line of the user's call, so errors point there (the VM
        does the same)."""
        import copy
        import dataclasses
        twin = copy.deepcopy(fn)
        _set_lines(twin, _LIBRARY_LINE)
        twin.library = ""
        start = len(self.lines)
        self._function(twin)
        marker = str(_LIBRARY_LINE)
        self.lines[start:] = [line.replace(marker, "mc_line") for line in self.lines[start:]]

    # ------------------------------------------------------------ statements
    def stmt(self, s: ast.Stmt) -> None:
        self.line_directive(s.location.line)
        if isinstance(s, ast.LetStmt):
            self._let(s)
        elif isinstance(s, ast.AssignStmt):
            self._assign(s)
        elif isinstance(s, ast.IndexAssignStmt):
            arr = self.resolve(s.name)
            index = self._index(s.index, self._array_len(s.name), s.location.line)
            if self._trivial(s.index) or self._trivial(s.value):
                self.w(f"{arr}[{index}] = {self.expr(s.value)};")
            else:   # index first, then value (C would leave this order open)
                elem = C_TYPES[s.value.type]
                self.w(f"{{ int64_t mc_i = (int64_t){index}; {elem} mc_v = {self.expr(s.value)}; "
                       f"{arr}[mc_i] = mc_v; }}")
        elif isinstance(s, ast.PrintStmt):
            self._print(s.value)
        elif isinstance(s, ast.ExprStmt):
            self.w(f"(void)({self.expr(s.expr)});")
        elif isinstance(s, ast.ReturnStmt):
            if s.value is None:
                self._ensures()
                self.w("mc_depth--;")
                self.w("return;")
            else:
                rtype = C_TYPES[self.fn.return_type]
                self.w("{")
                self.indent += 1
                self.w(f"{rtype} mc_r = {self.expr(s.value)};")
                self._ensures()               # 'result' is mc_r here
                self.w("mc_depth--;")
                self.w("return mc_r;")
                self.indent -= 1
                self.w("}")
        elif isinstance(s, ast.AssertStmt):
            self.w(f"mc_check({self.expr(s.condition)}, "
                   f"{c_string_literal(assert_message(s))}, {s.location.line});")
        elif isinstance(s, ast.Block):
            self.w("{")
            self._body(s.body)
            self.w("}")
        elif isinstance(s, ast.IfStmt):
            self._if(s, prefix="if")
        elif isinstance(s, ast.WhileStmt):
            self.w(f"while ({self.expr(s.condition)}) {{")
            self._body(s.body.body)
            self.w("}")
        else:
            raise TypeError(f"unknown statement {type(s).__name__}")

    def _ensures(self) -> None:
        """Check the current function's 'ensures' clauses just before it
        returns.  Inside them, 'result' is the C variable mc_r."""
        if self.fn is None or not self.fn.ensures:
            return
        self.scopes.append({"result": "mc_r"} if self.fn.return_type != "void" else {})
        for clause in self.fn.ensures:
            self.w(f"mc_check({self.expr(clause.condition)}, "
                   f"{c_string_literal(contract_message(self.fn.name, clause))}, "
                   f"{clause.location.line});")
        self.scopes.pop()

    def _body(self, stmts: List[ast.Stmt]) -> None:
        self.indent += 1
        self.scopes.append({})
        for inner in stmts:
            self.stmt(inner)
        self.scopes.pop()
        self.indent -= 1

    def _if(self, s: ast.IfStmt, prefix: str) -> None:
        self.w(f"{prefix} ({self.expr(s.condition)}) {{")
        self._body(s.then_block.body)
        if isinstance(s.else_block, ast.IfStmt):          # else if ...
            self.w("} else {")
            self.indent += 1
            self.stmt(s.else_block)
            self.indent -= 1
            self.w("}")
        elif s.else_block is not None:
            self.w("} else {")
            self._body(s.else_block.body)
            self.w("}")
        else:
            self.w("}")

    def _array_len(self, name: str) -> int:
        # Look the declared type up from our own record of array variables.
        return self.array_lengths[self.resolve(name)]

    @property
    def array_lengths(self) -> Dict[str, int]:
        if not hasattr(self, "_array_lengths"):
            self._array_lengths: Dict[str, int] = {}
        return self._array_lengths

    def _fill_array(self, target: str, value: ast.Expr, elem: str, length: int) -> None:
        """Write the elements of an array literal / repeat / copy into `target`."""
        if isinstance(value, ast.ArrayLiteral):
            for i, x in enumerate(value.elements):          # left to right, like the VM
                self.w(f"{target}[{i}] = {self.expr(x)};")
        elif isinstance(value, ast.ArrayRepeat):
            self.w(f"{{ {C_TYPES[elem]} mc_f = {self.expr(value.value)};")
            self.w(f"  for (int64_t mc_i = 0; mc_i < {length}; mc_i++) {target}[mc_i] = mc_f; }}")
        else:                                                # copy another array
            self.w(f"memmove({target}, {self.expr(value)}, sizeof({C_TYPES[elem]}) * {length});")

    def _let(self, s: ast.LetStmt) -> None:
        var_type = s.declared_type or s.value.type
        info = array_info(var_type)
        if info is None:
            value = self.expr(s.value)                 # evaluate before declaring
            self.w(f"{C_TYPES[var_type]} {self.declare(s.name)} = {value};")
            return
        elem, length = info
        ctype = C_TYPES[elem]
        v = s.value
        if isinstance(v, ast.ArrayLiteral) and all(
                isinstance(x, (ast.IntLiteral, ast.BoolLiteral)) for x in v.elements):
            values = ", ".join(self.expr(x) for x in v.elements)
            cname = self.declare(s.name)
            self.w(f"{ctype} {cname}[{length}] = {{{values}}};")
        elif (isinstance(v, ast.ArrayRepeat) and isinstance(v.value, (ast.IntLiteral,
                                                                       ast.BoolLiteral))
              and not v.value.value):
            cname = self.declare(s.name)
            self.w(f"{ctype} {cname}[{length}] = {{0}};")
        else:
            # Build into a temporary first so that 'let a = [a[1], a[0]];'
            # still reads the *outer* a while filling.
            self.w(f"{ctype} mc_tmp_{self.counter + 1}[{length}];")
            tmp = f"mc_tmp_{self.counter + 1}"
            self.counter += 1
            self._fill_array(tmp, v, elem, length)
            cname = self.declare(s.name)
            self.w(f"{ctype} {cname}[{length}];")
            self.w(f"memcpy({cname}, {tmp}, sizeof {tmp});")
        self.array_lengths[cname] = length

    def _assign(self, s: ast.AssignStmt) -> None:
        target = self.resolve(s.name)
        info = array_info(s.value.type)
        if info is None:
            self.w(f"{target} = {self.expr(s.value)};")
            return
        elem, length = info
        if isinstance(s.value, (ast.ArrayLiteral, ast.ArrayRepeat)):
            # Fill a temporary first: 'a = [a[1], a[0]];' must read the old a.
            self.w("{")
            self.indent += 1
            self.w(f"{C_TYPES[elem]} mc_t[{length}];")
            self._fill_array("mc_t", s.value, elem, length)
            self.w(f"memcpy({target}, mc_t, sizeof mc_t);")
            self.indent -= 1
            self.w("}")
        else:
            self._fill_array(target, s.value, elem, length)

    def _print(self, value: ast.Expr) -> None:
        t = value.type
        info = array_info(t)
        if info:
            elem, length = info
            fmt = {"int": '"%" PRId64', "bool": None}.get(elem, '"%" PRIu64')
            cast = "(int64_t)" if elem == "int" else "(uint64_t)"
            item = (f'fputs({self.expr(value)}[mc_i] ? "true" : "false", stdout)' if elem == "bool"
                    else f"printf({fmt}, {cast}{self.expr(value)}[mc_i])")
            self.w(f'{{ fputs("[", stdout); for (int64_t mc_i = 0; mc_i < {length}; mc_i++) '
                   f'{{ if (mc_i) fputs(", ", stdout); {item}; }} fputs("]\\n", stdout); }}')
            return
        printer = {"string": "mc_print_str", "bool": "mc_print_b", "int": "mc_print_i"}.get(
            t, "mc_print_u")
        self.w(f"{printer}({self.expr(value)});")

    # ------------------------------------------------------------ expressions
    def _index(self, index: ast.Expr, length: int, line: int) -> str:
        helper = "mc_idx_u" if is_unsigned(index.type) else "mc_idx_s"
        return f"{helper}({self.expr(index)}, {length}, {line})"

    def _literal(self, e: ast.IntLiteral) -> str:
        t = e.type or "int"
        if t == "int":
            return f"INT64_C({e.value})"
        if t == "u64":
            return f"UINT64_C({e.value})"
        return f"(({C_TYPES[t]}){e.value}u)"

    def expr(self, e: ast.Expr) -> str:
        line = e.location.line
        if isinstance(e, ast.IntLiteral):
            return self._literal(e)
        if isinstance(e, ast.BoolLiteral):
            return "true" if e.value else "false"
        if isinstance(e, ast.StringLiteral):
            return (f"((mc_str){{{c_string_literal(e.value)}, "
                    f"{len(e.value.encode('utf-8'))}, {len(e.value)}}})")
        if isinstance(e, ast.Name):
            return self.resolve(e.ident)
        if isinstance(e, ast.Unary):
            x = self.expr(e.operand)
            if e.op == "-":
                return f"mc_neg({x}, {line})"
            if e.op == "not":
                return f"(!{x})"
            return f"(({C_TYPES[e.type]})~{x})"
        if isinstance(e, ast.Cast):
            x = self.expr(e.value)
            src, dst = e.value.type, e.target
            if src == "bool":
                return f"(({C_TYPES[dst]})({x} ? 1 : 0))"
            if dst == "int" and src == "u64":
                return f"mc_u2i({x})"
            return f"(({C_TYPES[dst]}){x})"
        if isinstance(e, ast.Index):
            info = array_info(e.array.type)
            return f"{self.expr(e.array)}[{self._index(e.index, info[1], line)}]"
        if isinstance(e, ast.Binary):
            return self._binary(e, line)
        if isinstance(e, ast.Call):
            return self._call(e, line)
        raise TypeError(f"unknown expression {type(e).__name__}")

    def _binary(self, e: ast.Binary, line: int) -> str:
        if e.op in ("and", "or"):        # C's && and || already run left to right
            return (f"({self.expr(e.left)} {'&&' if e.op == 'and' else '||'} "
                    f"{self.expr(e.right)})")
        return self._in_order([e.left, e.right], lambda c: self._binary_op(e, c[0], c[1], line))

    def _binary_op(self, e: ast.Binary, a: str, b: str, line: int) -> str:
        op, t = e.op, e.type
        lt = e.left.type
        if lt == "string":
            if op == "+":
                return f"mc_concat({a}, {b}, {line})"
            return f"({'' if op == '==' else '!'}mc_str_eq({a}, {b}))"
        if op in ("==", "!=", "<", "<=", ">", ">="):
            return f"({a} {op} {b})"
        if t == "int" and op == "%" and getattr(e, "ct_mod", 0):
            q = e.ct_mod
            return f"mc_modq({a}, {q}u, {(1 << 64) // q}u)"
        if t == "int":
            helper = {"+": "mc_add", "-": "mc_sub", "*": "mc_mul", "/": "mc_div",
                      "%": "mc_mod", "<<": "mc_shl_i", ">>": "mc_shr_i"}.get(op)
            if helper:
                return f"{helper}({a}, {b}, {line})"
            return f"({a} {op} {b})"                       # & | ^ are always safe
        # Unsigned: compute in uint64_t (no signed promotion surprises), then
        # cast back to the narrow type, which wraps exactly like the VM.
        ct, w = C_TYPES[t], UNSIGNED_BITS[t]
        if op in ("+", "-", "*", "&", "|", "^"):
            return f"(({ct})((uint64_t)({a}) {op} (uint64_t)({b})))"
        if op in ("/", "%"):
            helper = "mc_udiv" if op == "/" else "mc_umod"
            return f"(({ct}){helper}({a}, {b}, {line}))"
        helper = "mc_shl_u" if op == "<<" else "mc_shr_u"
        return f'(({ct}){helper}({a}, {b}, {w}, "{t}", {line}))'

    def _call(self, e: ast.Call, line: int) -> str:
        return self._in_order(e.args, lambda args: self._call_with(e, args, line))

    def _call_with(self, e: ast.Call, args: List[str], line: int) -> str:
        if e.callee == "len":
            info = array_info(e.args[0].type)
            return f"INT64_C({info[1]})" if info else f"(({args[0]}).chars)"
        if e.callee == "str":
            t = e.args[0].type
            if t == "bool":
                return f"mc_str_b({args[0]}, {line})"
            if t == "int":
                return f"mc_str_i({args[0]}, {line})"
            return f"mc_str_u((uint64_t)({args[0]}), {line})"
        if e.callee == "ascii" and e.callee not in getattr(self, "user_functions", ()):
            t = e.args[0].type
            cast = "(int64_t)" if t == "int" else "(int64_t)(uint64_t)"
            return f"mc_ascii({cast}({args[0]}), {line})"
        if e.callee == "hex":
            t = e.args[0].type
            return f"mc_hex((uint64_t)({args[0]}), {bits(t) // 4}, {line})"
        if e.callee in ("ct_equal", "ct_select", "ct_lookup") and \
                e.callee not in getattr(self, "user_functions", ()):
            return self._ct_call(e, args, line)
        if e.callee in ("rotl", "rotr"):
            t = e.type
            return (f"(({C_TYPES[t]})mc_{e.callee}((uint64_t)({args[0]}), "
                    f"(uint64_t)({args[1]}), {UNSIGNED_BITS[t]}))")
        return f"{self.fname(e.callee)}({', '.join([str(line)] + args)})"


    def _ct_call(self, e: ast.Call, args: List[str], line: int) -> str:
        """Branch-free C for the constant-time builtins.  Every element is
        read every time, and choices are made with masks, never with 'if'."""
        if e.callee == "ct_equal":
            n = array_info(e.args[0].type)[1]
            return ("({ uint64_t mc_d = 0; "
                    f"for (int64_t mc_k = 0; mc_k < {n}; mc_k++) "
                    f"mc_d |= (uint64_t)({args[0]}[mc_k]) ^ (uint64_t)({args[1]}[mc_k]); "
                    "(bool)(mc_d == 0); })")
        if e.callee == "ct_select":
            ct = C_TYPES[e.type]
            return (f"({{ uint64_t mc_m = 0 - (uint64_t)(bool)({args[0]}); "
                    f"uint64_t mc_a = (uint64_t)({args[1]}), mc_b = (uint64_t)({args[2]}); "
                    f"({ct})(mc_b ^ ((mc_a ^ mc_b) & mc_m)); }})")
        info = array_info(e.args[0].type)                         # ct_lookup
        ct, n = C_TYPES[info[0]], info[1]
        index = f"mc_idx_u({args[1]}, {n}, {line})" if is_unsigned(e.args[1].type) \
            else f"mc_idx_s({args[1]}, {n}, {line})"
        return (f"({{ int64_t mc_i = {index}; uint64_t mc_r = 0; "
                f"for (int64_t mc_k = 0; mc_k < {n}; mc_k++) "
                f"mc_r |= (uint64_t)({args[0]}[mc_k]) & (0 - (uint64_t)(mc_k == mc_i)); "
                f"({ct})mc_r; }})")


class CUnsupported(ValueError):
    """The program uses something the C backend cannot translate yet."""


def _uses_big(program: ast.Program) -> bool:
    from .modlower import _all_nodes
    for fn in program.functions:
        if "big" in [p.type for p in fn.params] + [fn.return_type] or \
                any(array_info(p.type) and array_info(p.type)[0] == "big" for p in fn.params):
            return True
    for node in _all_nodes(program):
        t = getattr(node, "type", None) or getattr(node, "declared_type", None)
        if t == "big" or (isinstance(t, str) and t.startswith("[big;")):
            return True
    return False


def generate_c(program: ast.Program, filename: str = "program.tj") -> CResult:
    if _uses_big(program):
        raise CUnsupported("the C backend does not support 'big' integers yet; "
                           "use 'run' (the VM) for this program")
    return CGenerator(filename).generate(program)


# ==========================================================================
# Building a native executable
# ==========================================================================
WARNING_FLAGS = ["-Wall", "-Wextra", "-Wno-unused-variable", "-Wno-unused-but-set-variable",
                 "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-type-limits"]
HARDENING_FLAGS = ["-fstack-protector-strong", "-D_FORTIFY_SOURCE=2"]
SANITIZER_FLAGS = ["-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                   "-fno-sanitize-recover=all"]


def find_c_compiler(preferred: Optional[str] = None) -> Optional[str]:
    """Return the full path of a C compiler: $CC (if it is a plain program
    name or path), then cc, gcc, clang.  Never runs anything through a shell."""
    candidates = [preferred, os.environ.get("CC"), "cc", "gcc", "clang"]
    for name in candidates:
        if name and re.fullmatch(r"[\w./\\:+-]+", name):   # no spaces or shell syntax
            path = shutil.which(name)
            if path:
                return path
    return None


@dataclass
class BuildResult:
    ok: bool
    output_path: str
    compiler: Optional[str]
    command: List[str]
    log: str


def build_native(c_code: str, output_path: str, compiler: Optional[str] = None,
                 sanitize: bool = False, opt_level: str = "-O2",
                 keep_c_path: Optional[str] = None, timeout: int = 300) -> BuildResult:
    """Compile C source into an executable at `output_path`."""
    cc = find_c_compiler(compiler)
    if cc is None:
        return BuildResult(False, output_path, None, [],
                           "no C compiler found. Install GCC or Clang "
                           "(Linux: sudo apt install build-essential; macOS: "
                           "xcode-select --install; Windows: MSYS2 or WSL), or set CC.")
    with tempfile.TemporaryDirectory(prefix="minicomp-") as tmp:   # private (0700) dir
        # Absolute paths: a name starting with '-' must never look like a compiler option.
        c_path = os.path.abspath(keep_c_path or os.path.join(tmp, "program.c"))
        output_path = os.path.abspath(output_path)
        with open(c_path, "w", encoding="utf-8") as f:
            f.write(c_code)
        flags = ["-std=c11", "-g"] + WARNING_FLAGS
        flags += SANITIZER_FLAGS if sanitize else [opt_level] + HARDENING_FLAGS
        command = [cc] + flags + ["-o", output_path, c_path]
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return BuildResult(False, output_path, cc, command, "C compiler timed out")
        except OSError as exc:
            return BuildResult(False, output_path, cc, command, f"cannot run compiler: {exc}")
    log = (proc.stdout + proc.stderr).strip()
    return BuildResult(proc.returncode == 0, output_path, cc, command, log)
