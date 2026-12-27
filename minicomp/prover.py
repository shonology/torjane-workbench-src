"""
prover.py - prove Torjane contracts and safety checks with the Z3 solver.

What it does
------------
The VM checks contracts and array bounds while the program RUNS, for the
inputs you happened to try.  This module checks them for ALL inputs, before
the program runs.  It turns each function into logic formulas and asks Z3,
an SMT solver from Microsoft Research (`pip install z3-solver`):

    "Is there ANY input that satisfies the 'requires' and breaks a check?"

    unsat (no such input)  -> PROVED: the check can never fail
    sat   (here is one)    -> COUNTEREXAMPLE: real inputs that break it
    timeout / unsupported  -> UNKNOWN: we could not decide (said honestly)

The checks ("proof obligations") for every function:

    index      every a[i] has 0 <= i < len(a)                       (CWE-125/787)
    division   every / and % has a divisor that is not 0            (CWE-369)
    overflow   every int + - * stays inside 64 bits                 (CWE-190)
    shift      every << >> shifts by less than the bit width        (CWE-1335)
    assert     every 'assert' holds
    ensures    every 'ensures' holds at every 'return'
    requires   every call to another function meets ITS 'requires'

How (symbolic execution, kept simple)
-------------------------------------
Parameters become unknowns (Z3 variables).  We walk the body once per path,
building expressions instead of values.  At an 'if' we follow both branches,
each with its condition added to the "path condition".  A call to another
user function is replaced by its contract: we check its 'requires' and
assume its 'ensures' (this is how Dafny and Rattle work, and it is why
contracts make proofs scale).

Honest limits
-------------
* Loops are UNROLLED up to --unroll times (default 20).  A loop that may run
  longer makes the result "proved up to N iterations", not a full proof.
  A full proof needs loop invariants, which Torjane does not have yet.
* Strings and print are ignored (they cannot break the checks above).
* Arrays passed to another user function may be changed by it, so we forget
  their contents after the call.
* A counterexample is always real (Z3 found concrete inputs), but run it to
  see it: `python -m minicomp run` with those values.
"""

from __future__ import annotations

import copy
import gc
import hashlib
import json
import threading
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

from . import ast_nodes as ast
from .mtypes import INT_MAX, INT_MIN, UNSIGNED_BITS, array_info

DEFAULT_UNROLL = None       # None = automatic: a bit more than the largest array
MIN_UNROLL = 20
MAX_AUTO_UNROLL = 300
MAX_PATHS = 4000            # stop exploring a function after this many paths
QUERY_TIMEOUT_MS = 5000     # per solver question


class ProverError(Exception):
    """z3 is missing, or the program cannot be analysed."""


class _Unsupported(Exception):
    """This function uses something the prover does not model."""


def _z3():
    try:
        import z3
    except ImportError as exc:
        raise ProverError("proofs need the Z3 solver: pip install z3-solver") from exc
    return z3


def available() -> bool:
    try:
        _z3()
        return True
    except ProverError:
        return False


# ------------------------------------------------------------------ results
@dataclass
class Obligation:
    kind: str                     # index, division, overflow, shift, assert, ensures, requires
    line: int
    what: str                     # short description, e.g. "buf[i] in bounds"
    status: str = "proved"        # proved | counterexample | unknown
    counterexample: Dict[str, str] = field(default_factory=dict)
    note: str = ""


@dataclass
class FunctionProof:
    name: str
    line: int
    obligations: List[Obligation] = field(default_factory=list)
    bounded: bool = False         # some loop hit the unroll limit
    unroll: int = 0               # how many times loops were unrolled
    unsupported: str = ""         # why the function could not be analysed

    @property
    def verdict(self) -> str:
        if self.unsupported:
            return "unknown"
        if any(o.status == "counterexample" for o in self.obligations):
            return "counterexample"
        if any(o.status == "unknown" for o in self.obligations):
            return "unknown"
        return "bounded" if self.bounded else "proved"


# ------------------------------------------------------------------ symbolic state
class _Path:
    """One path through a function: variables -> Z3 expressions, plus the
    conditions that must hold to be on this path."""

    def __init__(self, env: Dict[str, object], cond: list):
        self.env = env
        self.cond = cond
        self.done = False         # a 'return' ended this path

    def fork(self, extra) -> "_Path":
        return _Path(dict(self.env), self.cond + [extra])


class _FunctionProver:
    def __init__(self, fn: ast.FunctionDecl, functions: Dict[str, ast.FunctionDecl],
                 unroll: int):
        self.z3 = _z3()
        self.fn = fn
        self.functions = functions
        self.unroll = unroll
        self.proof = FunctionProof(fn.name, fn.location.line)
        self.params: List[Tuple[str, str, object]] = []   # (name, type, z3 symbol)
        self.paths_seen = 0
        self._fresh = 0
        self._seen: Dict[Tuple[str, int, str], Obligation] = {}
        # Variable name -> Torjane type (types never change, so one map is enough).
        self.var_types: Dict[str, str] = {p.name: p.type for p in fn.params}

    # --- Z3 sorts and values for Torjane types
    def sort(self, t: str):
        z3 = self.z3
        if t == "int":
            return z3.IntSort()
        if t == "bool":
            return z3.BoolSort()
        if t == "string":
            return z3.StringSort()          # text is modelled, but never checked
        if t in UNSIGNED_BITS:
            return z3.BitVecSort(UNSIGNED_BITS[t])
        info = array_info(t)
        if info:
            return z3.ArraySort(z3.IntSort(), self.sort(info[0]))
        raise _Unsupported(f"type {t} is not modelled")

    def fresh(self, name: str, t: str):
        self._fresh += 1
        return self.z3.Const(f"{name}!{self._fresh}", self.sort(t))

    def int_range(self, v):
        return self.z3.And(v >= INT_MIN, v <= INT_MAX)

    # --- proof obligations
    def check(self, path: _Path, prop, kind: str, line: int, what: str) -> None:
        """Can `prop` be false on this path (with the requires assumed)?"""
        z3 = self.z3
        key = (kind, line, what)
        ob = self._seen.get(key)
        if ob is None:
            ob = Obligation(kind, line, what)
            self._seen[key] = ob
            self.proof.obligations.append(ob)
        if ob.status == "counterexample":
            return                       # already broken; one example is enough
        s = z3.Solver()
        s.set("timeout", QUERY_TIMEOUT_MS)
        s.add(*path.cond)
        s.add(z3.Not(prop))
        answer = s.check()
        if answer == z3.sat:
            ob.status = "counterexample"
            # Prefer a small, readable example (|x| <= 1000) when one exists.
            small = [z3.And(sym >= -1000, sym <= 1000)
                     for _n, t, sym in self.params if t == "int"]
            if small:
                s.push()
                s.add(*small)
                if s.check() != z3.sat:
                    s.pop()
                    s.check()
            ob.counterexample = self._model(s.model())
        elif answer == z3.unknown and ob.status == "proved":
            ob.status = "unknown"
            ob.note = "the solver timed out or gave up"
        path.cond.append(prop)           # after the check, the property holds

    def _model(self, m) -> Dict[str, str]:
        """The breaking inputs.  Arrays are shown only when there is nothing
        else, because their contents rarely matter for these checks."""
        z3 = self.z3
        out = {}
        scalars = [x for x in self.params if not array_info(x[1])]
        for name, t, sym in (scalars or self.params):
            info = array_info(t)
            if info:
                vals = [m.eval(z3.Select(sym, i), model_completion=True) for i in range(info[1])]
                shown = ", ".join(str(v) for v in vals[:8])
                out[name] = f"[{shown}{', ...' if info[1] > 8 else ''}]"
            else:
                out[name] = str(m.eval(sym, model_completion=True))
        return out

    def feasible(self, cond: list) -> bool:
        s = self.z3.Solver()
        s.set("timeout", QUERY_TIMEOUT_MS)
        s.add(*cond)
        return s.check() != self.z3.unsat

    # --- entry
    def run(self) -> FunctionProof:
        z3 = self.z3
        try:
            env, cond = {}, []
            for p in self.fn.params:
                sym = self.z3.Const(p.name, self.sort(p.type))
                self.params.append((p.name, p.type, sym))
                env[p.name] = sym
                if p.type == "int":
                    cond.append(self.int_range(sym))
                info = array_info(p.type)
                if info and info[0] == "int":
                    # Every element of an int array is a 64-bit int too (otherwise
                    # Z3 could "break" code with values no program can hold).
                    cond += [self.int_range(z3.Select(sym, k)) for k in range(info[1])]
            start = _Path(env, cond)
            for clause in self.fn.requires:       # assume what the caller promised
                start.cond.append(self.expr(clause.condition, start))
            self.block(self.fn.body.body, [start])
        except _Unsupported as exc:
            self.proof.unsupported = str(exc)
        except z3.Z3Exception as exc:
            self.proof.unsupported = f"solver error: {exc}"
        return self.proof

    # --- statements: each takes and returns a list of live paths
    def block(self, stmts: List[ast.Stmt], paths: List[_Path]) -> List[_Path]:
        for s in stmts:
            live = [p for p in paths if not p.done]
            if not live:
                break
            out = []
            for p in live:
                out.extend(self.stmt(s, p))
            paths = out + [p for p in paths if p.done]
            self.paths_seen += len(out)
            if self.paths_seen > MAX_PATHS:
                raise _Unsupported(f"more than {MAX_PATHS} paths; split the function")
        return paths

    def stmt(self, s: ast.Stmt, p: _Path) -> List[_Path]:
        z3 = self.z3
        if isinstance(s, ast.LetStmt) or isinstance(s, ast.AssignStmt):
            if isinstance(s, ast.LetStmt):
                self.var_types[s.name] = s.declared_type or s.value.type
            p.env[s.name] = self.expr(s.value, p)
            return [p]
        if isinstance(s, ast.IndexAssignStmt):
            arr = p.env[s.name]
            i = self.expr(s.index, p)
            self._bounds(p, s.name, arr, i, s.location.line)
            p.env[s.name] = z3.Store(arr, i, self.expr(s.value, p))
            return [p]
        if isinstance(s, ast.PrintStmt):
            return [p]                                 # output cannot break a check
        if isinstance(s, ast.ExprStmt):
            self.expr(s.expr, p)
            return [p]
        if isinstance(s, ast.AssertStmt):
            self.check(p, self.expr(s.condition, p), "assert", s.location.line,
                       f"assert {s.text}")
            return [p]
        if isinstance(s, ast.ReturnStmt):
            if s.value is not None:
                p.env["result"] = self.expr(s.value, p)
            for clause in self.fn.ensures:
                self.check(p, self.expr(clause.condition, p), "ensures",
                           s.location.line, f"ensures {clause.text}")
            p.done = True
            return [p]
        if isinstance(s, ast.Block):
            return self.block(s.body, [p])
        if isinstance(s, ast.IfStmt):
            c = self.expr(s.condition, p)
            out = []
            yes = p.fork(c)
            if self.feasible(yes.cond):
                out += self.block([s.then_block], [yes])
            no = p.fork(z3.Not(c))
            if self.feasible(no.cond):
                out += self.block([s.else_block], [no]) if s.else_block else [no]
            return out
        if isinstance(s, ast.WhileStmt):
            return self.loop(s, p)
        raise _Unsupported(f"statement {type(s).__name__} is not modelled")

    def loop(self, s: ast.WhileStmt, p: _Path) -> List[_Path]:
        z3 = self.z3
        exits: List[_Path] = []
        current = [p]
        for _ in range(self.unroll + 1):
            nxt = []
            for q in current:
                if q.done:
                    exits.append(q)
                    continue
                c = self.expr(s.condition, q)
                out = q.fork(z3.Not(c))
                if self.feasible(out.cond):
                    exits.append(out)
                stay = q.fork(c)
                if self.feasible(stay.cond):
                    nxt.append(stay)
            if not nxt:
                return exits
            current = []
            for q in nxt:
                current.extend(self.block(s.body.body, [q]))
        # Some path can still be in the loop after `unroll` rounds: stop there.
        if any(not q.done for q in current):
            self.proof.bounded = True
        exits.extend(q for q in current if q.done)
        return exits

    # --- expressions
    def _bounds(self, p: _Path, name: str, arr, i, line: int) -> None:
        info = array_info(self.var_types.get(name))
        if info is None:
            raise _Unsupported(f"the type of '{name}' is unknown")
        self.check(p, self.z3.And(i >= 0, i < info[1]), "index", line,
                   f"{name}[...] inside 0..{info[1] - 1}")

    def expr(self, e: ast.Expr, p: _Path):
        z3 = self.z3
        line = e.location.line
        if isinstance(e, ast.IntLiteral):
            if e.type in UNSIGNED_BITS:
                return z3.BitVecVal(e.value, UNSIGNED_BITS[e.type])
            return z3.IntVal(e.value)
        if isinstance(e, ast.BoolLiteral):
            return z3.BoolVal(e.value)
        if isinstance(e, ast.StringLiteral):
            return z3.StringVal(e.value)
        if isinstance(e, ast.Name):
            if e.ident not in p.env:
                raise _Unsupported(f"'{e.ident}' is not a local variable or parameter")
            return p.env[e.ident]
        if isinstance(e, ast.Unary):
            v = self.expr(e.operand, p)
            if e.op == "not":
                return z3.Not(v)
            if e.op == "~":
                return ~v
            if e.op == "-":
                if e.type == "int":
                    self.check(p, self.int_range(-v), "overflow", line, "negation fits in 64 bits")
                return -v
        if isinstance(e, ast.Binary):
            return self.binary(e, p)
        if isinstance(e, ast.Cast):
            return self.cast(self.expr(e.value, p), e.value.type, e.target)
        if isinstance(e, ast.Index):
            arr = self.expr(e.array, p)
            i = self.expr(e.index, p)
            name = e.array.ident if isinstance(e.array, ast.Name) else "array"
            info = array_info(e.array.type)
            self.check(p, z3.And(i >= 0, i < info[1]), "index", line,
                       f"{name}[...] inside 0..{info[1] - 1}")
            return z3.Select(arr, i)
        if isinstance(e, ast.ArrayLiteral):
            elem = array_info(e.type)[0]
            arr = z3.K(z3.IntSort(), self.cast_default(elem))
            for k, x in enumerate(e.elements):
                arr = z3.Store(arr, k, self.expr(x, p))
            return arr
        if isinstance(e, ast.ArrayRepeat):
            return z3.K(z3.IntSort(), self.expr(e.value, p))
        if isinstance(e, ast.Call):
            return self.call(e, p)
        raise _Unsupported(f"expression {type(e).__name__} is not modelled")

    def cast_default(self, t: str):
        z3 = self.z3
        if t in UNSIGNED_BITS:
            return z3.BitVecVal(0, UNSIGNED_BITS[t])
        return z3.BoolVal(False) if t == "bool" else z3.IntVal(0)

    def binary(self, e: ast.Binary, p: _Path):
        z3 = self.z3
        line = e.location.line
        op = e.op
        if op in ("and", "or"):
            a = self.expr(e.left, p)
            # The right side only runs when needed (short-circuit), so its checks
            # are made on a path where the left side has the deciding value.
            side = p.fork(a if op == "and" else z3.Not(a))
            b = self.expr(e.right, side)
            return z3.And(a, b) if op == "and" else z3.Or(a, b)
        a, b = self.expr(e.left, p), self.expr(e.right, p)
        t = e.left.type
        unsigned = t in UNSIGNED_BITS
        if op in ("==", "!="):
            return (a == b) if op == "==" else (a != b)
        if op in ("<", "<=", ">", ">="):
            if unsigned:
                return {"<": z3.ULT, "<=": z3.ULE, ">": z3.UGT, ">=": z3.UGE}[op](a, b)
            return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
        if op == "+" and t == "string":
            return z3.Concat(a, b)
        if op in ("+", "-", "*"):
            r = {"+": a + b, "-": a - b, "*": a * b}[op]
            if t == "int":
                self.check(p, self.int_range(r), "overflow", line,
                           f"'{op}' result fits in 64 bits")
            return r                                # uN wraps, like the VM
        if op in ("/", "%"):
            zero = z3.BitVecVal(0, UNSIGNED_BITS[t]) if unsigned else 0
            self.check(p, b != zero, "division", line, f"divisor of '{op}' is not 0")
            if unsigned:
                return z3.UDiv(a, b) if op == "/" else z3.URem(a, b)
            q = self._trunc_div(a, b)
            if op == "/":
                self.check(p, self.int_range(q), "overflow", line, "'/' result fits in 64 bits")
                return q
            return a - b * q
        if op in ("&", "|", "^"):
            if not unsigned:
                raise _Unsupported("bitwise operators on 'int' are not modelled")
            return {"&": a & b, "|": a | b, "^": a ^ b}[op]
        if op in ("<<", ">>"):
            if not unsigned:
                raise _Unsupported("shifts on 'int' are not modelled")
            width = UNSIGNED_BITS[t]
            self.check(p, z3.ULT(b, z3.BitVecVal(width, b.size())), "shift", line,
                       f"shift amount below {width}")
            return (a << b) if op == "<<" else z3.LShR(a, b)
        raise _Unsupported(f"operator {op} is not modelled")

    def _trunc_div(self, a, b):
        """Division that rounds toward zero, as Torjane (and C) do."""
        z3 = self.z3
        qa = z3.If(a >= 0, a, -a) / z3.If(b >= 0, b, -b)    # both non-negative here
        return z3.If((a >= 0) == (b >= 0), qa, -qa)

    def cast(self, v, src: str, dst: str):
        z3 = self.z3
        if src == dst:
            return v
        if src == "bool":
            one = z3.BitVecVal(1, UNSIGNED_BITS[dst]) if dst in UNSIGNED_BITS else z3.IntVal(1)
            zero = z3.BitVecVal(0, UNSIGNED_BITS[dst]) if dst in UNSIGNED_BITS else z3.IntVal(0)
            return z3.If(v, one, zero)
        if src == "int" and dst in UNSIGNED_BITS:
            return z3.Int2BV(v, UNSIGNED_BITS[dst])             # wraps, like the VM
        if src in UNSIGNED_BITS and dst == "int":
            if UNSIGNED_BITS[src] == 64:                        # u64 above 2^63 wraps negative
                n = z3.BV2Int(v, is_signed=False)
                return z3.If(n > INT_MAX, n - 2 ** 64, n)
            return z3.BV2Int(v, is_signed=False)
        if src in UNSIGNED_BITS and dst in UNSIGNED_BITS:
            s, d = UNSIGNED_BITS[src], UNSIGNED_BITS[dst]
            return z3.ZeroExt(d - s, v) if d > s else z3.Extract(d - 1, 0, v)
        raise _Unsupported(f"cast from {src} to {dst} is not modelled")

    def call(self, e: ast.Call, p: _Path):
        z3 = self.z3
        args = [self.expr(a, p) for a in e.args]
        if e.callee == "len":
            info = array_info(e.args[0].type)
            if info is None:                      # a string: its length is never negative
                n = self.fresh("len", "int")
                p.cond.append(n == z3.Length(args[0]))
                return n
            return z3.IntVal(info[1])
        if e.callee in ("rotl", "rotr"):
            width = UNSIGNED_BITS[e.type]
            n = z3.URem(args[1], z3.BitVecVal(width, width))
            return z3.RotateLeft(args[0], n) if e.callee == "rotl" else z3.RotateRight(args[0], n)
        if e.callee in ("str", "hex") or (e.callee == "ascii" and e.callee not in self.functions):
            return self.fresh(e.callee, "string")    # some text; its content cannot break a check
        if e.callee in self.functions:
            pass                                     # the program's own function (below)
        elif e.callee == "ct_select":
            return z3.If(args[0], args[1], args[2])
        elif e.callee == "ct_equal":
            n = array_info(e.args[0].type)[1]
            return z3.And([z3.Select(args[0], k) == z3.Select(args[1], k) for k in range(n)])
        elif e.callee == "ct_lookup":
            index = ast.Index(e.location, e.args[0], e.args[1])
            index.type = e.type
            return self.expr(index, p)
        callee = self.functions.get(e.callee)
        if callee is None:
            raise _Unsupported(f"unknown function {e.callee}")
        # Modular reasoning: check the callee's 'requires', assume its 'ensures'.
        inner = _Path({q.name: a for q, a in zip(callee.params, args)}, p.cond)
        for clause in callee.requires:
            self.check(p, self._in(inner, clause.condition), "requires", e.location.line,
                       f"call meets {callee.name}'s requires {clause.text}")
        result = self.fresh(f"{callee.name}_result", callee.return_type) \
            if callee.return_type != "void" else None
        if result is not None and callee.return_type == "int":
            p.cond.append(self.int_range(result))
        if result is not None:
            inner.env["result"] = result
            for clause in callee.ensures:
                p.cond.append(self._in(inner, clause.condition))
        # The callee may write into arrays it was given (they are passed by reference).
        for q, a in zip(callee.params, e.args):
            if array_info(q.type) and isinstance(a, ast.Name):
                p.env[a.ident] = self.fresh(a.ident, q.type)
        return result if result is not None else z3.BoolVal(True)

    def _in(self, inner: _Path, cond: ast.Expr):
        """Evaluate a callee's contract with the callee's parameter names."""
        return self.expr(cond, inner)


# ------------------------------------------------------------------ entry points
# Z3's Python API shares ONE global context, and that context is not
# thread-safe: two threads touching Z3 objects at the same time (even just
# freeing them) can crash the whole process.  The workbench runs proofs in
# background threads, so every proof holds this lock, and leftover Z3 objects
# are freed (gc.collect) before the lock is released, never later in some
# other thread.  Python's automatic garbage collector is paused meanwhile,
# because it could otherwise run in the GUI thread and free Z3 objects while
# Z3 is busy solving here (ctypes lets C code run without holding the GIL).
_Z3_LOCK = threading.Lock()


def prove_program(program: ast.Program, unroll: int = DEFAULT_UNROLL,
                  only: Optional[str] = None) -> List[FunctionProof]:
    """Prove every function (or only the one named `only`).  Thread-safe."""
    with _Z3_LOCK:
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            return _prove_program(program, unroll, only)
        finally:
            gc.collect()
            if was_enabled:
                gc.enable()


# ---- cache: proofs of a file that has not changed --------------------------
# Proving can take seconds (sha256.tj: about 12 s), and the workbench and the
# agent often ask again for the very same text.  The key is a hash of the WHOLE
# source text plus the options, so any edit anywhere gives a new key and a fresh
# proof: a stale answer is impossible.  Small (16 entries) and in memory only.
_CACHE: "OrderedDict[Tuple[str, int, Optional[str]], List[FunctionProof]]" = OrderedDict()
_CACHE_SIZE = 16
_CACHE_LOCK = threading.Lock()


def prove_source(source: str, unroll: int = DEFAULT_UNROLL,
                 only: Optional[str] = None) -> List[FunctionProof]:
    """Compile `source` (without optimizing) and prove it, reusing the result
    for text that was proved before.  Raises ProverError, or ValueError if the
    program does not compile."""
    key = (hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest(), unroll, only)
    with _CACHE_LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return copy.deepcopy(_CACHE[key])       # callers may not change our copy
    from .compiler import compile_source          # here: the compiler imports this module
    plain = compile_source(source, optimize=False, analyze=False)
    if not plain.ok:
        raise ValueError("the program does not compile")
    proofs = prove_program(plain.ast, unroll, only)
    with _CACHE_LOCK:
        _CACHE[key] = copy.deepcopy(proofs)
        while len(_CACHE) > _CACHE_SIZE:
            _CACHE.popitem(last=False)
    return proofs


def _prove_program(program: ast.Program, unroll: int, only: Optional[str]
                   ) -> List[FunctionProof]:
    _z3()
    if unroll is not None and not 0 <= unroll <= 1000:
        raise ProverError("--unroll must be between 0 and 1000")
    functions = {f.name: f for f in program.functions}
    if only is not None and only not in functions:
        raise ProverError(f"no function named '{only}'")
    out = []
    for fn in program.functions:
        # Library code (`use ...`) is checked by its own tests; proving all of
        # it on every run would be slow.  Ask for one by name to prove it.
        if fn.library and only != fn.name:
            continue
        # Torjane 2 'test' / 'experiment' blocks are run, not proved: with
        # modular proofs a callee is known only by its 'ensures', so their
        # 'expect' lines would show up as false counterexamples.
        if fn.name.startswith(("_test.", "_experiment.")) and only != fn.name:
            continue
        if only is None or fn.name == only:
            n = unroll if unroll is not None else auto_unroll(fn)
            proof = _FunctionProver(fn, functions, n).run()
            proof.unroll = n
            out.append(proof)
    return out


def auto_unroll(fn: ast.FunctionDecl) -> int:
    """Enough rounds for a loop to walk one step past the largest array in the
    function, so an off-the-end write is reached (the usual overflow)."""
    from .analyzer import stmt_exprs, walk_expr, walk_stmts
    longest = 0
    types = [p.type for p in fn.params]
    for s in walk_stmts(fn.body.body):
        for e in stmt_exprs(s):
            types += [x.type for x in walk_expr(e) if x.type]
    for t in types:
        info = array_info(t)
        if info:
            longest = max(longest, info[1])
    return min(MAX_AUTO_UNROLL, max(MIN_UNROLL, longest + 2))


def format_report(proofs: List[FunctionProof]) -> str:
    lines = ["Z3 proofs: every check, for every input that meets the 'requires'", ""]
    for fp in proofs:
        marks = {"proved": "PROVED", "bounded": f"PROVED up to {fp.unroll} loop iterations",
                 "counterexample": "COUNTEREXAMPLE", "unknown": "UNKNOWN"}
        lines.append(f"fn {fp.name} (line {fp.line}): {marks[fp.verdict]}")
        if fp.unsupported:
            lines.append(f"    not analysed: {fp.unsupported}")
            continue
        for ob in fp.obligations:
            if ob.status == "proved":
                continue
            lines.append(f"    line {ob.line}: {ob.what} -> {ob.status.upper()}")
            if ob.status == "counterexample":
                inputs = ", ".join(f"{k} = {v}" for k, v in ob.counterexample.items())
                lines.append(f"        breaks with: {inputs}" if inputs
                             else "        breaks on every call (it takes no inputs)")
            if ob.note:
                lines.append(f"        ({ob.note})")
        ok = sum(o.status == "proved" for o in fp.obligations)
        lines.append(f"    {ok} of {len(fp.obligations)} checks proved")
    lines += ["", "PROVED = no input can break it.  COUNTEREXAMPLE = real inputs that break it.",
              "Loops are unrolled (--unroll), so a loop that can run longer gives a "
              "bounded result, not a full proof."]
    return "\n".join(lines)


def to_json(proofs: List[FunctionProof]) -> str:
    return json.dumps([dict(asdict(fp), verdict=fp.verdict) for fp in proofs], indent=2)
