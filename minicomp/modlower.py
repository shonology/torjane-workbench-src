"""
modlower.py - turn Torjane 2 'mod q' values into plain 'int' arithmetic.

    x: mod 3329 = 3000
    y = x + x            # 6000 mod 3329 = 2671

The type checker knows about 'mod q' types (see semantic.py).  Right after
it and the security analysis, this pass rewrites the typed tree so that
every later phase (optimizer, VM code generator, C backend, prover) only sees
'int' values in 0..q-1 and explicit reductions:

    a + b   ->  (a + b) % q                 a, b are always in 0..q-1,
    a - b   ->  (a - b + q) % q             so every left side is >= 0 and
    a * b   ->  (a * b) % q                 below q*q < 2**62: it never
    -a      ->  (q - a) % q                 overflows and '%' never sees a
    n as mod q  ->  ((n % q) + q) % q        negative number (except here).
    inv(x), pow(x, e)  ->  calls of small generated helper functions

Why this design?  It keeps the VM, the bytecode format and the verifier
unchanged (nothing new to attack), and the C backend gets one marker (the
Binary node's `ct_mod`) that tells it to reduce with a constant-time Barrett
multiply instead of a '%' that some compilers turn into a division
instruction - the exact mistake behind KyberSlash (see kyberslash_lab).
"""

from __future__ import annotations

from typing import Dict, List, Optional

from . import ast_nodes as ast
from .errors import DiagnosticBag
from .mtypes import array_info, array_type, is_mod, is_unsigned, mask, mod_modulus


def lower_type(t: Optional[str]) -> Optional[str]:
    """'mod3329' -> 'int', '[mod3329;256]' -> '[int;256]', others unchanged."""
    if is_mod(t):
        return "int"
    info = array_info(t)
    if info and is_mod(info[0]):
        return array_type("int", info[1])
    return t


def uses_mod(program: ast.Program) -> bool:
    for fn in program.functions:
        if any(lower_type(p.type) != p.type for p in fn.params) or \
                lower_type(fn.return_type) != fn.return_type:
            return True
    return _Finder().search(program)


class _Finder:
    def search(self, program: ast.Program) -> bool:
        for node in _all_nodes(program):
            t = getattr(node, "type", None) or getattr(node, "declared_type", None)
            if isinstance(t, str) and lower_type(t) != t:
                return True
        return False


def _all_nodes(obj):
    """Every AST node below obj (statements and expressions)."""
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, (ast.Expr, ast.Stmt, ast.Program)):
            continue
        yield node
        for value in vars(node).values():
            if isinstance(value, (ast.Expr, ast.Stmt, list)):
                stack.append(value)


class ModLowering:
    def __init__(self, diag: DiagnosticBag):
        self.diag = diag
        self.helpers: Dict[str, ast.FunctionDecl] = {}   # name -> generated function

    # ------------------------------------------------------------ entry
    def lower(self, program: ast.Program) -> ast.Program:
        if not uses_mod(program):
            return program                      # nothing to do: classic programs
        self.user_functions = {fn.name for fn in program.functions}
        for fn in program.functions:
            self._function(fn)
        program.statements = [self._stmt(s) for s in program.statements]
        program.functions += list(self.helpers.values())
        return program

    def _function(self, fn: ast.FunctionDecl) -> None:
        range_checks: List[ast.Contract] = []
        for p in fn.params:
            q = mod_modulus(p.type)
            p.orig_type = p.type                 # kept for tools (timing test inputs)
            p.type = lower_type(p.type)
            if q is not None:
                # Values made inside Torjane are always in 0..q-1.  Saying so as
                # a 'requires' lets the prover assume it, and stops a tool that
                # calls the function directly with a wrong value.
                cond = _bin(p.location, "and",
                            _bin(p.location, ">=", _name(p.name), _int(p.location, 0), "bool"),
                            _bin(p.location, "<", _name(p.name), _int(p.location, q), "bool"),
                            "bool")
                range_checks.append(ast.Contract(
                    "requires", cond, f"{p.name} >= 0 and {p.name} < {q}  "
                    f"({p.name} is a value mod {q})", p.location))
        fn.return_type = lower_type(fn.return_type)
        fn.requires = range_checks + [self._contract(c) for c in fn.requires]
        fn.ensures = [self._contract(c) for c in fn.ensures]
        fn.body.body = [self._stmt(s) for s in fn.body.body]

    def _contract(self, c: ast.Contract) -> ast.Contract:
        return ast.Contract(c.kind, self._expr(c.condition), c.text, c.location)

    # ------------------------------------------------------------ statements
    def _stmt(self, s: ast.Stmt) -> ast.Stmt:
        if isinstance(s, ast.LetStmt):
            s.declared_type = lower_type(s.declared_type)
            s.value = self._expr(s.value)
        elif isinstance(s, (ast.AssignStmt, ast.PrintStmt)):
            s.value = self._expr(s.value)
        elif isinstance(s, ast.IndexAssignStmt):
            s.index, s.value = self._expr(s.index), self._expr(s.value)
        elif isinstance(s, ast.ReturnStmt):
            s.value = self._expr(s.value) if s.value is not None else None
        elif isinstance(s, ast.ExprStmt):
            s.expr = self._expr(s.expr)
        elif isinstance(s, ast.AssertStmt):
            s.condition = self._expr(s.condition)
        elif isinstance(s, ast.Block):
            s.body = [self._stmt(x) for x in s.body]
        elif isinstance(s, ast.IfStmt):
            s.condition = self._expr(s.condition)
            s.then_block = self._stmt(s.then_block)
            if s.else_block is not None:
                s.else_block = self._stmt(s.else_block)
        elif isinstance(s, ast.WhileStmt):
            s.condition = self._expr(s.condition)
            s.body = self._stmt(s.body)
        return s

    # ------------------------------------------------------------ expressions
    def _expr(self, e: Optional[ast.Expr]) -> Optional[ast.Expr]:
        if e is None:
            return None
        q = mod_modulus(e.type)
        if isinstance(e, ast.Cast):
            return self._cast(e)
        if isinstance(e, ast.Call) and e.callee in ("inv", "pow") and q is not None \
                and e.callee not in self.user_functions:
            return self._power_call(e, q)
        if isinstance(e, ast.IntLiteral) and q is not None:
            return _int(e.location, e.value % q)
        if q is not None and _is_constant(e):
            # A constant expression such as 0 - 1 that the checker typed mod q.
            return _int(e.location, _const_value(e) % q)
        if isinstance(e, ast.Unary) and q is not None:          # -a
            a = self._expr(e.operand)
            return _ct_mod(e.location, _bin(e.location, "-", _int(e.location, q), a), q)
        if isinstance(e, ast.Binary) and q is not None:         # a + b, a - b, a * b
            a, b = self._expr(e.left), self._expr(e.right)
            if e.op == "-":
                inner = _bin(e.location, "+", _bin(e.location, "-", a, b), _int(e.location, q))
            else:
                inner = _bin(e.location, e.op, a, b)
            return _ct_mod(e.location, inner, q)
        # Everything else: lower the children, then the node's own type.
        for key, value in vars(e).items():
            if isinstance(value, ast.Expr):
                setattr(e, key, self._expr(value))
            elif isinstance(value, list) and value and isinstance(value[0], ast.Expr):
                setattr(e, key, [self._expr(v) for v in value])
        e.type = lower_type(e.type)
        return e

    def _cast(self, e: ast.Cast) -> ast.Expr:
        src_q, dst_q = mod_modulus(e.value.type), mod_modulus(e.target)
        if dst_q is not None and src_q is None:
            return self._from_integer(e, dst_q)
        value = self._expr(e.value)
        if src_q is not None and dst_q is not None:
            return value                         # 'x as mod q' when x already is
        if src_q is not None:                    # mod q -> int / uN
            if e.target == "int":
                return value
            e.value = value
            return e
        e.value = value
        return e

    def _from_integer(self, e: ast.Cast, q: int) -> ast.Expr:
        loc, v = e.location, self._expr(e.value)
        if _is_constant(v):
            return _int(loc, _const_value(v) % q)
        if is_unsigned(v.type):
            # Unsigned values are never negative: reduce in their own type
            # (when q fits in it), then convert.
            if q <= mask(v.type):
                v = _bin(loc, "%", v, _typed(ast.IntLiteral(loc, q), v.type))
            return _typed(ast.Cast(loc, v, "int"), "int")
        if v.type == "bool":
            return _typed(ast.Cast(loc, v, "int"), "int")
        return self._reduce_any(v, q)

    @staticmethod
    def _reduce_any(v: ast.Expr, q: int) -> ast.Expr:
        """((v % q) + q) % q : works for negative ints too."""
        loc = v.location
        first = _bin(loc, "%", v, _int(loc, q))
        return _bin(loc, "%", _bin(loc, "+", first, _int(loc, q)), _int(loc, q))

    def _power_call(self, e: ast.Call, q: int) -> ast.Expr:
        args = [self._expr(a) for a in e.args]
        if e.callee == "inv":
            name = self._helper("inv", q)
            call = ast.Call(e.location, name, args)
        else:
            name = self._helper("pow", q)
            call = ast.Call(e.location, name, args)
        call.type = "int"
        return call

    # ------------------------------------------------------------ helpers
    def _helper(self, kind: str, q: int) -> str:
        """Generated functions (names contain '.', so they never clash):
            _pow.q(b, e): square-and-multiply.  Each round multiplies by
                either 1 or b without a branch on the bit of e.
            _inv.q(x):    x ** (q - 2)  (Fermat; q is prime)."""
        pow_name, inv_name = f"_pow.{q}", f"_inv.{q}"
        if pow_name not in self.helpers:
            self.helpers[pow_name] = _make_pow(pow_name, q)
        if kind == "inv" and inv_name not in self.helpers:
            self.helpers[inv_name] = _make_inv(inv_name, pow_name, q)
        return pow_name if kind == "pow" else inv_name


# ---------------------------------------------------------------- tree builders
_LOC = ast.SourceLocation(0, 0)


def _typed(e: ast.Expr, t: str) -> ast.Expr:
    e.type = t
    return e


def _int(loc, value: int) -> ast.IntLiteral:
    return _typed(ast.IntLiteral(loc, value), "int")


def _bin(loc, op: str, a: ast.Expr, b: ast.Expr, t: Optional[str] = None) -> ast.Binary:
    return _typed(ast.Binary(loc, op, a, b), t or a.type)


def _ct_mod(loc, x: ast.Expr, q: int) -> ast.Binary:
    """x % q where 0 <= x < q*q: marked for the C backend's Barrett reduction."""
    node = _bin(loc, "%", x, _int(loc, q))
    node.ct_mod = q
    return node


def _name(n: str, t: str = "int") -> ast.Name:
    return _typed(ast.Name(_LOC, n), t)


def _is_constant(e: ast.Expr) -> bool:
    return _const_value(e) is not None


def _const_value(e: ast.Expr) -> Optional[int]:
    if isinstance(e, ast.IntLiteral):
        return e.value
    if isinstance(e, ast.Unary) and e.op == "-":
        v = _const_value(e.operand)
        return None if v is None else -v
    if isinstance(e, ast.Binary) and e.op in ("+", "-", "*"):
        a, b = _const_value(e.left), _const_value(e.right)
        if a is None or b is None:
            return None
        return a + b if e.op == "+" else a - b if e.op == "-" else a * b
    return None


def _make_pow(name: str, q: int) -> ast.FunctionDecl:
    """fn _pow.q(b: int, e: int) -> int
         requires e >= 0
         r = 1
         while e > 0 { bit = e % 2; r = (r * (1 + (b - 1) * bit)) % q;  -- r*b or r*1
                       b = (b * b) % q; e = e / 2; }
         return r"""
    L = _LOC
    b, e, r, bit = _name("b"), _name("e"), _name("r"), _name("bit")
    one, two, zero = _int(L, 1), _int(L, 2), _int(L, 0)
    factor = _bin(L, "+", one, _bin(L, "*", _bin(L, "-", _name("b"), _int(L, 1)), _name("bit")))
    # factor is 1 or b, both in 0..q-1, so r * factor < q*q.
    body = [
        ast.LetStmt(L, "r", "int", _int(L, 1 % q)),
        ast.WhileStmt(L, _bin(L, ">", e, zero, "bool"), ast.Block(L, [
            ast.LetStmt(L, "bit", "int", _bin(L, "%", _name("e"), two)),
            ast.AssignStmt(L, "r", _ct_mod(L, _bin(L, "*", _name("r"), factor), q)),
            ast.AssignStmt(L, "b", _ct_mod(L, _bin(L, "*", _name("b"), _name("b")), q)),
            ast.AssignStmt(L, "e", _bin(L, "/", _name("e"), _int(L, 2))),
        ])),
        ast.ReturnStmt(L, r),
    ]
    requires = [ast.Contract("requires", _bin(L, ">=", _name("e"), _int(L, 0), "bool"),
                             "e >= 0  (pow: the exponent must not be negative)", L)]
    return ast.FunctionDecl(L, name, [ast.Param("b", "int", L), ast.Param("e", "int", L)],
                            "int", ast.Block(L, body), requires, [], library="mod")


def _make_inv(name: str, pow_name: str, q: int) -> ast.FunctionDecl:
    """fn _inv.q(x: int) -> int { assert x != 0, "..."; return _pow.q(x, q - 2); }"""
    L = _LOC
    call = _typed(ast.Call(L, pow_name, [_name("x"), _int(L, q - 2)]), "int")
    body = [
        ast.AssertStmt(L, _bin(L, "!=", _name("x"), _int(L, 0), "bool"),
                       f"inv(0): zero has no inverse mod {q}", "x != 0"),
        ast.ReturnStmt(L, call),
    ]
    # library="mod": a generated helper.  Its errors point at the user's
    # call, and the prover checks only the calls (e >= 0), not the helper.
    return ast.FunctionDecl(L, name, [ast.Param("x", "int", L)], "int",
                            ast.Block(L, body), [], [], library="mod")
