"""
optimizer.py - Phase 4: make the program faster/smaller *before* running it.

Optimizations (all done on the AST, all safe):
  1. Constant folding        2 * 3 + 4        ->  10
  2. Algebraic identities    x + 0, x * 1     ->  x
  3. Dead-branch removal     if false { ... } ->  (removed)
                             while false {..} ->  (removed)
  4. Unreachable code        statements after 'return' in the same block are dropped

We never fold something that would fail at runtime (like 1 / 0); that is left
in place so the VM reports a proper runtime error with a line number.
"""

from typing import List

from . import ast_nodes as ast
from .mtypes import INT_MAX, INT_MIN, bits, fits, is_unsigned, wrap

MAX_FOLDED_STRING = 10_000   # don't build giant strings at compile time


def int_div(a: int, b: int) -> int:
    """Integer division that truncates toward zero (like C/Java), not floor."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def int_mod(a: int, b: int) -> int:
    """Remainder matching int_div, so that (a/b)*b + a%b == a."""
    return a - b * int_div(a, b)


def fits_int64(v: int) -> bool:
    return INT_MIN <= v <= INT_MAX


def eval_int_op(op: str, a: int, b: int, t: str):
    """Compute `a op b` for integer type `t` exactly like the VM does.

    Returns None when the VM would stop with a runtime error instead (division
    by zero, int overflow, bad shift amount); the optimizer then leaves the
    expression alone so the error still happens at run time, with its line.
    """
    if op in ("/", "%") and b == 0:
        return None
    if op in ("<<", ">>") and not 0 <= b < bits(t):
        return None
    result = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
              "/": lambda: int_div(a, b), "%": lambda: int_mod(a, b),
              "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
              "<<": lambda: a << b, ">>": lambda: a >> b}[op]()
    if is_unsigned(t):
        return wrap(result, t)          # unsigned arithmetic wraps around
    return result if fits(result, "int") else None   # int overflow is an error


def rotate(value: int, amount: int, t: str, left: bool) -> int:
    """Bit rotation, used by the VM and the optimizer (amount is taken mod width)."""
    w = bits(t)
    n = amount % w
    if not left:
        n = (w - n) % w
    return wrap((value << n) | (value >> (w - n)), t)


class Optimizer:
    def __init__(self):
        self.changes = 0   # how many rewrites we made (shown with --stats)

    def optimize(self, program: ast.Program) -> ast.Program:
        for fn in program.functions:
            fn.requires = self._contracts(fn.requires)
            fn.ensures = self._contracts(fn.ensures)
            fn.body.body = self._block(fn.body.body)
        program.statements = self._block(program.statements)
        return program

    def _contracts(self, clauses):
        """Fold each contract; a clause that is always true needs no check.
        A clause that is always FALSE is kept, so it still fails at run time
        (the security analyzer also warns about it)."""
        kept = []
        for clause in clauses:
            clause.condition = self._expr(clause.condition)
            if isinstance(clause.condition, ast.BoolLiteral) and clause.condition.value:
                self.changes += 1
                continue
            kept.append(clause)
        return kept

    # ------------------------------------------------------------ statements
    def _block(self, stmts: List[ast.Stmt]) -> List[ast.Stmt]:
        out: List[ast.Stmt] = []
        for s in stmts:
            out.extend(self._stmt(s))
            if out and isinstance(out[-1], ast.ReturnStmt):
                if len(out) < len(stmts):
                    self.changes += 1   # everything after a return is unreachable
                break
        return out

    def _stmt(self, s: ast.Stmt) -> List[ast.Stmt]:
        """Return the optimized statement(s); an empty list means 'deleted'."""
        if isinstance(s, (ast.LetStmt, ast.AssignStmt, ast.PrintStmt)):
            s.value = self._expr(s.value)
        elif isinstance(s, ast.IndexAssignStmt):
            s.index = self._expr(s.index)
            s.value = self._expr(s.value)
        elif isinstance(s, ast.ExprStmt):
            s.expr = self._expr(s.expr)
        elif isinstance(s, ast.AssertStmt):
            s.condition = self._expr(s.condition)
            if isinstance(s.condition, ast.BoolLiteral) and s.condition.value:
                self.changes += 1          # 'assert true;' can never fail
                return []
        elif isinstance(s, ast.ReturnStmt) and s.value is not None:
            s.value = self._expr(s.value)
        elif isinstance(s, ast.Block):
            s.body = self._block(s.body)
        elif isinstance(s, ast.WhileStmt):
            s.condition = self._expr(s.condition)
            if isinstance(s.condition, ast.BoolLiteral) and not s.condition.value:
                self.changes += 1
                return []
            s.body.body = self._block(s.body.body)
        elif isinstance(s, ast.IfStmt):
            s.condition = self._expr(s.condition)
            s.then_block.body = self._block(s.then_block.body)
            if s.else_block is not None:
                s.else_block = (self._stmt(s.else_block) or [None])[0]
            if isinstance(s.condition, ast.BoolLiteral):
                self.changes += 1
                # Keep the taken branch as a Block so its variables stay scoped.
                if s.condition.value:
                    return [s.then_block]
                return [s.else_block] if s.else_block is not None else []
        return [s]

    # ------------------------------------------------------------ expressions
    def _expr(self, e: ast.Expr) -> ast.Expr:
        if isinstance(e, ast.Unary):
            e.operand = self._expr(e.operand)
            v = e.operand
            if e.op == "-" and isinstance(v, ast.IntLiteral) and fits_int64(-v.value):
                return self._lit(ast.IntLiteral(e.location, -v.value), e.type)
            if e.op == "~" and isinstance(v, ast.IntLiteral):
                return self._lit(ast.IntLiteral(e.location, wrap(~v.value, e.type)), e.type)
            if e.op == "not" and isinstance(v, ast.BoolLiteral):
                return self._lit(ast.BoolLiteral(e.location, not v.value), "bool")
            return e

        if isinstance(e, ast.Cast):
            e.value = self._expr(e.value)
            v = e.value
            if isinstance(v, (ast.IntLiteral, ast.BoolLiteral)):
                return self._lit(ast.IntLiteral(e.location, wrap(int(v.value), e.target)),
                                 e.target)
            if v.type == e.target:          # 'x as u32' where x is already u32
                self.changes += 1
                return v
            return e

        if isinstance(e, ast.Call):
            e.args = [self._expr(a) for a in e.args]
            if (e.callee in ("rotl", "rotr")
                    and all(isinstance(a, ast.IntLiteral) for a in e.args)):
                value = rotate(e.args[0].value, e.args[1].value, e.type, e.callee == "rotl")
                return self._lit(ast.IntLiteral(e.location, value), e.type)
            return e

        if isinstance(e, ast.Index):
            e.array, e.index = self._expr(e.array), self._expr(e.index)
            return e

        if isinstance(e, ast.ArrayLiteral):
            e.elements = [self._expr(x) for x in e.elements]
            return e

        if isinstance(e, ast.ArrayRepeat):
            e.value = self._expr(e.value)
            return e

        if not isinstance(e, ast.Binary):
            return e

        e.left, e.right = self._expr(e.left), self._expr(e.right)
        l, r, op = e.left, e.right, e.op

        # --- both sides are constants: compute the answer now -----------
        if isinstance(l, ast.IntLiteral) and isinstance(r, ast.IntLiteral):
            a, b = l.value, r.value
            if op in ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"):
                result = eval_int_op(op, a, b, e.type)
                if result is not None:
                    return self._lit(ast.IntLiteral(e.location, result), e.type)
            comparisons = {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b,
                           "==": a == b, "!=": a != b}
            if op in comparisons:
                return self._lit(ast.BoolLiteral(e.location, comparisons[op]), "bool")

        if isinstance(l, ast.StringLiteral) and isinstance(r, ast.StringLiteral):
            if op == "+" and len(l.value) + len(r.value) <= MAX_FOLDED_STRING:
                return self._lit(ast.StringLiteral(e.location, l.value + r.value), "string")
            if op in ("==", "!="):
                return self._lit(ast.BoolLiteral(e.location, (l.value == r.value) == (op == "==")), "bool")

        if isinstance(l, ast.BoolLiteral) and isinstance(r, ast.BoolLiteral):
            table = {"and": l.value and r.value, "or": l.value or r.value,
                     "==": l.value == r.value, "!=": l.value != r.value}
            if op in table:
                return self._lit(ast.BoolLiteral(e.location, table[op]), "bool")

        # --- short-circuit with a constant left side --------------------
        if isinstance(l, ast.BoolLiteral) and op in ("and", "or"):
            self.changes += 1
            if op == "and":
                return r if l.value else l       # true and X -> X ; false and X -> false
            return l if l.value else r           # true or X -> true ; false or X -> X

        # --- algebraic identities (safe: the other side is still evaluated)
        def is_const(node, value):
            return isinstance(node, ast.IntLiteral) and node.value == value

        if op in ("+", "-", "|", "^", "<<", ">>") and is_const(r, 0):
            self.changes += 1                    # x + 0, x | 0, x << 0 ... -> x
            return l
        if op in ("+", "|", "^") and is_const(l, 0):
            self.changes += 1
            return r
        if op == "*" and is_const(r, 1):
            self.changes += 1
            return l
        if op == "*" and is_const(l, 1):
            self.changes += 1
            return r
        return e

    def _lit(self, node: ast.Expr, typ: str) -> ast.Expr:
        node.type = typ
        self.changes += 1
        return node
