"""
consttime.py - the 'secret' constant-time checker (a taint analysis).

The problem
-----------
Crypto code must take the SAME time whatever the secret is.  If a branch, a
memory access or a division depends on a secret, an attacker who can measure
time (over the network, or from another process on the same CPU) learns
something about the secret.  Real cases: Kocher's timing attack (1996),
remote timing on OpenSSL (Brumley & Boneh 2003), cache attacks on AES tables,
and KyberSlash (2023), where ML-KEM implementations divided a secret value
and the CPU's divide instruction took a secret-dependent number of cycles.

How you use it
--------------
Mark values as secret with the contextual keyword 'secret':

    fn ct_equal(secret key: [u8; 16], guess: [u8; 16]) -> bool { ... }
    let secret k = 42 as u32;

The checker then follows the secret through the program ("taint analysis")
and warns where it reaches something whose timing depends on its value:

    SEC014  CWE-208  an 'if', 'while' or 'assert' condition depends on a secret
    SEC015  CWE-208  an array INDEX depends on a secret (cache-timing leak)
    SEC016  CWE-208  a division or modulo uses a secret (the KyberSlash pattern)

How taint flows (the rules, kept simple so you can follow them)
---------------------------------------------------------------
* A variable becomes secret when it is assigned an expression that reads a
  secret.  An array becomes secret when a secret is written into it.
* Inside a branch on a secret, everything assigned becomes secret too
  ("implicit flow"), because WHICH assignment ran depends on the secret.
* Passing a secret argument makes that parameter secret inside the callee,
  so a leak inside a helper is still found.
* Built-ins: rotl/rotr/hex/str of a secret are secret; len() is public,
  because the LENGTH of an array is not part of the secret.
* A user function's RETURN value is treated as public.  Returning is how
  code says "this result may be revealed", e.g. the final yes/no of a
  constant-time password compare.  So leaks after a return are not found.

Honest limits: it does not reason about values (a branch on 'k * 0' is
flagged), it does not know which CPU instructions are constant time (it
treats every division as variable-time, which is the safe assumption), and
it trusts the 'secret' marks you give it.
"""

from typing import Callable, Dict, List, Optional, Set, Tuple

from . import ast_nodes as ast
from .analyzer import walk_expr

PUBLIC_BUILTINS = {"len"}           # their result does not depend on the secret's value

HINTS = {
    "SEC014": "do not branch on secrets: compute both results and pick one with a mask, "
              "e.g. r = (a & m) | (b & ~m), or OR together all differences and decide "
              "once at the end, after a 'return' makes the result public",
    "SEC015": "do not index with a secret: read EVERY element and keep the one you need "
              "with a mask, so the memory access pattern is always the same",
    "SEC016": "do not divide secrets: replace division by a constant with a multiply and "
              "shift (Barrett reduction), which is how KyberSlash was fixed",
}

Warn = Callable[[str, str, object, Optional[str]], None]


class _Body:
    """One piece of code we track: a function, or the top-level statements."""

    def __init__(self, name: str, stmts: List[ast.Stmt], fn: Optional[ast.FunctionDecl]):
        self.name = name
        self.stmts = stmts
        self.fn = fn
        self.tainted: Set[str] = set()


class SecretChecker:
    def __init__(self, program: ast.Program, warn: Warn):
        self.program = program
        self.warn = warn
        self.functions: Dict[str, ast.FunctionDecl] = {f.name: f for f in program.functions}
        self.bodies = [_Body(f.name, f.body.body, f) for f in program.functions]
        self.bodies.append(_Body("<main>", program.statements, None))
        # Parameters that are secret, either marked or because a caller passed
        # a secret into them: function name -> set of parameter names.
        self.secret_params: Dict[str, Set[str]] = {
            f.name: {p.name for p in f.params if p.secret} for f in program.functions}

    # ------------------------------------------------------------ entry point
    def run(self) -> None:
        if not self._any_secret():
            return                                  # nothing marked: nothing to do
        changed = True
        rounds = 0
        while changed and rounds < 100:             # a fixpoint; 100 is a safety cap
            changed = False
            rounds += 1
            for body in self.bodies:
                if body.fn is not None:
                    before = len(body.tainted)
                    body.tainted |= self.secret_params[body.name]
                    changed |= len(body.tainted) != before
                changed |= self._flow(body, body.stmts, secret_branch=False)
        for body in self.bodies:
            self._report(body, body.stmts, set())

    def _any_secret(self) -> bool:
        if any(self.secret_params.values()):
            return True
        for body in self.bodies:
            if any(isinstance(s, ast.LetStmt) and s.secret for s in _all_stmts(body.stmts)):
                return True
        return False

    # ------------------------------------------------------------ taint test
    def tainted(self, e: Optional[ast.Expr], names: Set[str]) -> bool:
        """Does the value of `e` depend on a secret?"""
        if e is None:
            return False
        if isinstance(e, ast.Name):
            return e.ident in names
        if isinstance(e, ast.Call):
            if e.callee in self.functions or e.callee in PUBLIC_BUILTINS:
                return False                        # returns are public (see docstring)
            return any(self.tainted(a, names) for a in e.args)
        return any(self.tainted(c, names) for c in _children(e))

    # ------------------------------------------------------------ propagation
    def _flow(self, body: _Body, stmts: List[ast.Stmt], secret_branch: bool) -> bool:
        """One pass that spreads taint through `stmts`.  Returns True if anything changed."""
        changed = False
        t = body.tainted

        def mark(name: str) -> None:
            nonlocal changed
            if name not in t:
                t.add(name)
                changed = True

        for s in stmts:
            for e in _stmt_exprs(s):
                changed |= self._calls(e, t)
            if isinstance(s, ast.LetStmt):
                if s.secret or secret_branch or self.tainted(s.value, t):
                    mark(s.name)
            elif isinstance(s, ast.AssignStmt):
                if secret_branch or self.tainted(s.value, t):
                    mark(s.name)
            elif isinstance(s, ast.IndexAssignStmt):
                if secret_branch or self.tainted(s.value, t):
                    mark(s.name)
            elif isinstance(s, ast.Block):
                changed |= self._flow(body, s.body, secret_branch)
            elif isinstance(s, ast.IfStmt):
                inner = secret_branch or self.tainted(s.condition, t)
                changed |= self._flow(body, [s.then_block], inner)
                if s.else_block is not None:
                    changed |= self._flow(body, [s.else_block], inner)
            elif isinstance(s, ast.WhileStmt):
                inner = secret_branch or self.tainted(s.condition, t)
                changed |= self._flow(body, [s.body], inner)
        return changed

    def _calls(self, e: ast.Expr, t: Set[str]) -> bool:
        """A secret argument makes the callee's parameter secret."""
        changed = False
        for node in walk_expr(e):
            if isinstance(node, ast.Call) and node.callee in self.functions:
                params = self.functions[node.callee].params
                for param, arg in zip(params, node.args):
                    if self.tainted(arg, t) and param.name not in self.secret_params[node.callee]:
                        self.secret_params[node.callee].add(param.name)
                        changed = True
        return changed

    # ------------------------------------------------------------ reporting
    def _report(self, body: _Body, stmts: List[ast.Stmt], seen: Set[Tuple[str, int]]) -> None:
        t = body.tainted
        where = "top-level code" if body.fn is None else f"'{body.name}'"

        def emit(rule: str, message: str, location) -> None:
            key = (rule, location.line)
            if key not in seen:
                seen.add(key)
                self.warn(rule, f"in {where}, {message}", location, HINTS[rule])

        for s in stmts:
            cond = getattr(s, "condition", None)
            if isinstance(s, (ast.IfStmt, ast.WhileStmt, ast.AssertStmt)) and self.tainted(cond, t):
                kind = {ast.IfStmt: "'if'", ast.WhileStmt: "'while'",
                        ast.AssertStmt: "'assert'"}[type(s)]
                emit("SEC014", f"{kind} condition depends on secret {self._names(cond, t)}",
                     s.location)
            if isinstance(s, ast.IndexAssignStmt) and self.tainted(s.index, t):
                emit("SEC015", f"array write '{s.name}[...]' uses a secret index "
                     f"{self._names(s.index, t)}", s.location)
            for e in _stmt_exprs(s):
                for node in walk_expr(e):
                    if isinstance(node, ast.Index) and self.tainted(node.index, t):
                        emit("SEC015", f"array read uses a secret index "
                             f"{self._names(node.index, t)}", node.location)
                    elif (isinstance(node, ast.Binary) and node.op in ("/", "%")
                          and (self.tainted(node.left, t) or self.tainted(node.right, t))):
                        both = ast.Binary(node.location, "+", node.left, node.right)
                        emit("SEC016", f"'{node.op}' on secret {self._names(both, t)} "
                             f"takes a value-dependent time on many CPUs", node.location)
            if isinstance(s, ast.Block):
                self._report(body, s.body, seen)
            elif isinstance(s, ast.IfStmt):
                self._report(body, [s.then_block], seen)
                if s.else_block is not None:
                    self._report(body, [s.else_block], seen)
            elif isinstance(s, ast.WhileStmt):
                self._report(body, [s.body], seen)

    def _names(self, e: ast.Expr, t: Set[str]) -> str:
        names = sorted({n.ident for n in walk_expr(e) if isinstance(n, ast.Name) and n.ident in t})
        return ", ".join(f"'{n}'" for n in names) or "data"


# ------------------------------------------------------------ small helpers
def _children(e: ast.Expr) -> List[ast.Expr]:
    from .analyzer import children
    return children(e)


def _stmt_exprs(s: ast.Stmt) -> List[ast.Expr]:
    """Expressions that belong directly to one statement (not nested blocks)."""
    from .analyzer import stmt_exprs
    return stmt_exprs(s)


def _all_stmts(stmts: List[ast.Stmt]):
    from .analyzer import walk_stmts
    return walk_stmts(stmts)


def check_secrets(program: ast.Program, warn: Warn) -> None:
    """Run the constant-time checker; `warn(rule, message, location, hint)`."""
    SecretChecker(program, warn).run()
