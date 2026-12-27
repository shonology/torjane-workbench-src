"""
analyzer.py - Static security analysis (a small "linter" for risky code).

Runs on the *typed* AST after semantic checking.  Unlike the semantic checker,
these checks do not make a program invalid; they flag code that is likely to
crash, hang, or hide a bug.  Each rule maps to a CWE (Common Weakness
Enumeration) entry, which is how real tools (CodeQL, SonarQube, Semgrep,
Ghidra scripts) classify findings.

    Rule    CWE        What it finds
    SEC001  CWE-369    Division / modulo by zero, or by a value never checked for zero
    SEC002  CWE-835    Loops that can never end (infinite loops)
    SEC003  CWE-674    Recursion with no obvious base case (stack exhaustion)
    SEC004  CWE-190    Constant arithmetic that overflows 64-bit integers
    SEC005  CWE-561    Dead code: statements after 'return'
    SEC006  CWE-570/1  Conditions that are always false / always true
    SEC007  -          A variable shadows another variable with the same name
    SEC008  CWE-252    A function's return value is ignored
    SEC009  CWE-1335   Shift by a negative amount or by >= the bit width
    SEC010  CWE-197    A constant conversion ('as') that changes the value
    SEC011  CWE-129    Constant array index that is out of bounds
    SEC012  CWE-193    Off-by-one loop bound: 'while i <= len(a)' then a[i]
    SEC013  CWE-1284   A loop indexes an array up to a length PARAMETER that is
                       never checked (no 'requires', no early-exit 'if'): the
                       caller controls how far it reads or writes (CWE-787/125)
    SEC014  CWE-208    A branch ('if', 'while', 'assert') depends on a 'secret'
    SEC015  CWE-208    An array index depends on a 'secret' (cache timing)
    SEC016  CWE-208    A division or modulo uses a 'secret' (KyberSlash)
                       SEC014-016 live in consttime.py (a taint analysis)

Contracts help the analysis: 'requires n != 0' and 'assert d > 0' are treated
like an 'if' that already checked the value, so SEC001 stays quiet after them.

Why SEC009-SEC012 matter outside Torjane: in C, an out-of-range shift is
*undefined behaviour* and an out-of-bounds index is a memory-safety bug
(CWE-125 read / CWE-787 write).  Torjane stops both at run time, but finding
them before the program runs is cheaper, and the same rules apply to C code.

Note: "use of uninitialised variable" (CWE-457) cannot happen in Torjane,
because the language *requires* every 'let' to have a value.  That is
"secure by design": removing a bug class in the language instead of
detecting it afterwards.

Static analysis is always an approximation.  These rules are *heuristics*:
they can miss problems (false negatives) and can occasionally warn about
safe code (false positives).  The data-flow tracking for SEC001 is
deliberately simple so it stays readable.
"""

from typing import Dict, List, Optional, Set, Tuple

from . import ast_nodes as ast
from .errors import DiagnosticBag
from .mtypes import INTEGER_TYPES, INT_MAX, INT_MIN, array_info, bits, fits, is_unsigned, wrap
from .optimizer import eval_int_op, int_div, int_mod

RULES = {
    "SEC001": "CWE-369 Divide By Zero",
    "SEC002": "CWE-835 Infinite Loop",
    "SEC003": "CWE-674 Uncontrolled Recursion",
    "SEC004": "CWE-190 Integer Overflow",
    "SEC005": "CWE-561 Dead Code",
    "SEC006": "CWE-570/571 Expression Always False/True",
    "SEC007": "Variable Shadowing",
    "SEC008": "CWE-252 Unchecked Return Value",
    "SEC009": "CWE-1335 Incorrect Bitwise Shift of Integer",
    "SEC010": "CWE-197 Numeric Truncation Error",
    "SEC011": "CWE-129 Improper Validation of Array Index",
    "SEC012": "CWE-193 Off-by-one Error",
    "SEC013": "CWE-1284 Improper Validation of Specified Quantity in Input",
    "SEC014": "CWE-208 Observable Timing Discrepancy (secret branch)",
    "SEC015": "CWE-208 Observable Timing Discrepancy (secret index)",
    "SEC016": "CWE-208 Observable Timing Discrepancy (secret division)",
}


# ---------------------------------------------------------------- helpers
def const_int(e: ast.Expr) -> Optional[int]:
    """Evaluate an integer expression made only of literals (no variables).

    For 'int' + - * the exact (unbounded) result is returned, so SEC004 can
    see that it overflows.  Unsigned results wrap, as they do at run time.
    """
    if isinstance(e, ast.IntLiteral):
        return e.value
    if isinstance(e, ast.Unary) and e.op in ("-", "~"):
        v = const_int(e.operand)
        if v is None:
            return None
        return -v if e.op == "-" else wrap(~v, e.type or "int")
    if isinstance(e, ast.Cast):
        v = const_int(e.value)
        if v is None and isinstance(e.value, ast.BoolLiteral):
            v = int(e.value.value)
        return wrap(v, e.target) if v is not None else None
    if isinstance(e, ast.Binary) and e.op in ("+", "-", "*", "/", "%", "&", "|", "^",
                                              "<<", ">>"):
        a, b = const_int(e.left), const_int(e.right)
        if a is None or b is None:
            return None
        t = e.type or "int"
        if t == "int" and e.op in ("+", "-", "*"):
            return {"+": a + b, "-": a - b, "*": a * b}[e.op]
        return eval_int_op(e.op, a, b, t)
    return None


def const_bool(e: ast.Expr) -> Optional[bool]:
    """Evaluate a bool expression made only of literals, if possible."""
    if isinstance(e, ast.BoolLiteral):
        return e.value
    if isinstance(e, ast.Unary) and e.op == "not":
        v = const_bool(e.operand)
        return (not v) if v is not None else None
    if isinstance(e, ast.Binary):
        if e.op in ("<", "<=", ">", ">=", "==", "!="):
            a, b = const_int(e.left), const_int(e.right)
            if a is not None and b is not None:
                return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b,
                        "==": a == b, "!=": a != b}[e.op]
        if e.op in ("and", "or"):
            a, b = const_bool(e.left), const_bool(e.right)
            # "X and false" is always false; "X or true" is always true.
            decisive = (e.op == "or")
            if a is decisive or b is decisive:
                return decisive
            if a is not None and b is not None:
                return (a and b) if e.op == "and" else (a or b)
    return None


def children(e: Optional[ast.Expr]) -> List[ast.Expr]:
    """The direct sub-expressions of an expression."""
    if isinstance(e, ast.Unary):
        return [e.operand]
    if isinstance(e, ast.Binary):
        return [e.left, e.right]
    if isinstance(e, ast.Call):
        return list(e.args)
    if isinstance(e, ast.Cast):
        return [e.value]
    if isinstance(e, ast.Index):
        return [e.array, e.index]
    if isinstance(e, ast.ArrayLiteral):
        return list(e.elements)
    if isinstance(e, ast.ArrayRepeat):
        return [e.value]
    return []


def walk_expr(e: Optional[ast.Expr]):
    """Yield `e` and every expression inside it."""
    if e is None:
        return
    stack = [e]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(children(node))


def stmt_exprs(s: ast.Stmt) -> List[ast.Expr]:
    """The expressions that belong directly to one statement."""
    return [x for x in (getattr(s, "value", None), getattr(s, "expr", None),
                        getattr(s, "condition", None), getattr(s, "index", None))
            if isinstance(x, ast.Expr)]


def names_in(e: ast.Expr) -> Set[str]:
    """All variable names read by an expression."""
    return {x.ident for x in walk_expr(e) if isinstance(x, ast.Name)}


def has_call(e: ast.Expr) -> bool:
    return any(isinstance(x, ast.Call) for x in walk_expr(e))


def calls_in(e: Optional[ast.Expr]) -> Set[str]:
    return {x.callee for x in walk_expr(e) if isinstance(x, ast.Call)}


def walk_stmts(stmts: List[ast.Stmt]):
    """Yield every statement, including nested ones."""
    for s in stmts:
        yield s
        if isinstance(s, ast.Block):
            yield from walk_stmts(s.body)
        elif isinstance(s, ast.IfStmt):
            yield from walk_stmts([s.then_block])
            if s.else_block is not None:
                yield from walk_stmts([s.else_block])
        elif isinstance(s, ast.WhileStmt):
            yield from walk_stmts([s.body])


def always_exits(s: ast.Stmt) -> bool:
    """True if every path through `s` ends in a return."""
    if isinstance(s, ast.ReturnStmt):
        return True
    if isinstance(s, ast.Block):
        return any(always_exits(x) for x in s.body)
    if isinstance(s, ast.IfStmt):
        return (s.else_block is not None and always_exits(s.then_block)
                and always_exits(s.else_block))
    return False


def _is_zero(e: ast.Expr) -> bool:
    return const_int(e) == 0


# "Facts" are what we know about variables at a point in the program.
# nonzero: names known to be != 0.   positive: names known to be > 0.
Facts = Tuple[frozenset, frozenset]
EMPTY: Facts = (frozenset(), frozenset())


def _merge(a: Facts, b: Facts) -> Facts:
    return (a[0] | b[0], a[1] | b[1])


def facts_from_condition(cond: ast.Expr, truth: bool) -> Facts:
    """What we learn about variables if `cond` evaluated to `truth`.

    Examples:  (x != 0, True)  -> x is nonzero
               (x == 0, False) -> x is nonzero
               (x > 0, True)   -> x is positive
    """
    if isinstance(cond, ast.Unary) and cond.op == "not":
        return facts_from_condition(cond.operand, not truth)
    if not isinstance(cond, ast.Binary):
        return EMPTY
    op, l, r = cond.op, cond.left, cond.right
    if op == "and" and truth:        # both sides were true
        return _merge(facts_from_condition(l, True), facts_from_condition(r, True))
    if op == "or" and not truth:     # both sides were false
        return _merge(facts_from_condition(l, False), facts_from_condition(r, False))
    # Normalise "0 < x" into "x > 0" so we only handle one shape.
    flip = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
    if isinstance(r, ast.Name) and _is_zero(l) and op in flip:
        l, r, op = r, l, flip[op]
    if not (isinstance(l, ast.Name) and _is_zero(r)):
        return EMPTY
    x = frozenset({l.ident})
    if (op == "!=" and truth) or (op == "==" and not truth) or (op == "<" and truth):
        return (x, frozenset())
    if (op == ">" and truth) or (op == "<=" and not truth):
        return (x, x)
    return EMPTY


class SecurityAnalyzer:
    def __init__(self, diagnostics: DiagnosticBag):
        self.diag = diagnostics
        self.fn: Optional[ast.FunctionDecl] = None
        # Variable -> type, so 'a[9] = 0;' can be checked against a's length.
        # (Names are unique enough for this heuristic; shadowing is SEC007.)
        self._var_types: Dict[str, str] = {}

    def _warn(self, rule: str, message: str, location, hint=None):
        cwe = RULES[rule].split()[0]
        tag = f"{rule} {cwe}" if cwe.startswith("CWE") else rule
        self.diag.warning("security", f"[{tag}] {message}",
                          location, hint)

    # ------------------------------------------------------------ entry point
    def analyze(self, program: ast.Program) -> None:
        for fn in program.functions:
            self.fn = fn
            self._var_types = {p.name: p.type for p in fn.params}
            self._check_recursion(fn)
            self._check_length_params(fn)
            params = {p.name for p in fn.params}
            # What 'requires' promises is known to be true when the body starts.
            facts = EMPTY
            for clause in fn.requires + fn.ensures:
                self._constant_contract(clause.condition, clause.kind)
            for clause in fn.requires:
                facts = _merge(facts, facts_from_condition(clause.condition, True))
            self._block(fn.body.body, facts, [set(params)])
        self.fn = None
        self._var_types = {}
        self._block(program.statements, EMPTY, [set()])
        # SEC014-SEC016: follow values marked 'secret' (imported here to avoid
        # a circular import, because consttime.py reuses this file's helpers).
        from .consttime import check_secrets
        check_secrets(program, self._warn)

    # ------------------------------------------------------------ SEC003
    def _check_recursion(self, fn: ast.FunctionDecl) -> None:
        stmts = list(walk_stmts(fn.body.body))
        calls = set()
        for s in stmts:
            for e in stmt_exprs(s):
                calls |= calls_in(e)
        if fn.name not in calls:
            return
        has_branch = any(isinstance(s, ast.IfStmt) for s in stmts)
        returns = [s for s in stmts if isinstance(s, ast.ReturnStmt)]
        base_case = any(s.value is None or fn.name not in calls_in(s.value) for s in returns)
        if not has_branch or (fn.return_type != "void" and not base_case):
            self._warn("SEC003", f"function '{fn.name}' calls itself without an obvious "
                       "base case; it may recurse until the stack is exhausted",
                       fn.location, "add an 'if' that returns without recursing")

    # ------------------------------------------------------------ contracts
    def _constant_contract(self, cond: ast.Expr, kind: str) -> None:
        value = const_bool(cond)
        if value is not None:
            what = "can never fail (remove it)" if value else "ALWAYS fails"
            self._warn("SEC006", f"this '{kind}' is always {str(value).lower()}, so it "
                       f"{what}", cond.location)

    # ------------------------------------------------------------ SEC013
    def _check_length_params(self, fn: ast.FunctionDecl) -> None:
        """Find  while i < n { ... a[i] ... }  where n is an unchecked parameter.

        This is the shape of a classic buffer overflow: the CALLER decides how
        many bytes are copied (n), but nothing compares n with the size of the
        buffer.  A parameter counts as checked if a 'requires' mentions it, or
        an earlier top-level 'if' that mentions it always returns (a guard)."""
        int_params = {p.name for p in fn.params if p.type in ("int", "u8", "u32", "u64")}
        if not int_params:
            return
        checked: Set[str] = set()
        for clause in fn.requires:
            checked |= names_in(clause.condition)
        for top in fn.body.body:
            if isinstance(top, ast.IfStmt) and always_exits(top.then_block):
                checked |= names_in(top.condition)
            for loop in walk_stmts([top]):
                if isinstance(loop, ast.WhileStmt):
                    self._loop_bound(loop, int_params - checked, fn)

    def _loop_bound(self, loop: ast.WhileStmt, unchecked: Set[str], fn) -> None:
        # Comparisons 'i < n' / 'i <= n' in the condition (also inside 'and').
        bounds = []
        for e in walk_expr(loop.condition):
            if isinstance(e, ast.Binary) and e.op in ("<", "<=") and \
                    isinstance(e.left, ast.Name) and isinstance(e.right, ast.Name):
                bounds.append((e.left.ident, e.right.ident))
        # If the condition ALSO compares with a constant or len(...)
        # ('i < n and i < 16') the loop is limited anyway.
        limited = any(isinstance(e, ast.Binary) and e.op in ("<", "<=") and
                      (const_int(e.right) is not None or
                       (isinstance(e.right, ast.Call) and e.right.callee == "len"))
                      for e in walk_expr(loop.condition))
        if limited:
            return
        for counter, bound in bounds:
            if bound not in unchecked:
                continue
            # Does the body index an array with the counter?
            for inner in walk_stmts(loop.body.body):
                indexes = [x.index for e in stmt_exprs(inner) for x in walk_expr(e)
                           if isinstance(x, ast.Index)]
                if isinstance(inner, ast.IndexAssignStmt):
                    indexes.append(inner.index)
                if any(counter in names_in(ix) for ix in indexes):
                    self._warn("SEC013", f"'{fn.name}' indexes an array up to its parameter "
                               f"'{bound}', but '{bound}' is never checked against the "
                               "array's size", loop.location,
                               f"add a contract such as  requires {bound} <= <array size>  "
                               f"or an early 'if {bound} > ... {{ return ...; }}'")
                    return

    # ------------------------------------------------------------ statements
    def _block(self, stmts: List[ast.Stmt], facts: Facts, scopes: List[Set[str]]) -> Facts:
        for i, s in enumerate(stmts):
            facts = self._stmt(s, facts, scopes)
            if always_exits(s) and i + 1 < len(stmts):
                self._warn("SEC005", "this code can never run (it follows a 'return')",
                           stmts[i + 1].location, "delete it, or move it before the return")
                break
        return facts

    def _stmt(self, s: ast.Stmt, facts: Facts, scopes: List[Set[str]]) -> Facts:
        if isinstance(s, ast.LetStmt):
            self._expr(s.value, facts)
            if any(s.name in scope for scope in scopes[:-1]):
                self._warn("SEC007", f"'{s.name}' shadows a variable with the same name "
                           "from an outer scope", s.location, "use a different name")
            scopes[-1].add(s.name)
            return self._assigned(s.name, s.value, facts)
        if isinstance(s, ast.AssignStmt):
            self._expr(s.value, facts)
            return self._assigned(s.name, s.value, facts)
        if isinstance(s, ast.IndexAssignStmt):
            self._expr(s.index, facts)
            self._expr(s.value, facts)
            info = array_info(self._var_types.get(s.name))
            if info:
                self._check_const_index(s.index, info[1], s.name)
            return facts
        if isinstance(s, (ast.PrintStmt, ast.ReturnStmt)):
            if s.value is not None:
                self._expr(s.value, facts)
            return facts
        if isinstance(s, ast.ExprStmt):
            self._expr(s.expr, facts)
            if isinstance(s.expr, ast.Call) and s.expr.type not in (None, "void"):
                self._warn("SEC008", f"the {s.expr.type} returned by '{s.expr.callee}' is "
                           "ignored", s.location, "store or check the result")
            return facts
        if isinstance(s, ast.Block):
            scopes.append(set())
            self._block(s.body, facts, scopes)
            scopes.pop()
            return facts
        if isinstance(s, ast.IfStmt):
            self._expr(s.condition, facts)
            value = const_bool(s.condition)
            if value is not None:
                self._warn("SEC006", f"this 'if' condition is always {str(value).lower()}",
                           s.condition.location)
            self._stmt(s.then_block, _merge(facts, facts_from_condition(s.condition, True)), scopes)
            if s.else_block is not None:
                self._stmt(s.else_block, _merge(facts, facts_from_condition(s.condition, False)),
                           scopes)
            # "if b == 0 { return ...; }" guards everything after it.
            if s.else_block is None and always_exits(s.then_block):
                return _merge(facts, facts_from_condition(s.condition, False))
            return facts
        if isinstance(s, ast.WhileStmt):
            return self._while(s, facts, scopes)
        if isinstance(s, ast.AssertStmt):
            self._expr(s.condition, facts)
            self._constant_contract(s.condition, "assert")
            # After 'assert d != 0;' the program only continues if d != 0.
            return _merge(facts, facts_from_condition(s.condition, True))
        return facts

    def _while(self, s: ast.WhileStmt, facts: Facts, scopes) -> Facts:
        body_stmts = list(walk_stmts(s.body.body))
        assigned = {x.name for x in body_stmts
                    if isinstance(x, (ast.AssignStmt, ast.IndexAssignStmt))}
        self._check_off_by_one(s, body_stmts)
        has_return = any(isinstance(x, ast.ReturnStmt) for x in body_stmts)
        value = const_bool(s.condition)

        # SEC002 / SEC006: loops that never end or never run.
        if value is False:
            self._warn("SEC006", "this loop condition is always false, so the body never runs",
                       s.condition.location)
        elif value is True and not has_return:
            self._warn("SEC002", "'while true' loop with no 'return' never ends",
                       s.location, "add a condition that eventually becomes false")
        elif value is None and not has_return and not has_call(s.condition):
            cond_vars = names_in(s.condition)
            if cond_vars and not (cond_vars & assigned):
                self._warn("SEC002", "none of the variables in this loop condition "
                           f"({', '.join(sorted(cond_vars))}) change inside the loop, "
                           "so it never ends once entered",
                           s.location, "update the loop variable inside the body")

        # Facts about variables changed in the loop may not hold on the next
        # iteration, unless the change keeps them positive (e.g. d = d + 1).
        nonzero, positive = facts
        for name in assigned:
            if not self._keeps_positive(name, body_stmts, positive):
                nonzero, positive = nonzero - {name}, positive - {name}
        entry = (nonzero, positive)
        self._expr(s.condition, entry)
        self._stmt(s.body, _merge(entry, facts_from_condition(s.condition, True)), scopes)
        return _merge(entry, facts_from_condition(s.condition, False))

    def _check_off_by_one(self, s: ast.WhileStmt, body_stmts) -> None:
        """SEC012: 'while i <= len(a) { ... a[i] ... }' reads one past the end."""
        c = s.condition
        if not (isinstance(c, ast.Binary) and c.op == "<=" and isinstance(c.left, ast.Name)):
            return
        i = c.left.ident
        for stmt in body_stmts:
            for e in stmt_exprs(stmt):
                for x in walk_expr(e):
                    if not (isinstance(x, ast.Index) and isinstance(x.index, ast.Name)
                            and x.index.ident == i and isinstance(x.array, ast.Name)):
                        continue
                    info = array_info(x.array.type)
                    bound = c.right
                    is_len = (isinstance(bound, ast.Call) and bound.callee == "len"
                              and isinstance(bound.args[0], ast.Name)
                              and bound.args[0].ident == x.array.ident)
                    if is_len or (info and const_int(bound) == info[1]):
                        self._warn("SEC012", f"loop runs while {i} <= the length of "
                                   f"'{x.array.ident}', so {x.array.ident}[{i}] reads one "
                                   "element past the end", c.location,
                                   f"use '{i} < ...' instead of '<='")
                        return

    def _check_const_index(self, index: ast.Expr, length: int, name: str) -> None:
        v = const_int(index)
        if v is not None and not 0 <= v < length:
            self._warn("SEC011", f"index {v} is outside '{name}' (valid: 0..{length - 1}); "
                       "this always fails at run time", index.location)

    @staticmethod
    def _keeps_positive(name, body_stmts, positive) -> bool:
        if name not in positive:
            return False
        for x in body_stmts:
            if isinstance(x, ast.AssignStmt) and x.name == name:
                v = x.value
                ok = (isinstance(v, ast.Binary) and v.op in ("+", "*")
                      and isinstance(v.left, ast.Name) and v.left.ident == name
                      and (const_int(v.right) or 0) > 0)
                if not ok:
                    return False
        return True

    def _assigned(self, name: str, value: ast.Expr, facts: Facts) -> Facts:
        if value is not None and value.type:
            self._var_types[name] = value.type
        """Update facts after `name = value`."""
        nonzero, positive = facts
        nonzero, positive = nonzero - {name}, positive - {name}   # old facts are void
        v = const_int(value)
        if v is not None and v != 0:
            nonzero = nonzero | {name}
            if v > 0:
                positive = positive | {name}
        return (nonzero, positive)

    # ------------------------------------------------------------ expressions
    def _expr(self, e: Optional[ast.Expr], facts: Facts) -> None:
        if e is None:
            return
        if isinstance(e, ast.Unary):
            self._expr(e.operand, facts)
        elif isinstance(e, ast.Call):
            for a in e.args:
                self._expr(a, facts)
        elif isinstance(e, (ast.ArrayLiteral, ast.ArrayRepeat)):
            for a in children(e):
                self._expr(a, facts)
        elif isinstance(e, ast.Cast):
            self._expr(e.value, facts)
            v = const_int(e.value)
            if v is not None and e.target in INTEGER_TYPES and not fits(v, e.target):
                self._warn("SEC010", f"converting {v} to {e.target} changes the value to "
                           f"{wrap(v, e.target)}", e.location,
                           f"{e.target} holds only values in its range; write the intended "
                           "value directly if the wrap-around is on purpose")
        elif isinstance(e, ast.Index):
            self._expr(e.array, facts)
            self._expr(e.index, facts)
            info = array_info(e.array.type)
            if info and isinstance(e.array, ast.Name):
                self._check_const_index(e.index, info[1], e.array.ident)
        elif isinstance(e, ast.Binary):
            self._expr(e.left, facts)
            # Short-circuit: in "A and B", B only runs if A was true.
            if e.op == "and":
                self._expr(e.right, _merge(facts, facts_from_condition(e.left, True)))
            elif e.op == "or":
                self._expr(e.right, _merge(facts, facts_from_condition(e.left, False)))
            else:
                self._expr(e.right, facts)

            if e.op in ("/", "%"):
                self._check_divisor(e, facts)
            elif e.op in ("<<", ">>"):
                amount = const_int(e.right)
                width = bits(e.type)
                if amount is not None and not 0 <= amount < width:
                    self._warn("SEC009", f"shifting a {e.type} by {amount} is out of range "
                               f"(must be 0..{width - 1}); this always fails at run time",
                               e.right.location,
                               "in C this is undefined behaviour; use rotl/rotr to rotate")
            elif e.op in ("+", "-", "*") and not is_unsigned(e.type):
                v = const_int(e)
                if v is not None and not (INT_MIN <= v <= INT_MAX):
                    self._warn("SEC004", "this constant expression overflows a 64-bit int",
                               e.location)

    def _check_divisor(self, e: ast.Binary, facts: Facts) -> None:
        word = "division" if e.op == "/" else "modulo"
        d = e.right
        dv = const_int(d)
        if dv == 0:
            self._warn("SEC001", f"{word} by zero always fails here", d.location)
        elif dv is not None:
            return                                  # a nonzero constant is safe
        elif isinstance(d, ast.Name):
            if d.ident not in facts[0]:
                self._warn("SEC001", f"divisor '{d.ident}' is not checked for zero before "
                           f"this {word}", d.location,
                           f"guard it, e.g. 'if {d.ident} == 0 {{ return ...; }}'")
        else:
            self._warn("SEC001", f"the divisor of this {word} could be zero", d.location,
                       "compute it into a variable and check it first")
