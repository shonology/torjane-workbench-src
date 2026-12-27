"""
semantic.py - Phase 3: check that the program *means* something valid.

The parser only checks shape ("is this a well-formed if-statement?").
The semantic checker checks meaning:
  * every variable is declared before use, and not declared twice in a scope
  * types match  (you cannot add an int to a bool, conditions must be bool, ...)
  * functions are called with the right number and types of arguments
  * non-void functions return a value on every path
  * 'return' only appears inside functions
  * integer types never mix silently: u32 + u64 is an error, you must write
    'x as u64'.  A plain literal such as 7 adapts to the type it is used with.
  * arrays have a fixed length known at compile time, and functions cannot
    return arrays (they are passed by reference, like in C)
  * contracts ('requires' / 'ensures') and 'assert' conditions are bools,
    and contracts may only call built-in functions, so checking a contract
    can never print, loop forever or change any variable (no side effects)
It also annotates each expression node with its type (`expr.type`) for the
code generator, and gives "did you mean ...?" hints using difflib.
"""

import difflib
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import ast_nodes as ast
from .errors import DiagnosticBag
from .mtypes import (INT_MAX, INTEGER_TYPES, SCALAR_TYPES, CASTABLE_FROM, UNSIGNED_BITS,
                     array_info, bits, fits, is_array, is_integer, is_mod, is_prime,
                     is_unsigned, mod_modulus, pretty, wrap)
from .optimizer import int_div, int_mod

# Built-in functions: name -> short description (shown in "did you mean" hints
# and in the README).  Several are *generic* (they accept more than one type),
# so their checks live in _builtin_call() below.
BUILTINS: Dict[str, str] = {
    "len":  "len(s: string | array) -> int        number of characters / elements",
    "str":  "str(x: integer | bool) -> string     decimal text, e.g. str(42)",
    "hex":  "hex(x: integer) -> string            zero-padded hex, e.g. hex(255 as u8) = ff",
    "rotl": "rotl(x: uN, n: uN) -> uN             rotate bits left  (n is taken mod N)",
    "rotr": "rotr(x: uN, n: uN) -> uN             rotate bits right (n is taken mod N)",
    # Torjane 2: one character from its code.  Only printable ASCII (32..126)
    # comes back as itself; anything else becomes "." so that decrypted or
    # attacker-chosen bytes can never send control codes to the terminal.
    "ascii": "ascii(c: integer) -> string         the character with code c, e.g. ascii(65) = A",
    # Torjane 2 'mod q' arithmetic (see modlower.py)
    "inv":  "inv(x: mod q) -> mod q               x to the power -1 (q must be prime, x != 0)",
    "pow":  "pow(x: mod q, e: int) -> mod q       x to the power e (e >= 0)",
    # Constant-time helpers: their running time never depends on the values,
    # so they are safe to use on 'secret' data (see consttime.py).
    "ct_equal":  "ct_equal(a: array, b: array) -> bool   compares every element, always",
    "ct_select": "ct_select(c: bool, a: T, b: T) -> T    a if c else b, without a branch",
    "ct_lookup": "ct_lookup(t: array, i: int) -> elem    t[i], reading every element",
    # 'big' integers (Torjane 2; the VM only)
    "powmod": "powmod(b: big, e: big, m: big) -> big   b**e mod m (e >= 0, m > 0)",
    "invmod": "invmod(a: big, m: big) -> big           a**-1 mod m (error if none exists)",
    "gcd":    "gcd(a: big, b: big) -> big              greatest common divisor",
    "isqrt":  "isqrt(n: big) -> big                    floor of the square root (n >= 0)",
    "bitlen": "bitlen(n: big) -> int                   number of bits, e.g. bitlen(255) = 8",
}
BIG_BUILTINS = {"powmod": 3, "invmod": 2, "gcd": 2, "isqrt": 1, "bitlen": 1}

# Library built-ins added for Torjane 2.  A program may define its own
# function with one of these names (older programs did, e.g. ct_equal); then
# its own function is used.  The original five (len, str, hex, rotl, rotr)
# stay reserved.
LIBRARY_BUILTINS = {"ascii", "inv", "pow", "ct_equal", "ct_select", "ct_lookup", *BIG_BUILTINS}


def is_library_call(e: ast.Call, user_functions) -> bool:
    """Does this call go to a library built-in (not to the program's own function)?"""
    return e.callee in LIBRARY_BUILTINS and e.callee not in user_functions

BUILTIN_ARGC = {"rotl": 2, "rotr": 2, "pow": 2, "ct_equal": 2, "ct_select": 3, "ct_lookup": 2,
                **BIG_BUILTINS}


def _is_scalar(t: Optional[str]) -> bool:
    """Values that fit in one array cell: int, u8/u32/u64, bool and mod q."""
    return t in SCALAR_TYPES or is_mod(t)


@dataclass
class FunctionSig:
    params: List[str]
    return_type: str


@dataclass
class VarInfo:
    type: str
    location: ast.SourceLocation
    used: bool = False


class Scope:
    """One level of variables (global, function body, or block)."""

    def __init__(self, parent: Optional["Scope"] = None):
        self.parent = parent
        self.vars: Dict[str, VarInfo] = {}

    def lookup(self, name: str) -> Optional[VarInfo]:
        scope = self
        while scope is not None:
            if name in scope.vars:
                return scope.vars[name]
            scope = scope.parent
        return None

    def all_names(self) -> List[str]:
        names, scope = [], self
        while scope is not None:
            names.extend(scope.vars)
            scope = scope.parent
        return names


def _did_you_mean(name: str, candidates: List[str]) -> Optional[str]:
    close = difflib.get_close_matches(name, candidates, n=1, cutoff=0.6)
    return f"did you mean '{close[0]}'?" if close else None


_LITERAL_OPS = ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>")


def _literal_value(e: ast.Expr, want: str) -> Optional[int]:
    """Exact value of an expression built only from integer literals, such
    as '2 * 3' or '1 << 20', or None if it uses anything else (a variable, a
    call) or cannot be computed (division by zero, a bad shift).

    Lets constant expressions adapt to their context like a single literal:
    'x + 2 * 3' works when x is a u32.  The value is exact (no wrapping), so
    'let b: u8 = 200 + 100;' is still rejected because 300 does not fit."""
    if isinstance(e, ast.IntLiteral):
        return e.value
    if isinstance(e, ast.Unary) and e.op in ("-", "~"):
        if e.op == "-" and want not in ("int", "big"):
            return None                      # unsigned values cannot be negated
        v = _literal_value(e.operand, want)
        if v is None:
            return None
        return -v if e.op == "-" else wrap(~v, want)
    if isinstance(e, ast.Binary) and e.op in _LITERAL_OPS:
        a, b = _literal_value(e.left, want), _literal_value(e.right, want)
        if a is None or b is None:
            return None
        if e.op in ("/", "%") and b == 0:
            return None
        if e.op in ("<<", ">>") and not 0 <= b < bits(want):
            return None
        return {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
                "/": lambda: int_div(a, b), "%": lambda: int_mod(a, b),
                "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
                "<<": lambda: a << b, ">>": lambda: a >> b}[e.op]()
    return None


def _set_type(e: ast.Expr, t: str) -> None:
    """Re-type a literal-only expression tree (checked by _literal_value)."""
    e.type = t
    for child in ((e.operand,) if isinstance(e, ast.Unary) else
                  (e.left, e.right) if isinstance(e, ast.Binary) else ()):
        _set_type(child, t)


def _sub_exprs(e: ast.Expr):
    """Yield `e` and every expression inside it (depth-first)."""
    yield e
    for child in vars(e).values():
        if isinstance(child, ast.Expr):
            yield from _sub_exprs(child)
        elif isinstance(child, list):
            for item in child:
                if isinstance(item, ast.Expr):
                    yield from _sub_exprs(item)


def _is_array_literal(e: ast.Expr) -> bool:
    return isinstance(e, (ast.ArrayLiteral, ast.ArrayRepeat))


class SemanticChecker:
    def __init__(self, diagnostics: DiagnosticBag):
        self.diag = diagnostics
        self.functions: Dict[str, FunctionSig] = {}
        self.scope = Scope()
        self.current_function: Optional[ast.FunctionDecl] = None
        self._param_infos: set = set()

    # ------------------------------------------------------------ helpers
    def _error(self, message, location, hint=None):
        self.diag.error("semantic", message, location, hint)

    def _push(self):
        self.scope = Scope(self.scope)

    def _pop(self):
        # Warn about variables that were declared but never read.
        for name, info in self.scope.vars.items():
            if not info.used and not name.startswith("_"):
                self.diag.warning("semantic", f"variable '{name}' is never used",
                                  info.location,
                                  "remove it, or prefix the name with '_' to silence this")
        self.scope = self.scope.parent

    # ------------------------------------------------------------ program
    def check(self, program: ast.Program) -> None:
        # Pass 1: record every function signature first, so functions can
        # call each other (and themselves) regardless of order in the file.
        for fn in program.functions:
            if fn.name in self.functions or (fn.name in BUILTINS and
                                              fn.name not in LIBRARY_BUILTINS):
                self._error(f"function '{fn.name}' is already defined", fn.location)
                continue
            self.functions[fn.name] = FunctionSig([p.type for p in fn.params], fn.return_type)

        # Pass 2: check function bodies.
        for fn in program.functions:
            self._check_function(fn)

        # Top-level statements act as the program's "main".
        for stmt in program.statements:
            self._stmt(stmt)
        self._pop_globals()

    def _pop_globals(self):
        # Globals get the same unused-variable warning as locals.
        for name, info in self.scope.vars.items():
            if not info.used and not name.startswith("_"):
                self.diag.warning("semantic", f"variable '{name}' is never used",
                                  info.location)

    def _check_function(self, fn: ast.FunctionDecl) -> None:
        self.current_function = fn
        self._push()
        if is_array(fn.return_type):
            self._error(f"function '{fn.name}' cannot return an array", fn.location,
                        "pass the array as a parameter and fill it in; arrays are "
                        "passed by reference")
        self._check_type_ok(fn.return_type, fn.location)
        for p in fn.params:
            self._check_type_ok(p.type, p.location)
            if p.type == "void":
                self._error(f"parameter '{p.name}' cannot have type void", p.location)
            if p.name in self.scope.vars:
                self._error(f"duplicate parameter '{p.name}'", p.location)
            # Parameters count as "used" to avoid noisy warnings.
            self.scope.vars[p.name] = VarInfo(p.type, p.location, used=True)
        # Remember the parameters' own records, so _stmt_AssignStmt can tell a
        # parameter apart from a local variable that shadows it.
        self._param_infos = {id(info) for info in self.scope.vars.values()}
        self._check_contracts(fn)
        for stmt in fn.body.body:
            self._stmt(stmt)
        self._pop()
        if fn.return_type != "void" and not self._always_returns(fn.body):
            self._error(f"function '{fn.name}' must return a {fn.return_type} on every path",
                        fn.location, "add a 'return' at the end of the function")
        self.current_function = None

    def _check_contracts(self, fn: ast.FunctionDecl) -> None:
        """Type-check the requires / ensures clauses of `fn`.

        requires sees only the parameters.  ensures also sees 'result' (the
        returned value) when the function returns something."""
        for clause in fn.requires:
            self._contract_condition(clause)
        if not fn.ensures:
            return
        self._push()
        if fn.return_type != "void":
            if any(p.name == "result" for p in fn.params):
                self._error("a parameter cannot be called 'result' when the function "
                            "has an 'ensures' clause", fn.location,
                            "'result' means the returned value inside 'ensures'; "
                            "rename the parameter")
            self.scope.vars["result"] = VarInfo(fn.return_type, fn.location, used=True)
        for clause in fn.ensures:
            self._contract_condition(clause)
        self.scope = self.scope.parent        # no unused-variable warnings here

    def _contract_condition(self, clause: ast.Contract) -> None:
        e = clause.condition
        for sub in _sub_exprs(e):
            if isinstance(sub, ast.Call) and sub.callee not in BUILTINS:
                self._error(f"'{clause.kind}' may only call built-in functions, "
                            f"not '{sub.callee}'", sub.location,
                            "checking a contract must not have side effects; "
                            "use len(), hex(), rotl() ... or move the check into "
                            "an 'assert' in the body")
                return
            if isinstance(sub, ast.Name) and sub.ident == "result" and \
                    clause.kind == "requires":
                self._error("'result' cannot be used in 'requires'", sub.location,
                            "the function has not returned yet; use 'ensures' "
                            "to talk about the returned value")
                return
        t = self._expr(e)
        if t is not None and t != "bool":
            self._error(f"'{clause.kind}' condition must be bool, found {pretty(t)}",
                        e.location, "use a comparison such as 'n <= 16'")

    def _always_returns(self, stmt: ast.Stmt) -> bool:
        """Conservative check: does every path through `stmt` hit a return?"""
        if isinstance(stmt, ast.ReturnStmt):
            return True
        if isinstance(stmt, ast.Block):
            return any(self._always_returns(s) for s in stmt.body)
        if isinstance(stmt, ast.IfStmt):
            return (stmt.else_block is not None
                    and self._always_returns(stmt.then_block)
                    and self._always_returns(stmt.else_block))
        return False

    # ------------------------------------------------------------ statements
    def _stmt(self, stmt: ast.Stmt) -> None:
        method = getattr(self, f"_stmt_{type(stmt).__name__}")
        method(stmt)

    def _check_type_ok(self, t: Optional[str], location) -> bool:
        """Arrays may only hold scalars: no arrays of strings or of arrays."""
        info = array_info(t)
        if info and not _is_scalar(info[0]):
            self._error(f"arrays cannot hold {pretty(info[0])} values", location,
                        "array elements must be int, u8, u32, u64 or bool")
            return False
        return True

    def _value(self, e: ast.Expr, want: Optional[str]) -> Optional[str]:
        """Type-check an initial/assigned value.  Array literals are allowed
        here (and only here), with `want` telling them their element type."""
        if _is_array_literal(e):
            return self._array_literal(e, want)
        return self._expr(e)

    def _coerce(self, e: ast.Expr, want: Optional[str]) -> bool:
        """Can `e` be used where type `want` is expected?

        Exact matches are fine.  A bare integer literal adapts to any integer
        type it fits in (so 'let x: u8 = 200;' works, but 'u8 = 300' does not).
        """
        if want is None or e.type is None or e.type == want:
            return True
        if want in INTEGER_TYPES and is_integer(e.type):
            value = _literal_value(e, want)
            if value is not None and fits(value, want):
                _set_type(e, want)          # e.g. '2 * 3' becomes a u32 expression
                return True
        if is_mod(want) and is_integer(e.type):
            # A constant such as 17 or 0 - 1 becomes a mod q value; it is
            # reduced into 0..q-1 when the program is lowered (modlower.py).
            value = _literal_value(e, "int")
            if value is not None:
                _set_type(e, want)
                return True
        return False

    def _stmt_LetStmt(self, s: ast.LetStmt):
        if s.declared_type and not self._check_type_ok(s.declared_type, s.location):
            return
        value_type = self._value(s.value, s.declared_type)
        if s.name in self.scope.vars:
            self._error(f"variable '{s.name}' is already declared in this scope", s.location,
                        f"use '{s.name} = ...;' to change its value")
            return
        if s.name in self.functions or s.name in BUILTINS:
            self._error(f"'{s.name}' is a function name and cannot be a variable", s.location)
            return
        if s.declared_type and value_type and not self._coerce(s.value, s.declared_type):
            self._mismatch(s.value, s.declared_type, f"'{s.name}'")
        value_type = s.value.type
        var_type = s.declared_type or value_type
        if var_type == "void":
            self._error(f"variable '{s.name}' cannot hold a void value", s.location)
        self.scope.vars[s.name] = VarInfo(var_type or "int", s.location)

    def _mismatch(self, value: ast.Expr, want: str, target: str):
        got = value.type
        hint = None
        if is_integer(want) and _literal_value(value, want) is not None:
            lo_hi = "0 .. " + str((1 << UNSIGNED_BITS[want]) - 1) if is_unsigned(want) else ""
            hint = (f"{_literal_value(value, want)} does not fit in {want}"
                    + (f" ({lo_hi})" if lo_hi else ""))
        elif is_integer(got) and is_integer(want):
            hint = f"convert explicitly: (...) as {want}"
        elif isinstance(value, ast.IntLiteral) and value.value > INT_MAX:
            hint = "literals above 9223372036854775807 are u64"
        self._error(f"cannot assign a {pretty(got)} to {target} of type {pretty(want)}",
                    value.location, hint)

    def _stmt_AssignStmt(self, s: ast.AssignStmt):
        info = self.scope.lookup(s.name)
        value_type = self._value(s.value, info.type if info else None)
        if info is None:
            self._error(f"assignment to undeclared variable '{s.name}'", s.location,
                        _did_you_mean(s.name, self.scope.all_names())
                        or f"declare it first with 'let {s.name} = ...;'")
            return
        if value_type and not self._coerce(s.value, info.type):
            self._mismatch(s.value, info.type, f"'{s.name}'")
        fn = self.current_function
        if fn is not None and fn.ensures and id(info) in self._param_infos:
            # 'ensures' reads parameters when the function RETURNS.  If the body
            # changed a parameter, the promise would be checked against the new
            # value and could pass by accident, so we forbid it.
            self._error(f"cannot change parameter '{s.name}' in a function with "
                        "'ensures'", s.location,
                        f"copy it first: let {s.name}_left = {s.name};")

    def _stmt_AssertStmt(self, s: ast.AssertStmt):
        self._expect_bool(s.condition, "assert")

    def _stmt_IndexAssignStmt(self, s: ast.IndexAssignStmt):
        info = self.scope.lookup(s.name)
        self._check_index(s.index)
        value_type = self._expr(s.value)
        if info is None:
            self._error(f"assignment to undeclared variable '{s.name}'", s.location,
                        _did_you_mean(s.name, self.scope.all_names()))
            return
        arr = array_info(info.type)
        if arr is None:
            self._error(f"'{s.name}' is a {pretty(info.type)}, not an array", s.location)
            return
        if value_type and not self._coerce(s.value, arr[0]):
            self._mismatch(s.value, arr[0], f"an element of '{s.name}'")

    def _check_index(self, index: ast.Expr):
        t = self._expr(index)
        if t and not is_integer(t):
            self._error(f"array index must be an integer, found {pretty(t)}", index.location)

    def _stmt_PrintStmt(self, s: ast.PrintStmt):
        if _is_array_literal(s.value):
            self._error("print an array variable, not an array literal", s.value.location)
            return
        if self._expr(s.value) == "void":
            self._error("cannot print a void value", s.value.location)

    def _stmt_ExprStmt(self, s: ast.ExprStmt):
        self._expr(s.expr)
        if not isinstance(s.expr, ast.Call):
            self.diag.warning("semantic", "expression result is not used", s.location)

    def _stmt_ReturnStmt(self, s: ast.ReturnStmt):
        fn = self.current_function
        if fn is None:
            self._error("'return' outside of a function", s.location)
            return
        value_type = self._expr(s.value) if s.value else "void"
        if s.value is not None and self._coerce(s.value, fn.return_type):
            return
        if value_type and value_type != fn.return_type:
            self._error(f"function '{fn.name}' should return {pretty(fn.return_type)}, "
                        f"but this returns {pretty(value_type)}", s.location)

    def _stmt_Block(self, s: ast.Block):
        self._push()
        for inner in s.body:
            self._stmt(inner)
        self._pop()

    def _stmt_IfStmt(self, s: ast.IfStmt):
        self._expect_bool(s.condition, "if")
        self._stmt(s.then_block)
        if s.else_block:
            self._stmt(s.else_block)

    def _stmt_WhileStmt(self, s: ast.WhileStmt):
        self._expect_bool(s.condition, "while")
        self._stmt(s.body)

    def _expect_bool(self, cond: ast.Expr, keyword: str):
        t = self._expr(cond)
        if t and t != "bool":
            self._error(f"'{keyword}' condition must be bool, found {t}", cond.location,
                        "use a comparison such as 'x > 0'")

    # ------------------------------------------------------------ expressions
    def _expr(self, e: ast.Expr) -> Optional[str]:
        """Return the expression's type (or None if it had an error)."""
        e.type = getattr(self, f"_expr_{type(e).__name__}")(e)
        return e.type

    def _expr_IntLiteral(self, e):
        # A literal is an 'int' unless it is too big, then it is a 'u64'.
        # _coerce() can later re-type it to fit its surroundings.
        if e.value > 2 ** 64 - 1:
            return "big"                    # only Torjane 2 allows such literals
        return "int" if e.value <= INT_MAX else "u64"

    def _expr_BoolLiteral(self, e):
        return "bool"

    def _expr_StringLiteral(self, e):
        return "string"

    def _expr_Name(self, e: ast.Name):
        info = self.scope.lookup(e.ident)
        if info is None:
            hint = _did_you_mean(e.ident, self.scope.all_names())
            self._error(f"use of undeclared variable '{e.ident}'", e.location, hint)
            return None
        info.used = True
        return info.type

    def _expr_Unary(self, e: ast.Unary):
        t = self._expr(e.operand)
        if t is None:
            return None
        if e.op == "-" and (is_mod(t) or t == "big"):
            return t
        if e.op == "-" and t != "int":
            hint = None
            if is_unsigned(t):
                hint = "unsigned values cannot be negative; use (0 - x) to wrap around"
            self._error(f"unary '-' needs an int, found {pretty(t)}", e.location, hint)
            return None
        if e.op == "not" and t != "bool":
            hint = "use '~' to flip the bits of an integer" if is_integer(t) else None
            self._error(f"'not' needs a bool, found {pretty(t)}", e.location, hint)
            return None
        if e.op == "~" and not is_integer(t):
            hint = "use 'not' for bools" if t == "bool" else None
            self._error(f"'~' needs an integer, found {pretty(t)}", e.location, hint)
            return None
        return t

    def _unify(self, e: ast.Binary):
        """If one side is a literal and the other a different integer type,
        let the literal adopt that type (e.g. 'x + 1' with x: u32)."""
        l, r = e.left, e.right
        both = lambda t: is_integer(t) or is_mod(t)
        if l.type != r.type and both(l.type) and both(r.type):
            if not self._coerce(r, l.type):
                self._coerce(l, r.type)
        return l.type, r.type

    def _expr_Binary(self, e: ast.Binary):
        if isinstance(e.right, ast.Cast) and e.right.target == ast.SAME_TYPE:
            # A bit slice's shift amount takes the type of the value it shifts.
            lt = self._expr(e.left)
            if lt is None:
                return None
            e.right.target = lt if is_integer(lt) else "int"
        lt, rt = self._expr(e.left), self._expr(e.right)
        if lt is None or rt is None:
            return None   # an error was already reported for a sub-expression
        lt, rt = self._unify(e)
        op = e.op
        mixed_hint = None
        if is_integer(lt) and is_integer(rt) and lt != rt:
            mixed_hint = f"integer types never mix silently: convert one side, e.g. (x as {lt})"
        if op == "+" and lt == rt == "string":
            return "string"                       # string concatenation
        if is_mod(lt) or is_mod(rt):
            return self._mod_binary(e, lt, rt)
        if op in ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"):
            if lt == rt and is_integer(lt):
                return lt
            hint = mixed_hint
            if "string" in (lt, rt) and op == "+":
                hint = "use str(x) to turn a number into a string"
            elif op in ("&", "|") and lt == rt == "bool":
                hint = f"use '{'and' if op == '&' else 'or'}' for bools"
            self._error(f"operator '{op}' cannot be applied to {pretty(lt)} and {pretty(rt)}",
                        e.location, hint)
            return None
        if op in ("<", "<=", ">", ">="):
            if lt == rt and is_integer(lt):
                return "bool"
            self._error(f"operator '{op}' needs two integers of the same type, "
                        f"found {pretty(lt)} and {pretty(rt)}", e.location, mixed_hint)
            return None
        if op in ("==", "!="):
            if is_array(lt) or is_array(rt):
                self._error("arrays cannot be compared with == or !=", e.location,
                            "compare the elements in a loop")
                return None
            if lt == rt and lt != "void":
                return "bool"
            self._error(f"cannot compare {pretty(lt)} with {pretty(rt)}", e.location, mixed_hint)
            return None
        if op in ("and", "or"):
            if lt == rt == "bool":
                return "bool"
            self._error(f"'{op}' needs two bools, found {pretty(lt)} and {pretty(rt)}", e.location)
            return None
        self._error(f"unknown operator '{op}'", e.location)
        return None

    def _ct_builtin(self, e: ast.Call, ts) -> Optional[str]:
        name = e.callee
        if name == "ct_equal":
            if not (is_array(ts[0]) and ts[0] == ts[1]):
                self._error(f"ct_equal needs two arrays of the same type, found {pretty(ts[0])} "
                            f"and {pretty(ts[1])}", e.location, BUILTINS[name])
                return None
            return "bool"
        if name == "ct_select":
            if ts[0] != "bool":
                self._error(f"the first argument of ct_select must be a bool, found "
                            f"{pretty(ts[0])}", e.args[0].location, BUILTINS[name])
                return None
            a, b = e.args[1], e.args[2]
            if a.type != b.type and not self._coerce(b, a.type):
                self._coerce(a, b.type)
            if a.type != b.type or not _is_scalar(a.type):
                self._error(f"ct_select needs two values of the same scalar type, found "
                            f"{pretty(a.type)} and {pretty(b.type)}", e.location, BUILTINS[name])
                return None
            return a.type
        info = array_info(ts[0])                        # ct_lookup
        if info is None or not is_integer(ts[1]):
            self._error("ct_lookup needs an array and an integer index", e.location,
                        BUILTINS[name])
            return None
        return info[0]

    def _mod_binary(self, e: ast.Binary, lt: str, rt: str) -> Optional[str]:
        """Rules for 'mod q' values: + - * between the SAME modulus, == and !=."""
        op = e.op
        if lt != rt:
            hint = None
            if is_mod(lt) and is_mod(rt):
                hint = "values with different moduli never mix"
            else:
                other = rt if is_mod(lt) else lt
                hint = f"convert the {pretty(other)} first: (x as {pretty(lt if is_mod(lt) else rt)})"
            self._error(f"operator '{op}' cannot be applied to {pretty(lt)} and {pretty(rt)}",
                        e.location, hint)
            return None
        if op in ("+", "-", "*"):
            return lt
        if op in ("==", "!="):
            return "bool"
        hints = {"/": "divide with a * inv(b)", "%": "values are already reduced mod q",
                 "<": "numbers mod q have no order; compare (x as int) instead"}
        hint = hints.get(op, hints["<"] if op in ("<=", ">", ">=") else
                         f"convert first: (x as int) {op} ...")
        self._error(f"operator '{op}' cannot be used with {pretty(lt)} values", e.location, hint)
        return None

    def _expr_Cast(self, e: ast.Cast):
        t = self._expr(e.value)
        if t is None:
            return None
        if is_mod(e.target):
            if not (is_integer(t) or t == e.target):
                self._error(f"cannot convert {pretty(t)} to {pretty(e.target)}", e.location,
                            "only integers can become numbers mod q")
                return None
            if is_integer(t):
                self._coerce(e.value, e.target)   # '5 as mod 7' needs no runtime work
            return e.target
        if e.target not in INTEGER_TYPES:
            self._error(f"cannot convert to {pretty(e.target)} with 'as'", e.location,
                        "'as' converts between int, u8, u32, u64 (and from bool)")
            return None
        if is_mod(t):
            return e.target                     # the value 0..q-1 as an ordinary number
        if t not in CASTABLE_FROM:
            hint = "use len(s) for the length of a string" if t == "string" else None
            self._error(f"cannot convert {pretty(t)} to {e.target}", e.location, hint)
            return None
        self._coerce(e.value, e.target)     # '255 as u8' needs no runtime work
        return e.target

    def _expr_Index(self, e: ast.Index):
        t = self._expr(e.array)
        self._check_index(e.index)
        if t is None:
            return None
        info = array_info(t)
        if info is None:
            self._error(f"cannot index a {pretty(t)} (only arrays support [ ])", e.location)
            return None
        return info[0]

    def _expr_ArrayLiteral(self, e):
        self._error("array literals can only be used to initialise or assign a variable",
                    e.location, "write 'let a = [1, 2, 3];' and use 'a' here")
        return None

    _expr_ArrayRepeat = _expr_ArrayLiteral

    def _array_literal(self, e: ast.Expr, want: Optional[str]) -> Optional[str]:
        """Type an array literal, using `want` (if it is an array type) to
        decide the element type of bare integer literals."""
        want_info = array_info(want)
        items = e.elements if isinstance(e, ast.ArrayLiteral) else [e.value]
        types = [self._expr(x) for x in items]
        if None in types:
            return None
        if want_info:
            elem = want_info[0]
        else:
            # Element type = the first element that is not a bare literal.
            non_lit = [x.type for x in items if not isinstance(x, ast.IntLiteral)]
            elem = non_lit[0] if non_lit else max(types, key=lambda t: t == "u64")
        if not _is_scalar(elem):
            self._error(f"arrays cannot hold {pretty(elem)} values", e.location,
                        "array elements must be int, u8, u32, u64 or bool")
            return None
        for x in items:
            if not self._coerce(x, elem):
                self._error(f"array element should be {elem}, found {pretty(x.type)}",
                            x.location, f"convert it: (...) as {pretty(elem)}"
                            if is_integer(x.type) and (is_integer(elem) or is_mod(elem))
                            else None)
                return None
        length = len(e.elements) if isinstance(e, ast.ArrayLiteral) else e.count
        e.type = f"[{elem};{length}]"
        return e.type

    def _expr_Call(self, e: ast.Call):
        arg_types = [self._expr(a) for a in e.args]
        if e.callee in BUILTINS and not (e.callee in LIBRARY_BUILTINS and
                                         e.callee in self.functions):
            return self._builtin_call(e, arg_types)
        if e.callee not in self.functions:
            candidates = list(self.functions) + list(BUILTINS)
            self._error(f"call to undefined function '{e.callee}'", e.location,
                        _did_you_mean(e.callee, candidates))
            return None
        sig = self.functions[e.callee]
        params, ret = sig.params, sig.return_type
        if len(arg_types) != len(params):
            self._error(f"'{e.callee}' expects {len(params)} argument(s) "
                        f"but got {len(arg_types)}", e.location)
            return ret
        for i, (arg, want) in enumerate(zip(e.args, params), start=1):
            if arg.type is not None and not self._coerce(arg, want):
                self._error(f"argument {i} of '{e.callee}' should be {pretty(want)}, "
                            f"found {pretty(arg.type)}", arg.location)
        return ret

    def _builtin_call(self, e: ast.Call, arg_types) -> Optional[str]:
        name, n = e.callee, len(e.args)
        want_n = BUILTIN_ARGC.get(name, 1)
        if n != want_n:
            self._error(f"'{name}' expects {want_n} argument(s) but got {n}", e.location,
                        BUILTINS[name])
            return None
        if None in arg_types:
            return None
        if name.startswith("ct_"):
            return self._ct_builtin(e, arg_types)
        if name in BIG_BUILTINS:
            for i, a in enumerate(e.args, 1):
                if not self._coerce(a, "big"):
                    self._error(f"argument {i} of {name} must be a big, found {pretty(a.type)}",
                                a.location, "convert it: (x as big)")
                    return None
            return "int" if name == "bitlen" else "big"
        t = arg_types[0]
        ok = {"len": t == "string" or is_array(t),
              "str": _is_scalar(t),
              "hex": is_integer(t),
              "ascii": is_integer(t) and t != "big",
              "rotl": is_unsigned(t), "rotr": is_unsigned(t),
              "inv": is_mod(t), "pow": is_mod(t)}[name]
        if not ok:
            self._error(f"'{name}' cannot be used with a {pretty(t)}", e.args[0].location,
                        BUILTINS[name])
            return None
        if name == "inv":
            if not is_prime(mod_modulus(t)):
                self._error(f"inv() needs a prime modulus; {mod_modulus(t)} is not prime",
                            e.location, "not every value has an inverse mod a composite number")
                return None
            return t
        if name == "pow":
            if not self._coerce(e.args[1], "int"):
                self._error(f"the exponent must be an int, found {pretty(e.args[1].type)}",
                            e.args[1].location, "convert it: (...) as int")
                return None
            return t
        if name in ("rotl", "rotr"):
            if not self._coerce(e.args[1], t):
                self._error(f"the rotate amount must be a {t} like the value, "
                            f"found {pretty(e.args[1].type)}", e.args[1].location,
                            f"convert it: (...) as {t}")
                return None
            return t
        return "int" if name == "len" else "string"
