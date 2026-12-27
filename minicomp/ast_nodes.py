"""
ast_nodes.py - The Abstract Syntax Tree (AST).

The parser turns tokens into a tree of these nodes.  Later phases (semantic
checking, optimization, code generation) walk this tree.  Every node keeps its
source location so errors can point at the exact line and column.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from .errors import SourceLocation


# ---------------------------------------------------------------- expressions
@dataclass
class Expr:
    location: SourceLocation
    # Filled in by the semantic checker: "int", "u8", "u32", "u64", "bool",
    # "string", "void", or an array type written like "[u32;8]" (see mtypes.py).
    type: Optional[str] = field(default=None, init=False)


@dataclass
class IntLiteral(Expr):
    value: int = 0


@dataclass
class BoolLiteral(Expr):
    value: bool = False


@dataclass
class StringLiteral(Expr):
    value: str = ""


@dataclass
class Name(Expr):
    ident: str = ""


@dataclass
class Unary(Expr):
    op: str = ""             # "-" or "not"
    operand: Expr = None


@dataclass
class Binary(Expr):
    op: str = ""             # "+", "-", "*", "/", "%", "==", "<", "and", ...
    left: Expr = None
    right: Expr = None
    # Set only by modlower.py: this '%' reduces a value 0 <= x < q*q modulo
    # q (a 'mod q' operation); the C backend then uses a constant-time Barrett
    # reduction.  Every other phase treats it as an ordinary '%'.
    ct_mod: int = 0


# Cast target used by Torjane 2 bit slices: "convert to the type of the other
# operand".  The type checker fills in the real type (x.bit[i] on a u32 needs
# the shift amount i as u32), so no later phase ever sees this marker.
SAME_TYPE = "<same type>"


@dataclass
class Cast(Expr):
    """Explicit conversion:  value as u32"""
    value: Expr = None
    target: str = ""


@dataclass
class Index(Expr):
    """Array element read:  a[i]"""
    array: Expr = None
    index: Expr = None


@dataclass
class ArrayLiteral(Expr):
    """[1, 2, 3]"""
    elements: List[Expr] = field(default_factory=list)


@dataclass
class ArrayRepeat(Expr):
    """[0; 64]  - 64 copies of the value 0"""
    value: Expr = None
    count: int = 0


@dataclass
class Call(Expr):
    callee: str = ""
    args: List[Expr] = field(default_factory=list)


# ---------------------------------------------------------------- statements
@dataclass
class Stmt:
    location: SourceLocation


@dataclass
class LetStmt(Stmt):
    name: str = ""
    declared_type: Optional[str] = None   # None means "infer from the value"
    value: Expr = None
    secret: bool = False                  # 'let secret k = ...;' - see consttime.py


@dataclass
class AssignStmt(Stmt):
    name: str = ""
    value: Expr = None


@dataclass
class IndexAssignStmt(Stmt):
    """Array element write:  a[i] = value;"""
    name: str = ""
    index: Expr = None
    value: Expr = None


@dataclass
class PrintStmt(Stmt):
    value: Expr = None


@dataclass
class ExprStmt(Stmt):
    expr: Expr = None


@dataclass
class ReturnStmt(Stmt):
    value: Optional[Expr] = None


@dataclass
class AssertStmt(Stmt):
    """assert cond;   or   assert cond, "message";

    Stops the program with an error if `cond` is false.  `text` is the
    condition written back as source code, so the error can show it."""
    condition: Expr = None
    message: Optional[str] = None
    text: str = ""


@dataclass
class Block(Stmt):
    body: List[Stmt] = field(default_factory=list)


@dataclass
class IfStmt(Stmt):
    condition: Expr = None
    then_block: Block = None
    else_block: Optional[Stmt] = None     # a Block or another IfStmt ("else if")


@dataclass
class WhileStmt(Stmt):
    condition: Expr = None
    body: Block = None


@dataclass
class Param:
    name: str
    type: str
    location: SourceLocation
    secret: bool = False      # 'secret key: [u8; 16]' - see consttime.py


@dataclass
class Contract:
    """One 'requires' or 'ensures' clause of a function (design by contract).

    requires: must be true when the function is called.  It is the CALLER's
              job, so a failure blames the call site.
    ensures:  must be true when the function returns.  It is the FUNCTION's
              promise; inside it, the name 'result' is the returned value.
    """
    kind: str                 # "requires" or "ensures"
    condition: Expr
    text: str                 # the condition as source text, for error messages
    location: SourceLocation


@dataclass
class FunctionDecl(Stmt):
    name: str = ""
    params: List[Param] = field(default_factory=list)
    return_type: str = "void"
    body: Block = None
    requires: List[Contract] = field(default_factory=list)
    ensures: List[Contract] = field(default_factory=list)
    library: str = ""          # set for functions brought in by `use NAME` (Torjane 2)


@dataclass
class Program:
    functions: List[FunctionDecl] = field(default_factory=list)
    statements: List[Stmt] = field(default_factory=list)   # top-level "main" code
    # Torjane 2 'test' and 'experiment' blocks: each is compiled as a hidden
    # function (see pseudo.py) and listed here as (kind, function name, title, line).
    blocks: List[tuple] = field(default_factory=list)


# ---------------------------------------------------------------- source text
# Precedence of each binary operator (higher binds tighter), as in parser.py.
_PRECEDENCE = {"or": 1, "and": 2, "==": 3, "!=": 3, "<": 4, "<=": 4, ">": 4, ">=": 4,
               "|": 5, "^": 6, "&": 7, "<<": 8, ">>": 8, "+": 9, "-": 9,
               "*": 10, "/": 10, "%": 10}


def expr_to_source(e: Expr, parent_prec: int = 0) -> str:
    """Write an expression back as Torjane source code.

    Used to put the text of a failed contract into its error message, e.g.
    "requires failed in 'copy': n <= 16".  Parentheses are added only where
    the precedence needs them, so the text looks like what the user wrote.
    """
    if isinstance(e, IntLiteral):
        return str(e.value)
    if isinstance(e, BoolLiteral):
        return "true" if e.value else "false"
    if isinstance(e, StringLiteral):
        escaped = (e.value.replace("\\", "\\\\").replace('"', '\\"')
                   .replace("\n", "\\n").replace("\t", "\\t"))
        return f'"{escaped}"'
    if isinstance(e, Name):
        return e.ident
    if isinstance(e, Unary):
        sep = " " if e.op == "not" else ""
        return f"{e.op}{sep}{expr_to_source(e.operand, 11)}"
    if isinstance(e, Cast):
        if e.target == SAME_TYPE:
            return expr_to_source(e.value, parent_prec)
        return f"{expr_to_source(e.value, 11)} as {e.target}"
    if isinstance(e, Index):
        return f"{expr_to_source(e.array, 12)}[{expr_to_source(e.index)}]"
    if isinstance(e, Call):
        return f"{e.callee}({', '.join(expr_to_source(a) for a in e.args)})"
    if isinstance(e, Binary):
        prec = _PRECEDENCE.get(e.op, 0)
        # Left-associative: the right operand needs parentheses at equal precedence.
        text = (f"{expr_to_source(e.left, prec)} {e.op} "
                f"{expr_to_source(e.right, prec + 1)}")
        return f"({text})" if prec < parent_prec else text
    if isinstance(e, ArrayLiteral):
        return "[" + ", ".join(expr_to_source(x) for x in e.elements) + "]"
    if isinstance(e, ArrayRepeat):
        return f"[{expr_to_source(e.value)}; {e.count}]"
    return "?"
