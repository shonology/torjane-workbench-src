"""
parser.py - Phase 2: turn tokens into an Abstract Syntax Tree.

This is a *recursive-descent* parser: one Python method per grammar rule.
Grammar (simplified EBNF):

    program     := (function | statement)* EOF
    function    := "fn" IDENT "(" params? ")" ("->" type)? contract* block
    contract    := ("requires" | "ensures") expr
    params      := IDENT ":" type ("," IDENT ":" type)*
    type        := "int" | "u8" | "u32" | "u64" | "bool" | "string" | "void"
                 | "[" type ";" INT "]"                      (fixed-size array)
    statement   := let | assign | indexAssign | print | return | if | while
                 | assert | block | exprStmt
    assert      := "assert" expr ("," STRING)? ";"
    let         := "let" IDENT (":" type)? "=" expr ";"
    assign      := IDENT "=" expr ";"
    indexAssign := IDENT "[" expr "]" "=" expr ";"
    print       := "print" "(" expr ")" ";"
    return      := "return" expr? ";"
    if          := "if" expr block ("else" (if | block))?
    while       := "while" expr block
    block       := "{" statement* "}"
    expr        := or
    or          := and ("or" and)*
    and         := equality ("and" equality)*
    equality    := comparison (("==" | "!=") comparison)*
    comparison  := bitor (("<" | "<=" | ">" | ">=") bitor)*
    bitor       := bitxor ("|" bitxor)*
    bitxor      := bitand ("^" bitand)*
    bitand      := shift ("&" shift)*
    shift       := additive (("<<" | ">>") additive)*
    additive    := term (("+" | "-") term)*
    term        := cast (("*" | "/" | "%") cast)*
    cast        := unary ("as" type)*
    unary       := ("-" | "not" | "~") unary | postfix
    postfix     := primary ("[" expr "]")*
    primary     := INT | STRING | "true" | "false" | IDENT | call | "(" expr ")"
                 | "[" expr ("," expr)* "]" | "[" expr ";" INT "]"
    call        := IDENT "(" args? ")"

Bitwise operators bind *tighter* than comparisons (like Python and Rust, and
unlike C), so  'x & 1 == 0'  means  '(x & 1) == 0'  as most people expect.

Error recovery: when a statement is malformed we record the error and skip
ahead to the next ";" or "}" ("panic-mode recovery"), so one typo does not
hide every other error in the file.
"""

from typing import List, Optional

from . import ast_nodes as ast
from .errors import DiagnosticBag
from .lexer import Token
from .mtypes import MAX_ARRAY_LEN, array_type

TYPE_TOKENS = {"INT": "int", "BOOL": "bool", "STRING": "string", "VOID": "void",
               "U8": "u8", "U32": "u32", "U64": "u64"}

# Guard against deeply nested input like "((((((...))))))" which would blow
# Python's recursion limit (a simple denial-of-service vector).
MAX_NESTING_DEPTH = 64        # nested parentheses / blocks / unary operators
MAX_OPERATOR_CHAIN = 256      # operands in one chain like a + b + c + ...


class _ParseAbort(Exception):
    """Internal signal used to unwind to the statement level for recovery."""


class Parser:
    def __init__(self, tokens: List[Token], diagnostics: DiagnosticBag):
        self.tokens = tokens
        self.diag = diagnostics
        self.pos = 0
        self.depth = 0

    # --- token helpers -------------------------------------------------
    def _peek(self, offset: int = 0) -> Token:
        i = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[i]

    def _check(self, *kinds: str) -> bool:
        return self._peek().kind in kinds

    def _advance(self) -> Token:
        tok = self._peek()
        if tok.kind != "EOF":
            self.pos += 1
        return tok

    def _match(self, *kinds: str) -> Optional[Token]:
        if self._check(*kinds):
            return self._advance()
        return None

    def _expect(self, kind: str, what: str, hint: Optional[str] = None) -> Token:
        if self._check(kind):
            return self._advance()
        tok = self._peek()
        found = "end of file" if tok.kind == "EOF" else repr(str(tok.value))
        # If we expected a ';', point just after the previous token: that is
        # where the programmer actually forgot it.
        location = tok.location
        if kind == "SEMICOLON" and self.pos > 0:
            prev = self.tokens[self.pos - 1]
            location = ast.SourceLocation(prev.location.line,
                                          prev.location.column + len(str(prev.value)))
            hint = hint or "add a ';' at the end of the statement"
        self.diag.error("parser", f"expected {what}, found {found}", location, hint)
        raise _ParseAbort()

    _STATEMENT_STARTS = ("LET", "FN", "IF", "WHILE", "RETURN", "PRINT", "ASSERT")

    def _synchronize(self, start_pos: int) -> None:
        """Skip tokens until a likely statement boundary.

        `start_pos` is where the failed statement began; we always move past
        it so that recovery can never loop forever on the same token.
        """
        if self.pos == start_pos:
            self._advance()
        while not self._check("EOF"):
            if self._check(*self._STATEMENT_STARTS):
                return          # the next statement starts here: resume parsing
            if self._advance().kind in ("SEMICOLON", "RBRACE"):
                return

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_NESTING_DEPTH:
            self.diag.error("parser", "program is nested too deeply",
                            self._peek().location,
                            f"maximum nesting depth is {MAX_NESTING_DEPTH}")
            raise _ParseAbort()

    def _leave(self) -> None:
        self.depth -= 1

    # --- program & declarations ---------------------------------------
    def parse_program(self) -> ast.Program:
        program = ast.Program()
        while not self._check("EOF"):
            start_pos = self.pos
            try:
                if self._check("FN"):
                    program.functions.append(self._function())
                else:
                    program.statements.append(self._statement())
            except _ParseAbort:
                self.depth = 0
                self._synchronize(start_pos)
        return program

    def _type(self) -> str:
        tok = self._peek()
        if tok.kind in TYPE_TOKENS:
            self._advance()
            return TYPE_TOKENS[tok.kind]
        if tok.kind == "LBRACKET":                       # [elem; length]
            self._advance()
            elem = self._type()
            self._expect("SEMICOLON", "';' in the array type", "example: [u32; 8]")
            length = self._array_length()
            self._expect("RBRACKET", "']' to close the array type")
            return array_type(elem, length)
        self.diag.error("parser", f"expected a type, found {str(tok.value)!r}",
                        tok.location,
                        "valid types are: int, u8, u32, u64, bool, string, void, [T; N]")
        raise _ParseAbort()

    def _array_length(self) -> int:
        """The N in [T; N] or [value; N]: a literal between 1 and MAX_ARRAY_LEN."""
        tok = self._expect("INT", "an array length (a whole number)")
        if not 1 <= tok.value <= MAX_ARRAY_LEN:
            self.diag.error("parser", f"array length must be between 1 and {MAX_ARRAY_LEN}",
                            tok.location)
            raise _ParseAbort()
        return tok.value

    def _function(self) -> ast.FunctionDecl:
        start = self._advance()  # 'fn'
        name = self._expect("IDENT", "a function name").value
        self._expect("LPAREN", "'(' after the function name")
        params: List[ast.Param] = []
        if not self._check("RPAREN"):
            while True:
                secret = self._secret_modifier()
                ptok = self._expect("IDENT", "a parameter name")
                self._expect("COLON", "':' and a type after the parameter name",
                             f"example: {ptok.value}: int")
                params.append(ast.Param(ptok.value, self._type(), ptok.location, secret))
                if not self._match("COMMA"):
                    break
        self._expect("RPAREN", "')' after the parameters")
        return_type = self._type() if self._match("ARROW") else "void"
        requires, ensures = self._contracts()
        if not self._check("LBRACE"):
            tok = self._peek()
            self.diag.error("parser", f"expected '{{' to start the body of '{name}', "
                            f"found {str(tok.value)!r}", tok.location,
                            "contracts go between ')' / the return type and '{': "
                            "fn f(n: int) -> int requires n > 0 { ... }")
            raise _ParseAbort()
        body = self._block()
        return ast.FunctionDecl(start.location, name, params, return_type, body,
                                requires, ensures)

    # Upper limit on clauses per function, so a hostile file cannot make the
    # compiler emit an unbounded number of checks for one function.
    MAX_CONTRACTS = 64

    def _contracts(self):
        """Read any number of  requires <expr>  /  ensures <expr>  clauses."""
        requires: List[ast.Contract] = []
        ensures: List[ast.Contract] = []
        while self._check("REQUIRES", "ENSURES"):
            tok = self._advance()
            condition = self._expression()
            clause = ast.Contract(tok.value, condition, ast.expr_to_source(condition),
                                  tok.location)
            (requires if tok.kind == "REQUIRES" else ensures).append(clause)
            if len(requires) + len(ensures) > self.MAX_CONTRACTS:
                self.diag.error("parser", "too many contract clauses", tok.location,
                                f"at most {self.MAX_CONTRACTS} per function; combine "
                                "conditions with 'and'")
                raise _ParseAbort()
        return requires, ensures

    # --- statements ----------------------------------------------------
    def _statement(self) -> ast.Stmt:
        tok = self._peek()
        if tok.kind == "LET":
            return self._let()
        if tok.kind == "PRINT":
            return self._print()
        if tok.kind == "RETURN":
            return self._return()
        if tok.kind == "IF":
            return self._if()
        if tok.kind == "WHILE":
            return self._while()
        if tok.kind == "ASSERT":
            return self._assert()
        if tok.kind in ("REQUIRES", "ENSURES"):
            self.diag.error("parser", f"'{tok.value}' can only be used in a function "
                            "header", tok.location,
                            "write it before the '{' of the function, or use "
                            "'assert' inside the body")
            raise _ParseAbort()
        if tok.kind == "LBRACE":
            return self._block()
        if tok.kind == "FN":
            self.diag.error("parser", "functions can only be declared at the top level",
                            tok.location)
            raise _ParseAbort()
        if tok.kind == "IDENT" and self._peek(1).kind == "ASSIGN":
            return self._assign()
        expr = self._expression()
        if self._match("ASSIGN"):
            # 'a[i] = value;'  - only a named array's element can be assigned.
            if not (isinstance(expr, ast.Index) and isinstance(expr.array, ast.Name)):
                self.diag.error("parser", "cannot assign to this expression", tok.location,
                                "only variables and array elements like a[i] can be assigned")
                raise _ParseAbort()
            value = self._expression()
            self._expect("SEMICOLON", "';'")
            return ast.IndexAssignStmt(tok.location, expr.array.ident, expr.index, value)
        self._expect("SEMICOLON", "';'")
        return ast.ExprStmt(tok.location, expr)

    def _secret_modifier(self) -> bool:
        """'secret' before a parameter or 'let' name marks the value as secret.

        It is a *contextual* keyword: it only counts when another name follows,
        so old programs that use 'secret' as a variable name still compile."""
        tok = self._peek()
        if tok.kind == "IDENT" and tok.value == "secret" and self._peek(1).kind == "IDENT":
            self._advance()
            return True
        return False

    def _let(self) -> ast.LetStmt:
        start = self._advance()
        secret = self._secret_modifier()
        name = self._expect("IDENT", "a variable name after 'let'").value
        declared = self._type() if self._match("COLON") else None
        self._expect("ASSIGN", "'=' (variables must be initialised)",
                     f"example: let {name} = 0;")
        value = self._expression()
        self._expect("SEMICOLON", "';'")
        return ast.LetStmt(start.location, name, declared, value, secret)

    def _assign(self) -> ast.AssignStmt:
        name_tok = self._advance()
        self._advance()  # '='
        value = self._expression()
        self._expect("SEMICOLON", "';'")
        return ast.AssignStmt(name_tok.location, name_tok.value, value)

    def _print(self) -> ast.PrintStmt:
        start = self._advance()
        self._expect("LPAREN", "'(' after print")
        value = self._expression()
        self._expect("RPAREN", "')'")
        self._expect("SEMICOLON", "';'")
        return ast.PrintStmt(start.location, value)

    def _return(self) -> ast.ReturnStmt:
        start = self._advance()
        value = None if self._check("SEMICOLON") else self._expression()
        self._expect("SEMICOLON", "';'")
        return ast.ReturnStmt(start.location, value)

    def _assert(self) -> ast.AssertStmt:
        start = self._advance()                       # 'assert'
        condition = self._expression()
        message = None
        if self._match("COMMA"):
            message = self._expect("STRING", "a message string after ','",
                                   'example: assert n <= 16, "input too long";').value
        self._expect("SEMICOLON", "';'")
        return ast.AssertStmt(start.location, condition, message,
                              ast.expr_to_source(condition))

    def _if(self) -> ast.IfStmt:
        start = self._advance()
        cond = self._expression()
        then_block = self._block()
        else_block = None
        if self._match("ELSE"):
            else_block = self._if() if self._check("IF") else self._block()
        return ast.IfStmt(start.location, cond, then_block, else_block)

    def _while(self) -> ast.WhileStmt:
        start = self._advance()
        cond = self._expression()
        body = self._block()
        return ast.WhileStmt(start.location, cond, body)

    def _block(self) -> ast.Block:
        self._enter()
        start = self._expect("LBRACE", "'{'")
        body: List[ast.Stmt] = []
        while not self._check("RBRACE", "EOF"):
            start_pos = self.pos
            depth = self.depth
            try:
                body.append(self._statement())
            except _ParseAbort:
                self.depth = depth
                self._synchronize(start_pos)
        self._expect("RBRACE", "'}' to close the block",
                     f"the block opened at line {start.location.line} is never closed")
        self._leave()
        return ast.Block(start.location, body)

    # --- expressions (one method per precedence level) ----------------
    def _expression(self) -> ast.Expr:
        self._enter()
        try:
            return self._binary_level(0)
        finally:
            self._leave()

    # Lowest to highest precedence.  Each level is left-associative.
    _LEVELS = [
        {"OR": "or"},
        {"AND": "and"},
        {"EQ": "==", "NE": "!="},
        {"LT": "<", "LE": "<=", "GT": ">", "GE": ">="},
        {"PIPE": "|"},
        {"CARET": "^"},
        {"AMP": "&"},
        {"SHL": "<<", "SHR": ">>"},
        {"PLUS": "+", "MINUS": "-"},
        {"STAR": "*", "SLASH": "/", "PERCENT": "%"},
    ]

    def _binary_level(self, level: int) -> ast.Expr:
        if level == len(self._LEVELS):
            return self._cast()
        ops = self._LEVELS[level]
        left = self._binary_level(level + 1)
        chain = 0
        while self._peek().kind in ops:
            op_tok = self._advance()
            chain += 1
            # Each operator makes the tree one level deeper on the left; limit
            # it so later recursive phases can't exhaust the Python stack.
            if chain > MAX_OPERATOR_CHAIN:
                self.diag.error("parser", "expression is too long", op_tok.location,
                                f"split it into several statements (max {MAX_OPERATOR_CHAIN} "
                                "operators in a row)")
                raise _ParseAbort()
            right = self._binary_level(level + 1)
            left = ast.Binary(op_tok.location, ops[op_tok.kind], left, right)
        return left

    def _cast(self) -> ast.Expr:
        expr = self._unary()
        chain = 0
        while self._check("AS"):
            as_tok = self._advance()
            chain += 1
            if chain > MAX_OPERATOR_CHAIN:
                self.diag.error("parser", "too many 'as' casts in a row", as_tok.location)
                raise _ParseAbort()
            expr = ast.Cast(as_tok.location, expr, self._type())
        return expr

    def _unary(self) -> ast.Expr:
        if self._check("MINUS", "NOT", "TILDE"):
            op_tok = self._advance()
            self._enter()
            try:
                operand = self._unary()
            finally:
                self._leave()
            op = {"MINUS": "-", "NOT": "not", "TILDE": "~"}[op_tok.kind]
            return ast.Unary(op_tok.location, op, operand)
        return self._postfix()

    def _postfix(self) -> ast.Expr:
        expr = self._primary()
        chain = 0
        while self._check("LBRACKET"):
            bracket = self._advance()
            chain += 1
            if chain > MAX_NESTING_DEPTH:
                self.diag.error("parser", "too many [] in a row", bracket.location)
                raise _ParseAbort()
            index = self._expression()
            self._expect("RBRACKET", "']' to close the index")
            expr = ast.Index(bracket.location, expr, index)
        return expr

    def _array_literal(self) -> ast.Expr:
        start = self._advance()            # '['
        first = self._expression()
        if self._match("SEMICOLON"):       # [value; count]
            count = self._array_length()
            self._expect("RBRACKET", "']' to close the array")
            return ast.ArrayRepeat(start.location, first, count)
        elements = [first]
        while self._match("COMMA"):
            if self._check("RBRACKET"):    # allow a trailing comma: [1, 2, 3,]
                break
            elements.append(self._expression())
            if len(elements) > MAX_ARRAY_LEN:
                self.diag.error("parser", "array literal is too long", start.location)
                raise _ParseAbort()
        self._expect("RBRACKET", "']' to close the array",
                     "separate elements with ',' or write [value; count]")
        return ast.ArrayLiteral(start.location, elements)

    def _primary(self) -> ast.Expr:
        tok = self._peek()
        if tok.kind == "INT":
            self._advance()
            return ast.IntLiteral(tok.location, tok.value)
        if tok.kind == "STRING":
            self._advance()
            return ast.StringLiteral(tok.location, tok.value)
        if tok.kind in ("TRUE", "FALSE"):
            self._advance()
            return ast.BoolLiteral(tok.location, tok.kind == "TRUE")
        if tok.kind == "IDENT":
            self._advance()
            if self._match("LPAREN"):
                args: List[ast.Expr] = []
                if not self._check("RPAREN"):
                    while True:
                        args.append(self._expression())
                        if not self._match("COMMA"):
                            break
                self._expect("RPAREN", "')' to close the call")
                return ast.Call(tok.location, tok.value, args)
            return ast.Name(tok.location, tok.value)
        if tok.kind == "LPAREN":
            self._advance()
            expr = self._expression()
            self._expect("RPAREN", "')'")
            return expr
        if tok.kind == "LBRACKET":
            return self._array_literal()
        found = "end of file" if tok.kind == "EOF" else repr(str(tok.value))
        self.diag.error("parser", f"expected an expression, found {found}", tok.location)
        raise _ParseAbort()
