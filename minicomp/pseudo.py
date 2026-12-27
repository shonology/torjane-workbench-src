"""
pseudo.py - Torjane 2: the pseudocode-style front end.

Torjane 2 code looks like the pseudocode on lecture slides: blocks are set by
indentation (no braces, no semicolons), there is ONE loop keyword, and a
variable is declared by its first assignment.

    # torjane 2
    function equal(secret a: bytes[16], b: bytes[16]) -> bool
        diff: u8 ← 0
        loop(i from 0 to 15)
            diff ← diff | (a[i] xor b[i])
        return diff == 0 as u8

How it works (and why every existing tool keeps working)
--------------------------------------------------------
This module does NOT build a new compiler.  It turns Torjane 2 text into the
SAME syntax tree (ast_nodes.py) that classic Torjane produces.  Everything
after the parser - type checking, the security analyzer, the `secret`
checker, Z3 proofs, the timing test, the risk model, the bytecode VM and the
C backend - is shared, unchanged.

  1. Text clean-up  (_clean_text): '#' comments are blanked out and '←' becomes
     '='.  Lengths stay the same, so every line:column in an error message
     still points at the right character.
  2. Tokens  (the classic lexer), then _rewrite_words: 'xor' -> '^',
     'is' -> '==', 'is not' -> '!=', '<-' -> '=', '<<<' / '>>>' -> rotations,
     'elif' -> 'else if', 'function' / 'algorithm' -> 'fn', and the loop words.
  3. Layout  (_layout): like Python, indentation becomes block structure.  We
     insert the tokens the classic parser understands: '{' where a block
     starts, '}' where it ends and ';' at the end of each line.
  4. Parsing  (PseudoParser, a subclass of the classic Parser): new statements
     (loop, stop, skip, declaration by assignment).  A loop is LOWERED to the
     classic 'while' plus a few hidden variables, e.g.

         loop(i from 0 to n - 1)        {  let i = 0;
             body               ==>         while i < n { body; i = i + 1; }  }

     'stop' and 'skip' (break / continue) become boolean flags, so tools that
     only know 'while' and 'if' (like the Z3 prover) handle them correctly.

Pipelines and libraries (phase 4)
---------------------------------
  x |> f |> g(k)     is just   g(f(x), k)   (the value goes in as argument 1)
  use sha256, aes    brings in ready-made functions from minicomp/lib/*.tj.
                     They are ordinary Torjane 2 code, compiled with yours,
                     so every tool checks them too.

Detection: a file is Torjane 2 if its first non-blank line is '# torjane 2',
or if it has no braces and no line ends with ';'.  Old files keep compiling.
"""

from __future__ import annotations

import dataclasses
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from . import ast_nodes as ast
from .errors import DiagnosticBag, SourceLocation
from .lexer import Lexer, Token
from .parser import Parser, _ParseAbort
from .mtypes import BIG_LIMIT, MOD_MAX, MOD_MIN, array_info, array_type, mod_type

HEADER = re.compile(r"\s*#\s*torjane\s*2\b", re.IGNORECASE)
TAB_WIDTH = 4

# Words that only mean something in Torjane 2.
LOOP_WORDS = {"loop": "LOOP", "stop": "STOP", "skip": "SKIP"}
FUNCTION_WORDS = {"function", "algorithm", "procedure"}
BLOCK_KINDS = {"FN": "function", "IF": "if", "ELSE": "if", "LOOP": "loop", "WHILE": "while",
               "TEST": "test", "EXPERIMENT": "experiment"}

# Size units:  16 bytes, 128 bits.  Sizes are counted in bytes, so 128 bits = 16.
UNIT_WORDS = {"byte": 1, "bytes": 1, "bit": 0, "bits": 0}     # 0 = divide by 8

# Bit slices:  x.bits[0..7]  x.bit[3]  x.byte[2]
SLICE_WORDS = ("bits", "bit", "byte")
END_SYNONYMS = {"function": "function", "fn": "function", "algorithm": "function",
                "procedure": "function", "if": "if", "loop": "loop", "while": "while"}
# Extra words for the workbench's syntax colouring.
PSEUDO_KEYWORDS = {"loop", "stop", "skip", "from", "to", "downto", "step", "in", "each",
                   "times", "xor", "is", "elif", "function", "algorithm", "procedure",
                   "end", "then", "do", "bytes", "secret", "bits", "bit", "byte", "test",
                   "experiment", "expect", "plot", "mod", "big", "use"}


# The experiment runner (blocks.py) collects printed lines that start with this.
PLOT_TAG = "@plot\t"


def _const_int(e: ast.Expr) -> Optional[int]:
    """The value of a constant like 7 or 8 * 2 - 1, else None."""
    if isinstance(e, ast.IntLiteral):
        return e.value
    if isinstance(e, ast.Binary) and e.op in ("+", "-", "*"):
        a, b = _const_int(e.left), _const_int(e.right)
        if a is not None and b is not None:
            return a + b if e.op == "+" else a - b if e.op == "-" else a * b
    return None


# ====================================================================== detection
def is_pseudocode(source: str) -> bool:
    """True if `source` is Torjane 2 (see the module docstring)."""
    for line in source.splitlines():
        if line.strip():
            if HEADER.match(line):
                return True
            break
    code = _strip_strings_and_comments(source)
    if not code.strip():
        return False
    if "{" in code or "}" in code:
        return False
    return not any(line.rstrip().endswith(";") for line in code.splitlines())


def _strip_strings_and_comments(source: str) -> str:
    """Remove string contents and // or # comments (for detection only)."""
    out, i, in_str = [], 0, False
    while i < len(source):
        ch = source[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"' or ch == "\n":
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "#" or source.startswith("//", i):
            while i < len(source) and source[i] != "\n":
                i += 1
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# ====================================================================== step 1: text
def _clean_text(source: str) -> str:
    """Blank out '#' comments and turn '←' into '=' - outside strings only.
    Every replacement has the same length, so error columns stay right."""
    out, i, in_str = [], 0, False
    while i < len(source):
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < len(source):
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"' or ch == "\n":
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif ch == "#":
            while i < len(source) and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        elif ch == "\u2190":            # ← (U+2190), the arrow from slides
            out.append("=")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# ====================================================================== step 2: words
def _adjacent(a: Token, b: Token) -> bool:
    """b starts right after a, with no space between (e.g. '<' '-' -> '<-')."""
    return (a.location.line == b.location.line and
            b.location.column == a.location.column + len(str(a.value)))


def _rewrite_words(tokens: List[Token], diag: Optional[DiagnosticBag] = None) -> List[Token]:
    out: List[Token] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        after = tokens[i + 2] if i + 2 < len(tokens) else None
        # 16 bytes / 128 bits  ->  the number of bytes (but 'bytes[16]' is a type).
        if (t.kind == "INT" and nxt is not None and nxt.kind == "IDENT"
                and nxt.value in UNIT_WORDS and not (after and after.kind == "LBRACKET")
                and nxt.location.line == t.location.line):
            value = t.value
            if UNIT_WORDS[nxt.value] == 0:
                if value % 8 and diag is not None:
                    diag.error("lexer", f"{value} bits is not a whole number of bytes",
                               t.location, "sizes are counted in bytes; use a multiple of 8")
                value //= 8
            out.append(Token("INT", value, t.location))
            i += 2
            continue
        # test "name"  /  experiment "name"  start a block.
        if (t.kind == "IDENT" and t.value in ("test", "experiment") and nxt is not None
                and nxt.kind == "STRING"):
            out.append(Token(t.value.upper(), t.value, t.location))
            i += 1
            continue
        if nxt is not None and _adjacent(t, nxt):
            pair = (t.kind, nxt.kind)
            if pair == ("SHL", "LT"):
                out.append(Token("ROTL", "<<<", t.location))
                i += 2
                continue
            if pair == ("SHR", "GT"):
                out.append(Token("ROTR", ">>>", t.location))
                i += 2
                continue
            if pair == ("LT", "MINUS"):         # x <- 5   (write x < -5 with a space)
                out.append(Token("ASSIGN", "<-", t.location))
                i += 2
                continue
        if t.kind == "IDENT":
            word = t.value
            if word == "xor":
                out.append(Token("CARET", "xor", t.location))
            elif word == "is":
                if nxt is not None and nxt.kind == "NOT":
                    out.append(Token("NE", "is not", t.location))
                    i += 2
                    continue
                out.append(Token("EQ", "is", t.location))
            elif word == "elif":
                out.append(Token("ELSE", "else", t.location))
                out.append(Token("IF", "if", t.location))
            elif word in FUNCTION_WORDS:
                out.append(Token("FN", word, t.location))
            elif word in LOOP_WORDS:
                out.append(Token(LOOP_WORDS[word], word, t.location))
            else:
                out.append(t)
        else:
            out.append(t)
        i += 1
    return out


# ====================================================================== step 3: layout
def _indent_of(line_text: str) -> int:
    width = 0
    for ch in line_text:
        if ch == " ":
            width += 1
        elif ch == "\t":
            width += TAB_WIDTH - width % TAB_WIDTH
        else:
            break
    return width


# A line that starts (or the previous line ends) with one of these operators
# continues the previous line, so long formulas can be split naturally:
#     w = (a << 24) | (b << 16)
#       | (c << 8) | d
_CONTINUE_OPS = {"PIPE", "AMP", "CARET", "STAR", "SLASH", "PERCENT", "PLUS", "EQ", "NE",
                 "LT", "LE", "GT", "GE", "SHL", "SHR", "ROTL", "ROTR", "AND", "OR", "ASSIGN",
                 "PIPEGT"}


def _layout(tokens: List[Token], source: str, diag: DiagnosticBag) -> List[Token]:
    """Turn indentation into the '{' '}' ';' tokens the classic parser expects."""
    lines_text = source.splitlines()
    eof = tokens[-1]

    # Group tokens into logical lines (a line break inside () or [] continues it).
    logical: List[List[Token]] = []
    depth = 0
    for t in tokens[:-1]:
        if t.kind in ("LBRACE", "RBRACE"):
            diag.error("parser", "braces are not used in Torjane 2", t.location,
                       "indent the lines of a block instead (4 spaces), like Python")
            continue
        prev = logical[-1][-1] if logical else None
        continues = prev is not None and (t.kind in _CONTINUE_OPS or
                                          prev.kind in _CONTINUE_OPS | {"MINUS", "COMMA"})
        if logical and depth == 0 and t.location.line > prev.location.line and not continues:
            logical.append([t])
        elif logical:
            logical[-1].append(t)
        else:
            logical.append([t])
        if t.kind in ("LPAREN", "LBRACKET"):
            depth += 1
        elif t.kind in ("RPAREN", "RBRACKET"):
            depth = max(0, depth - 1)

    out: List[Token] = []
    stack = [(0, "top", None)]          # (indent, block kind, header token)
    pending: Optional[Token] = None      # header line waiting for its indented block

    def virtual(kind: str, at: Token, after: bool = False) -> Token:
        loc = at.location
        if after:
            loc = SourceLocation(loc.line, loc.column + len(str(at.value)))
        return Token(kind, {"LBRACE": "{", "RBRACE": "}", "SEMICOLON": ";"}[kind], loc)

    for line in logical:
        first = line[0]
        text = lines_text[first.location.line - 1] if first.location.line <= len(lines_text) else ""
        indent = _indent_of(text)
        closed = []
        if pending is not None:
            if indent > stack[-1][0]:
                stack.append((indent, BLOCK_KINDS.get(pending.kind, "block"), pending))
                out.append(virtual("LBRACE", first))
            else:
                diag.error("parser", f"expected an indented block after '{pending.value}'",
                           pending.location,
                           "put the body on the next lines, indented by 4 spaces")
                out += [virtual("LBRACE", pending), virtual("RBRACE", pending)]
            pending = None
        else:
            while indent < stack[-1][0]:
                closed.append(stack.pop())
                out.append(virtual("RBRACE", first))
            if indent > stack[-1][0]:
                if closed:
                    diag.error("parser", "this line's indentation does not match any "
                               "outer block", first.location,
                               "line it up exactly with the block it belongs to")
                else:
                    diag.error("parser", "unexpected indentation", first.location,
                               "only the lines inside an if, loop or function are indented")

        if first.kind == "IDENT" and first.value == "end":
            _check_end(line, indent, closed, stack, diag)
            continue

        body = list(line)
        if body[-1].kind == "SEMICOLON":
            diag.error("parser", "no ';' is needed at the end of a line in Torjane 2",
                       body[-1].location, "end the statement with a new line instead")
            body.pop()
            if not body:
                continue
        is_header = first.kind in BLOCK_KINDS
        if is_header:
            # Allow 'if x > 0:' (Python), 'if x > 0 then' and 'loop(...) do' (slides).
            last = body[-1]
            if len(body) > 1 and (last.kind == "COLON" or
                                  (last.kind == "IDENT" and last.value in ("then", "do"))):
                body.pop()
            colon = _top_level_index(body, "COLON")
            if colon is not None and first.kind != "FN":
                # A one-line block, as in Python:   if n < 2: return false
                out += body[:colon]
                out.append(virtual("LBRACE", body[colon]))
                for part in _split_statements(body[colon + 1:]):
                    out += part
                    out.append(virtual("SEMICOLON", part[-1], after=True))
                out.append(virtual("RBRACE", body[-1], after=True))
                continue
            out += body
            pending = first
            continue
        # Several statements on one line may be separated by ';' (as in Python).
        for part in _split_statements(body):
            out += part
            out.append(virtual("SEMICOLON", part[-1], after=True))

    if pending is not None:
        diag.error("parser", f"expected an indented block after '{pending.value}'",
                   pending.location, "put the body on the next lines, indented by 4 spaces")
        out += [virtual("LBRACE", pending), virtual("RBRACE", pending)]
    while len(stack) > 1:
        stack.pop()
        out.append(Token("RBRACE", "}", eof.location))
    out.append(eof)
    return out


def _top_level_index(tokens: List[Token], kind: str) -> Optional[int]:
    """Index of the first `kind` token outside () and [], or None."""
    depth = 0
    for i, t in enumerate(tokens):
        if t.kind in ("LPAREN", "LBRACKET"):
            depth += 1
        elif t.kind in ("RPAREN", "RBRACKET"):
            depth -= 1
        elif t.kind == kind and depth == 0:
            return i
    return None


def _split_statements(tokens: List[Token]) -> List[List[Token]]:
    """Split a line at top-level ';' separators (empty parts are dropped)."""
    parts, current, depth = [], [], 0
    for t in tokens:
        if t.kind in ("LPAREN", "LBRACKET"):
            depth += 1
        elif t.kind in ("RPAREN", "RBRACKET"):
            depth -= 1
        if t.kind == "SEMICOLON" and depth == 0:
            if current:
                parts.append(current)
            current = []
            continue
        current.append(t)
    if current:
        parts.append(current)
    return parts


def _check_end(line: List[Token], indent: int, closed, stack, diag: DiagnosticBag) -> None:
    """'end if' / 'end loop' / 'end function': optional, but checked."""
    word = line[1].value if len(line) > 1 else None
    if len(line) > 2:
        diag.error("parser", "nothing may follow 'end <word>' on its line", line[2].location)
    if not closed:
        diag.error("parser", f"'end{' ' + str(word) if word else ''}' does not close a block "
                   "here", line[0].location,
                   "write it on its own line, lined up with the 'if' / 'loop' / 'function' "
                   "it closes")
        return
    kind = closed[-1][1]
    if word is not None and END_SYNONYMS.get(str(word)) != kind:
        header = closed[-1][2]
        diag.error("parser", f"'end {word}' closes the '{kind}' that starts at line "
                   f"{header.location.line}", line[1].location,
                   f"write 'end {kind}' or just 'end'")


def tokenize(source: str, diag: DiagnosticBag) -> List[Token]:
    """Steps 1-3: Torjane 2 text -> tokens for PseudoParser."""
    lexer = Lexer(_clean_text(source), diag)
    lexer.max_literal = BIG_LIMIT - 1               # 'big' literals (RSA moduli...)
    lexer.max_literal_chars = 4100
    raw = lexer.tokenize()
    return _layout(_rewrite_words(raw, diag), source, diag)


# ====================================================================== step 4: parsing
@dataclass
class _Stop(ast.Stmt):
    """'stop' before lowering (only ever inside a loop that is being parsed)."""
    loop_id: int = 0


@dataclass
class _Skip(ast.Stmt):
    loop_id: int = 0


@dataclass
class _LoopContext:
    loop_id: int
    stop_used: bool = False
    skip_used: bool = False


class PseudoParser(Parser):
    _STATEMENT_STARTS = Parser._STATEMENT_STARTS + ("LOOP",)

    def __init__(self, tokens: List[Token], diagnostics: DiagnosticBag):
        super().__init__(tokens, diagnostics)
        self.uses: List[tuple] = []             # (library name, SourceLocation)
        self.scopes: List[Set[str]] = [set()]
        self.loops: List[_LoopContext] = []
        self.loop_counter = 0

    # ---------------------------------------------------------- messages
    def _expect(self, kind: str, what: str, hint: Optional[str] = None) -> Token:
        if self._check(kind):
            return self._advance()
        tok = self._peek()
        found = "end of file" if tok.kind == "EOF" else repr(str(tok.value))
        if kind == "SEMICOLON":
            what, hint = "the end of the line", hint or "write one statement per line"
        elif kind == "LBRACE":
            what = "an indented block"
            hint = hint or "indent the next lines by 4 spaces"
        elif kind == "RBRACE":
            what = "the end of the block"
        self.diag.error("parser", f"expected {what}, found {found}", tok.location, hint)
        raise _ParseAbort()

    # ---------------------------------------------------------- scopes
    def _declared(self, name: str) -> bool:
        return any(name in s for s in self.scopes)

    def _declare(self, name: str) -> None:
        self.scopes[-1].add(name)

    def _block(self) -> ast.Block:
        self.scopes.append(set())
        try:
            return super()._block()
        finally:
            self.scopes.pop()

    # ---------------------------------------------------------- program
    def parse_program(self) -> ast.Program:
        program = ast.Program()
        while not self._check("EOF"):
            start_pos = self.pos
            try:
                if self._check("FN"):
                    program.functions.append(self._function())
                elif self._check("TEST", "EXPERIMENT"):
                    fn, entry = self._labelled_block(len(program.blocks) + 1)
                    program.functions.append(fn)
                    program.blocks.append(entry)
                elif self._at_use():
                    self._use()
                elif self._check("RBRACE"):
                    self._advance()         # left over after an earlier error: skip
                else:
                    program.statements.append(self._statement())
            except _ParseAbort:
                self.depth = 0
                self.loops = []
                del self.scopes[1:]
                self._synchronize(start_pos)
        return program

    # ---------------------------------------------------------- use / pipelines
    def _at_use(self) -> bool:
        """`use NAME` at the top level (a variable called 'use' still works)."""
        return (self._peek().kind == "IDENT" and self._peek().value == "use"
                and self._peek(1).kind == "IDENT" and self.depth == 0)

    def _use(self) -> None:
        """use sha256            use aes, ntt"""
        self._advance()
        while True:
            tok = self._expect("IDENT", "a library name", f"available: {', '.join(LIBRARIES)}")
            self.uses.append((tok.value, tok.location))
            if not self._match("COMMA"):
                break
        self._expect("SEMICOLON", "the end of the line", "example: use sha256, aes")

    def _expression(self) -> ast.Expr:
        """x |> f |> g(a)  ==  g(f(x), a).  Lowest precedence of all, so
        'a + b |> f' is f(a + b)."""
        expr = super()._expression()
        chain = 0
        while self._check("PIPEGT"):
            pipe = self._advance()
            chain += 1
            if chain > 64:
                self.diag.error("parser", "pipeline is too long", pipe.location,
                                "split it into several lines with variables")
                raise _ParseAbort()
            name = self._expect("IDENT", "a function name after '|>'",
                                "example: msg |> sha256_hex")
            args: List[ast.Expr] = [expr]
            if self._match("LPAREN"):
                if not self._check("RPAREN"):
                    while True:
                        args.append(super()._expression())
                        if not self._match("COMMA"):
                            break
                self._expect("RPAREN", "')' to close the arguments")
            expr = ast.Call(pipe.location, name.value, args)
        return expr

    def _type(self) -> str:
        tok = self._peek()
        if tok.kind == "IDENT" and tok.value == "bytes" and self._peek(1).kind == "LBRACKET":
            self._advance()                                 # bytes[16] = [u8; 16]
            self._advance()
            length = self._array_length()
            self._expect("RBRACKET", "']' to close bytes[...]", "example: bytes[16]")
            return array_type("u8", length)
        if tok.kind == "IDENT" and tok.value == "big":
            self._advance()                                 # big: integers of any size
            return "big"
        if tok.kind == "IDENT" and tok.value == "mod" and self._peek(1).kind == "INT":
            self._advance()                                 # mod 3329: integers modulo q
            q_tok = self._advance()
            if not MOD_MIN <= q_tok.value <= MOD_MAX:
                self.diag.error("parser", f"the modulus must be between {MOD_MIN} and "
                                f"{MOD_MAX:,}", q_tok.location,
                                "products of two values must fit in 64 bits")
                raise _ParseAbort()
            return mod_type(q_tok.value)
        return super()._type()

    def _function(self) -> ast.FunctionDecl:
        start = self._advance()                             # function / algorithm / fn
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
        outer_scopes = self.scopes
        self.scopes = [{p.name for p in params}]            # functions do not see globals
        try:
            self._enter()
            open_tok = self._expect("LBRACE", "an indented block")
            requires: List[ast.Contract] = []
            ensures: List[ast.Contract] = []
            # Contracts are the first indented lines:  requires n <= 16
            while self._check("REQUIRES", "ENSURES"):
                r, e = self._contracts_one()
                requires += r
                ensures += e
            body: List[ast.Stmt] = []
            while not self._check("RBRACE", "EOF"):
                if self._check("REQUIRES", "ENSURES"):
                    tok = self._peek()
                    self.diag.error("parser", f"'{tok.value}' must come before the first "
                                    "statement of the function", tok.location,
                                    "move the requires / ensures lines to the top of the body")
                    raise _ParseAbort()
                start_pos, depth = self.pos, self.depth
                try:
                    body.append(self._statement())
                except _ParseAbort:
                    self.depth = depth
                    self._synchronize(start_pos)
            self._expect("RBRACE", "the end of the function")
            self._leave()
        finally:
            self.scopes = outer_scopes
        return ast.FunctionDecl(start.location, name, params, return_type,
                                ast.Block(open_tok.location, body), requires, ensures)

    def _labelled_block(self, number: int):
        """test "name" / experiment "name": a block of code that 'run' skips.
        It becomes a hidden function '_test.N' / '_experiment.N' (a '.' cannot
        be typed in a name, so it never clashes) that the 'test' and
        'experiment' commands call one by one."""
        start = self._advance()
        title = self._expect("STRING", "a name in quotes", 'example: test "xor is its own inverse"')
        kind = start.kind.lower()
        outer_scopes, outer_loops = self.scopes, self.loops
        self.scopes, self.loops = [set()], []               # like a function: no globals
        try:
            body = self._block()
        finally:
            self.scopes, self.loops = outer_scopes, outer_loops
        name = f"_{kind}.{number}"
        fn = ast.FunctionDecl(start.location, name, [], "void", body, [], [])
        return fn, (kind, name, title.value, start.location.line)

    def _contracts_one(self):
        tok = self._advance()
        condition = self._expression()
        clause = ast.Contract(tok.value, condition, ast.expr_to_source(condition),
                              tok.location)
        self._expect("SEMICOLON", "the end of the line")
        if tok.kind == "REQUIRES":
            return [clause], []
        return [], [clause]

    # ---------------------------------------------------------- expressions
    # Same precedence table as classic Torjane, plus the rotations <<< and >>>
    # next to << and >>.  'a <<< b' becomes the builtin call rotl(a, b).
    _LEVELS = [dict(level) for level in Parser._LEVELS]
    _LEVELS[7].update({"ROTL": "<<<", "ROTR": ">>>"})

    def _binary_level(self, level: int) -> ast.Expr:
        expr = super()._binary_level(level)
        return _rotations_to_calls(expr) if level == 7 else expr

    # ---------------------------------------------------------- statements
    def _statement(self) -> ast.Stmt:
        tok = self._peek()
        if tok.kind == "LOOP":
            return self._loop()
        if tok.kind in ("STOP", "SKIP"):
            return self._stop_or_skip()
        if tok.kind == "PRINT":
            self._advance()
            value = self._expression()                      # print x   or   print(x)
            self._expect("SEMICOLON", "the end of the line")
            return ast.PrintStmt(tok.location, value)
        if tok.kind == "LET":
            stmt = self._let()
            self._declare(stmt.name)
            return stmt
        if tok.kind == "IDENT" and self._peek(1).kind not in ("ASSIGN", "COLON"):
            if tok.value == "expect":
                return self._expect_stmt()
            if tok.value == "plot":
                return self._plot()
        if tok.kind == "IDENT":
            if tok.value == "secret" and self._peek(1).kind == "IDENT":
                self._advance()
                return self._declaration(secret=True)
            if self._peek(1).kind == "COLON":
                return self._declaration(secret=False)
            if self._peek(1).kind == "ASSIGN":
                if self._declared(tok.value):
                    return self._assign()
                return self._declaration(secret=False)
        return super()._statement()

    def _expect_stmt(self) -> ast.AssertStmt:
        """expect sha256_len is 32   (in a test: fails the test, with the condition's text)"""
        start = self._advance()
        condition = self._expression()
        message = None
        if self._match("COMMA"):
            message = self._expect("STRING", "a message in quotes after ','").value
        self._expect("SEMICOLON", "the end of the line")
        text = ast.expr_to_source(condition)
        return ast.AssertStmt(start.location, condition, message or f"expected {text}", text)

    def _plot(self) -> ast.PrintStmt:
        """plot "series", x, y  ->  one data point for the experiment's chart.
        It is printed as a tagged line that the experiment runner collects."""
        start = self._advance()
        series: ast.Expr = ast.StringLiteral(start.location, "y")
        if self._check("STRING"):
            series = ast.StringLiteral(start.location, self._advance().value)
            self._expect("COMMA", "',' after the series name", 'example: plot "time", n, t')
        x = self._expression()
        self._expect("COMMA", "',' between x and y", "example: plot n, t")
        y = self._expression()
        self._expect("SEMICOLON", "the end of the line")
        loc = start.location

        def cat(a: ast.Expr, b: ast.Expr) -> ast.Expr:
            return ast.Binary(loc, "+", a, b)
        tab = ast.StringLiteral(loc, "\t")
        line = cat(cat(cat(cat(cat(ast.StringLiteral(loc, PLOT_TAG), series), tab),
                           ast.Call(loc, "str", [x])), tab), ast.Call(loc, "str", [y]))
        return ast.PrintStmt(loc, line)

    # ---------------------------------------------------------- bit slices
    def _postfix(self) -> ast.Expr:
        expr = self._primary()
        chain = 0
        while self._check("LBRACKET", "DOT"):
            chain += 1
            if chain > 32:
                self.diag.error("parser", "too many [] or . in a row", self._peek().location)
                raise _ParseAbort()
            if self._check("LBRACKET"):
                bracket = self._advance()
                index = self._expression()
                self._expect("RBRACKET", "']' to close the index")
                expr = ast.Index(bracket.location, expr, index)
            else:
                expr = self._slice(expr)
        return expr

    def _slice(self, value: ast.Expr) -> ast.Expr:
        """x.byte[k] -> ((x >> 8k) & 255) as u8;  x.bit[i] -> (x >> i) & 1;
        x.bits[a..b] -> (x >> a) & mask  (a..b both included, as on slides)."""
        dot = self._advance()
        word = self._expect("IDENT", "bits, bit or byte after '.'",
                            "examples: x.bits[0..7], x.bit[3], x.byte[2]")
        loc = dot.location
        if word.value not in SLICE_WORDS:
            self.diag.error("parser", f"unknown slice '.{word.value}'", word.location,
                            "use x.bits[0..7], x.bit[3] or x.byte[2]")
            raise _ParseAbort()
        self._expect("LBRACKET", f"'[' after .{word.value}")
        first = self._expression()
        last = None
        if word.value == "bits":
            self._expect("RANGE_INCL", "'..' between the first and last bit",
                         "example: x.bits[0..7] (bits 0 to 7, both included)")
            last = self._expression()
        self._expect("RBRACKET", "']'")
        def same_type(amount: ast.Expr) -> ast.Expr:
            # A plain number adapts by itself; anything else is converted to
            # the type of the sliced value by the type checker.
            return amount if isinstance(amount, ast.IntLiteral) else \
                ast.Cast(loc, amount, ast.SAME_TYPE)
        if word.value == "byte":
            k = _const_int(first)
            shift = ast.IntLiteral(loc, 8 * k) if k is not None else \
                same_type(ast.Binary(loc, "*", ast.IntLiteral(loc, 8), first))
            masked = ast.Binary(loc, "&", ast.Binary(loc, ">>", value, shift),
                                ast.IntLiteral(loc, 255))
            return ast.Cast(loc, masked, "u8")
        if word.value == "bit":
            return ast.Binary(loc, "&", ast.Binary(loc, ">>", value, same_type(first)),
                              ast.IntLiteral(loc, 1))
        lo, hi = _const_int(first), _const_int(last)
        if lo is None or hi is None:
            self.diag.error("parser", "the bit numbers in .bits[a..b] must be plain numbers",
                            loc, "example: x.bits[4..7]")
            raise _ParseAbort()
        if not 0 <= lo <= hi <= 63:
            self.diag.error("parser", f"bits[{lo}..{hi}] is not a valid range", loc,
                            "the first bit must be <= the last, and both in 0..63")
            raise _ParseAbort()
        shifted = value if lo == 0 else ast.Binary(loc, ">>", value, ast.IntLiteral(loc, lo))
        width = hi - lo + 1
        if width == 64:
            return shifted
        return ast.Binary(loc, "&", shifted, ast.IntLiteral(loc, (1 << width) - 1))

    def _declaration(self, secret: bool) -> ast.LetStmt:
        """x = 1   /   x: u32 = 1   /   secret key: bytes[16] = ...  (first assignment)"""
        name_tok = self._expect("IDENT", "a variable name")
        declared = self._type() if self._match("COLON") else None
        self._expect("ASSIGN", "'=' or '←' and a starting value",
                     f"example: {name_tok.value} ← 0")
        value = self._expression()
        self._expect("SEMICOLON", "the end of the line")
        if self._declared(name_tok.value) and (declared or secret):
            self.diag.error("parser", f"'{name_tok.value}' already exists here", name_tok.location,
                            "a type or 'secret' can only be given the first time")
            raise _ParseAbort()
        self._declare(name_tok.value)
        if isinstance(value, ast.StringLiteral) and declared:
            value = self._text_to_bytes(value, declared)
        return ast.LetStmt(name_tok.location, name_tok.value, declared, value, secret)

    def _text_to_bytes(self, text: ast.StringLiteral, declared: str) -> ast.Expr:
        """msg: bytes[64] = "abc"  ->  the ASCII codes 97, 98, 99, then zeros.
        Only for byte arrays; the text must be plain ASCII and must fit."""
        info = array_info(declared)
        if info is None or info[0] != "u8":
            return text                   # not bytes: the type checker reports it
        length = info[1]
        raw = text.value
        if any(ord(ch) > 126 or (ord(ch) < 32 and ch not in "\n\t") for ch in raw):
            self.diag.error("parser", "only plain ASCII text can fill bytes[...]",
                            text.location, "write other bytes as numbers: [0xc3, 0xa9, ...]")
            raise _ParseAbort()
        if len(raw) > length:
            self.diag.error("parser", f"the text has {len(raw)} characters but "
                            f"bytes[{length}] holds only {length}", text.location)
            raise _ParseAbort()
        loc = text.location
        cells = [ast.IntLiteral(loc, ord(ch)) for ch in raw]
        cells += [ast.IntLiteral(loc, 0) for _ in range(length - len(raw))]
        return ast.ArrayLiteral(loc, cells)

    def _stop_or_skip(self) -> ast.Stmt:
        tok = self._advance()
        if not self.loops:
            self.diag.error("parser", f"'{tok.value}' can only be used inside a loop",
                            tok.location, "'stop' leaves a loop, 'skip' jumps to its next round")
            raise _ParseAbort()
        self._expect("SEMICOLON", "the end of the line")
        ctx = self.loops[-1]
        if tok.kind == "STOP":
            ctx.stop_used = True
            return _Stop(tok.location, ctx.loop_id)
        ctx.skip_used = True
        return _Skip(tok.location, ctx.loop_id)

    # ---------------------------------------------------------- loops
    LOOP_FORMS = ("loop(i from 0 to 15), loop(i in 0 ..< n), loop(each x in data), "
                  "loop(while x > 0), loop(10 times), or loop alone (until 'stop')")

    def _word(self, word: str) -> bool:
        tok = self._peek()
        if tok.kind == "IDENT" and tok.value == word:
            self._advance()
            return True
        return False

    def _loop(self) -> ast.Stmt:
        start = self._advance()                             # 'loop'
        loc = start.location
        self.loop_counter += 1
        ctx = _LoopContext(self.loop_counter)
        names = _HiddenNames(ctx.loop_id)
        form, info = "forever", {}
        if self._match("LPAREN"):
            form, info = self._loop_form()
            self._expect("RPAREN", "')' to close the loop(...)", self.LOOP_FORMS)
        self.scopes.append(set())                           # the loop variable lives here
        try:
            if "var" in info:
                self._declare(info["var"])
            self.loops.append(ctx)
            try:
                if form == "each":
                    self.scopes.append({info["item"]})
                    try:
                        body = self._block()
                    finally:
                        self.scopes.pop()
                else:
                    body = self._block()
            finally:
                self.loops.pop()
        finally:
            self.scopes.pop()
        return _lower_loop(loc, form, info, body, ctx, names)

    def _loop_form(self):
        tok = self._peek()
        if tok.kind == "WHILE":
            self._advance()
            return "while", {"cond": self._expression()}
        if tok.kind == "IDENT" and tok.value == "each" and self._peek(1).kind == "IDENT":
            self._advance()
            item = self._advance().value
            if not self._word("in"):
                self._fail_form("expected 'in' after 'each " + item + "'")
            return "each", {"item": item, "array": self._expression()}
        if tok.kind == "IDENT" and self._peek(1).kind == "IDENT" and \
                self._peek(1).value in ("from", "in"):
            var = self._advance().value
            if self._word("from"):
                first = self._expression()
                if self._word("to"):
                    down = False
                elif self._word("downto"):
                    down = True
                else:
                    self._fail_form("expected 'to' or 'downto'")
                last = self._expression()
                step = 1
                if self._word("step"):
                    st = self._expect("INT", "a step (a positive whole number)")
                    step = st.value
                    if step < 1:
                        self._fail_form("the step must be 1 or more; use 'downto' to count down")
                return "counted", {"var": var, "first": first, "last": last,
                                   "down": down, "step": step}
            self._advance()                                 # 'in'
            first = self._expression()
            if not self._check("RANGE_EXCL", "RANGE_INCL"):
                self._fail_form("expected '..<' (end excluded) or '..' (end included)")
            inclusive = self._advance().kind == "RANGE_INCL"
            last = self._expression()
            return "counted", {"var": var, "first": first, "last": last, "down": False,
                               "step": 1, "inclusive": inclusive}
        count = self._expression()
        if not self._word("times"):
            self._fail_form("this loop(...) form is not known")
        return "times", {"count": count}

    def _fail_form(self, message: str):
        self.diag.error("parser", message, self._peek().location, "loop forms: " + self.LOOP_FORMS)
        raise _ParseAbort()


def _rotations_to_calls(e: ast.Expr) -> ast.Expr:
    """Binary '<<<' / '>>>' nodes (only made by this parser) -> rotl / rotr calls."""
    if isinstance(e, ast.Binary) and e.op in ("<<<", ">>>"):
        left = _rotations_to_calls(e.left)
        return ast.Call(e.location, "rotl" if e.op == "<<<" else "rotr", [left, e.right])
    return e


# ====================================================================== lowering
class _HiddenNames:
    """Names for the helper variables of one loop.  They contain '.', which
    no user can type, so they never clash; the leading '_' keeps them out of
    'unused variable' warnings.  The C backend turns '.' into a safe name."""

    def __init__(self, n: int):
        self.stop = f"_loop{n}.stop"
        self.skip = f"_loop{n}.skip"
        self.index = f"_loop{n}.i"
        self.count = f"_loop{n}.n"
        self.end = f"_loop{n}.end"


def _is_simple(e: ast.Expr) -> bool:
    """Cheap to re-evaluate every round and has no side effects."""
    if isinstance(e, (ast.IntLiteral, ast.BoolLiteral, ast.Name)):
        return True
    if isinstance(e, ast.Unary):
        return _is_simple(e.operand)
    if isinstance(e, ast.Binary):
        return _is_simple(e.left) and _is_simple(e.right)
    if isinstance(e, ast.Cast):
        return _is_simple(e.value)
    if isinstance(e, ast.Call):
        return e.callee == "len" and all(_is_simple(a) for a in e.args)
    return False


def _lower_loop(loc, form: str, info: dict, body: ast.Block, ctx: _LoopContext,
                names: _HiddenNames) -> ast.Stmt:
    pre: List[ast.Stmt] = []          # statements before the while
    head: List[ast.Stmt] = []         # first statements of each round
    tail: List[ast.Stmt] = []         # last statements of each round (the step)
    name = lambda n: ast.Name(loc, n)
    lit = lambda v: ast.IntLiteral(loc, v)

    if form == "forever":
        cond: ast.Expr = ast.BoolLiteral(loc, True)
    elif form == "while":
        cond = info["cond"]
    elif form == "times":
        count = info["count"]
        if not _is_simple(count):
            pre.append(ast.LetStmt(loc, names.end, None, count))
            count = name(names.end)
        pre.append(ast.LetStmt(loc, names.count, None, lit(0)))
        cond = ast.Binary(loc, "<", name(names.count), count)
        tail.append(ast.AssignStmt(loc, names.count,
                                   ast.Binary(loc, "+", name(names.count), lit(1))))
    elif form == "each":
        array = info["array"]
        if not isinstance(array, ast.Name):
            pre.append(ast.LetStmt(loc, names.end, None, array))
            array = name(names.end)
        pre.append(ast.LetStmt(loc, names.index, None, lit(0)))
        cond = ast.Binary(loc, "<", name(names.index), ast.Call(loc, "len", [array]))
        head.append(ast.LetStmt(loc, info["item"], None,
                                ast.Index(loc, ast.Name(loc, array.ident), name(names.index))))
        tail.append(ast.AssignStmt(loc, names.index,
                                   ast.Binary(loc, "+", name(names.index), lit(1))))
    else:                                                    # counted
        var, last, step = info["var"], info["last"], info["step"]
        pre.append(ast.LetStmt(loc, var, None, info["first"]))
        if not _is_simple(last):
            pre.append(ast.LetStmt(loc, names.end, None, last))
            last = name(names.end)
        if info["down"]:
            cond = ast.Binary(loc, ">=", name(var), last)
            tail.append(ast.AssignStmt(loc, var, ast.Binary(loc, "-", name(var), lit(step))))
        else:
            inclusive = info.get("inclusive", True)
            # 'to n - 1' becomes 'i < n': the shape the analyzer and prover know best.
            if inclusive and isinstance(last, ast.Binary) and last.op == "-" and \
                    isinstance(last.right, ast.IntLiteral) and last.right.value == 1:
                cond = ast.Binary(loc, "<", name(var), last.left)
            else:
                cond = ast.Binary(loc, "<=" if inclusive else "<", name(var), last)
            tail.append(ast.AssignStmt(loc, var, ast.Binary(loc, "+", name(var), lit(step))))

    stmts = _lower_jumps(body.body, ctx, names)
    if ctx.stop_used:
        pre.append(ast.LetStmt(loc, names.stop, None, ast.BoolLiteral(loc, False)))
        not_stopped = ast.Unary(loc, "not", name(names.stop))
        if form == "forever":
            cond = not_stopped
        else:
            cond = ast.Binary(loc, "and", cond, not_stopped)
        if tail:                     # after 'stop' the loop variable keeps its value
            tail = [ast.IfStmt(loc, not_stopped, ast.Block(loc, tail), None)]
    if ctx.skip_used:
        head.insert(0, ast.LetStmt(loc, names.skip, None, ast.BoolLiteral(loc, False)))
    loop = ast.WhileStmt(loc, cond, ast.Block(body.location, head + stmts + tail))
    if not pre:
        return loop
    return ast.Block(loc, pre + [loop])


def _flags_clear(loc, ctx: _LoopContext, names: _HiddenNames) -> ast.Expr:
    parts = []
    if ctx.stop_used:
        parts.append(ast.Name(loc, names.stop))
    if ctx.skip_used:
        parts.append(ast.Name(loc, names.skip))
    cond = parts[0]
    for p in parts[1:]:
        cond = ast.Binary(loc, "or", cond, p)
    return ast.Unary(loc, "not", cond)


def _lower_jumps(stmts: List[ast.Stmt], ctx: _LoopContext, names: _HiddenNames):
    """Replace stop/skip of THIS loop by flag assignments, and put every
    statement after a possible jump inside 'if not (stop or skip)'."""
    out: List[ast.Stmt] = []
    for i, s in enumerate(stmts):
        if isinstance(s, _Stop) and s.loop_id == ctx.loop_id:
            out.append(ast.AssignStmt(s.location, names.stop, ast.BoolLiteral(s.location, True)))
            return out                      # the rest of this block is never reached
        if isinstance(s, _Skip) and s.loop_id == ctx.loop_id:
            out.append(ast.AssignStmt(s.location, names.skip, ast.BoolLiteral(s.location, True)))
            return out
        new, may_jump = _lower_stmt(s, ctx, names)
        out.append(new)
        rest = stmts[i + 1:]
        if may_jump and rest:
            inner = _lower_jumps(rest, ctx, names)
            loc = rest[0].location
            out.append(ast.IfStmt(loc, _flags_clear(loc, ctx, names), ast.Block(loc, inner), None))
            return out
    return out


def _contains_jump(stmts: List[ast.Stmt], loop_id: int) -> bool:
    for s in stmts:
        if isinstance(s, (_Stop, _Skip)) and s.loop_id == loop_id:
            return True
        if isinstance(s, ast.Block) and _contains_jump(s.body, loop_id):
            return True
        if isinstance(s, ast.IfStmt):
            if _contains_jump(s.then_block.body, loop_id):
                return True
            if s.else_block is not None and _contains_jump([s.else_block], loop_id):
                return True
    return False


def _lower_stmt(s: ast.Stmt, ctx: _LoopContext, names: _HiddenNames):
    """(lowered statement, can it set this loop's stop/skip flag?)"""
    if isinstance(s, ast.Block):
        jump = _contains_jump(s.body, ctx.loop_id)
        return (ast.Block(s.location, _lower_jumps(s.body, ctx, names)) if jump else s), jump
    if isinstance(s, ast.IfStmt):
        jump = _contains_jump([s], ctx.loop_id)
        if not jump:
            return s, False
        then_block = ast.Block(s.then_block.location,
                               _lower_jumps(s.then_block.body, ctx, names))
        else_block = s.else_block
        if else_block is not None:
            else_block, _ = _lower_stmt(else_block, ctx, names)
        return ast.IfStmt(s.location, s.condition, then_block, else_block), True
    return s, False                  # inner loops were lowered already


def parse(source: str, diag: DiagnosticBag) -> ast.Program:
    """Torjane 2 text -> the classic syntax tree (with `use` libraries linked in)."""
    return parse_tokens(tokenize(source, diag), diag)


def parse_tokens(tokens: List[Token], diag: DiagnosticBag) -> ast.Program:
    parser = PseudoParser(tokens, diag)
    program = parser.parse_program()
    if parser.uses:
        _link_libraries(program, parser.uses, diag)
    return program


# ====================================================================== libraries
LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
LIBRARIES = {
    "sha256": "SHA-256 hash (FIPS 180-4): sha256_hex, sha256_bytes, sha256_compress ...",
    "aes": "AES S-box from GF(2^8) maths, constant time: aes_sbox, gf256_mul, gf256_inv ...",
    "ntt": "ML-KEM (Kyber) number-theoretic transform, q = 3329: ntt, intt, poly_mul_ntt ...",
    "bits": "helpers: hamming_weight, parity32, be32 / le32 loads and stores ...",
}
_LIB_CACHE: dict = {}


def _relocate(node, file: str, seen=None) -> None:
    """Give every node of a library function the library's file name, so a
    compile message says 'lib/sha256.tj 12:5' instead of a wrong line of yours."""
    if seen is None:
        seen = set()
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, list):
        for item in node:
            _relocate(item, file, seen)
        return
    if not dataclasses.is_dataclass(node) or isinstance(node, SourceLocation):
        return
    for f in dataclasses.fields(node):
        value = getattr(node, f.name)
        if isinstance(value, SourceLocation):
            setattr(node, f.name, dataclasses.replace(value, file=file))
        elif isinstance(value, (list, tuple)) or dataclasses.is_dataclass(value):
            _relocate(list(value) if isinstance(value, tuple) else value, file, seen)


def library_source(name: str) -> str:
    with open(os.path.join(LIB_DIR, name + ".tj"), "r", encoding="utf-8") as fh:
        return fh.read()


def _load_library(name: str) -> List[ast.FunctionDecl]:
    """Parse lib/NAME.tj once (cached); its own `use` lines are followed too.
    Only the library's functions are taken: its tests stay in the library."""
    if name in _LIB_CACHE:
        return _LIB_CACHE[name]
    _LIB_CACHE[name] = []                      # guards against `use` cycles
    lib_diag = DiagnosticBag()
    parser = PseudoParser(tokenize(library_source(name), lib_diag), lib_diag)
    program = parser.parse_program()
    if lib_diag.has_errors:
        raise RuntimeError(f"library {name} does not parse: {lib_diag.errors()[0].message}")
    hidden = {entry[1] for entry in program.blocks}
    functions = [fn for fn in program.functions if fn.name not in hidden]
    for used, _loc in parser.uses:
        if used in LIBRARIES and used != name:
            functions += _load_library(used)
    for fn in functions:
        if not fn.library:
            fn.library = name
            _relocate(fn, f"lib/{name}.tj")
    _LIB_CACHE[name] = functions
    return functions


def _link_libraries(program: ast.Program, uses, diag: DiagnosticBag) -> None:
    mine = {fn.name: fn for fn in program.functions}
    added: Set[str] = set()
    for name, location in uses:
        if name not in LIBRARIES:
            diag.error("parser", f"unknown library '{name}'", location,
                       "available: " + ", ".join(f"{k} ({v})" for k, v in LIBRARIES.items()))
            continue
        for fn in _load_library(name):
            if fn.name in added:
                continue
            if fn.name in mine:
                diag.error("parser", f"function '{fn.name}' is already defined by "
                           f"'use {name}'", mine[fn.name].location,
                           f"rename your function, or remove 'use {name}'")
                continue
            added.add(fn.name)
            # A deep copy, so one compile can never change the cached library.
            program.functions.append(_copy_function(fn))


def _copy_function(fn: ast.FunctionDecl) -> ast.FunctionDecl:
    import copy
    return copy.deepcopy(fn)
