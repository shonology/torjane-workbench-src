"""
lexer.py - Phase 1: turn source text into a list of tokens.

Example:  let x = 4 + 2;
becomes:  LET  IDENT(x)  ASSIGN  INT(4)  PLUS  INT(2)  SEMICOLON  EOF

The lexer is a hand-written single pass over the characters (O(n)), which is
both fast and easy to follow.  It never executes anything it reads.
"""

from dataclasses import dataclass
from typing import List

from .errors import DiagnosticBag, SourceLocation

# Keywords of the Torjane language.  Anything else made of letters is an identifier.
KEYWORDS = {
    "let", "fn", "return", "if", "else", "while", "print",
    "true", "false", "and", "or", "not",
    "int", "bool", "string", "void",
    # Added in M1 for low-level / crypto code:
    "u8", "u32", "u64",   # unsigned fixed-width integers that wrap around
    "as",                 # explicit type conversion:  x as u32
    # Contracts (design by contract, borrowed from Rattle / Dafny / Eiffel):
    "requires",           # fn f(n: int) requires n <= 16 { ... }
    "ensures",            # fn f(...) -> int ensures result >= 0 { ... }
    "assert",             # assert i < 16, "index too big";
}

# Two-character operators must be checked before one-character ones
# so that "==" is not read as "=" followed by "=".
TWO_CHAR_OPS = {"==": "EQ", "!=": "NE", "<=": "LE", ">=": "GE", "->": "ARROW",
                "<<": "SHL", ">>": "SHR",
                "|>": "PIPEGT"}          # Torjane 2 pipeline: x |> f  means  f(x)
ONE_CHAR_OPS = {
    "+": "PLUS", "-": "MINUS", "*": "STAR", "/": "SLASH", "%": "PERCENT",
    "<": "LT", ">": "GT", "=": "ASSIGN",
    "(": "LPAREN", ")": "RPAREN", "{": "LBRACE", "}": "RBRACE",
    ",": "COMMA", ";": "SEMICOLON", ":": "COLON",
    "[": "LBRACKET", "]": "RBRACKET",
    "&": "AMP", "|": "PIPE", "^": "CARET", "~": "TILDE",
}

# Security / robustness limits: refuse absurd inputs instead of using
# unbounded memory or producing integers that slow everything down.
MAX_IDENTIFIER_LENGTH = 64
MAX_STRING_LENGTH = 10_000
MAX_INT_VALUE = 2 ** 63 - 1  # largest signed 64-bit 'int'
MAX_LITERAL = 2 ** 64 - 1    # literals up to this are allowed (they can be u64)
MAX_LITERAL_CHARS = 66       # "0b" + 64 binary digits: checked before int() so
                             # huge inputs are cheap to reject


@dataclass(frozen=True)
class Token:
    kind: str           # e.g. "INT", "IDENT", "PLUS", "LET", "EOF"
    value: object       # the literal value for INT/STRING/IDENT, else the text
    location: SourceLocation


class Lexer:
    # Torjane 2 allows longer literals for 'big' integers (see pseudo.py).
    max_literal = MAX_LITERAL
    max_literal_chars = MAX_LITERAL_CHARS

    def __init__(self, source: str, diagnostics: DiagnosticBag):
        self.src = source
        self.diag = diagnostics
        self.pos = 0
        self.line = 1
        self.col = 1

    # --- small helpers -------------------------------------------------
    def _peek(self, offset: int = 0) -> str:
        i = self.pos + offset
        return self.src[i] if i < len(self.src) else ""

    def _advance(self) -> str:
        ch = self.src[self.pos]
        self.pos += 1
        if ch == "\n":
            self.line += 1
            self.col = 1
        else:
            self.col += 1
        return ch

    def _loc(self) -> SourceLocation:
        return SourceLocation(self.line, self.col)

    # --- main entry point ----------------------------------------------
    def tokenize(self) -> List[Token]:
        tokens: List[Token] = []
        while self.pos < len(self.src):
            ch = self._peek()

            # Whitespace is skipped.
            if ch in " \t\r\n":
                self._advance()
                continue

            # Line comments: // until end of line.
            if ch == "/" and self._peek(1) == "/":
                while self.pos < len(self.src) and self._peek() != "\n":
                    self._advance()
                continue

            start = self._loc()

            if ch.isdigit():
                tokens.append(self._number(start))
            elif ch.isalpha() or ch == "_":
                tokens.append(self._identifier(start))
            elif ch == '"':
                tok = self._string(start)
                if tok is not None:
                    tokens.append(tok)
            elif ch == "." and self._peek(1) == ".":
                # Ranges for Torjane 2 loops:  0 ..< n  (n excluded), 0 .. n  (included).
                # The classic parser never accepts them, so old programs are unaffected.
                self._advance()
                self._advance()
                if self._peek() == "<":
                    self._advance()
                    tokens.append(Token("RANGE_EXCL", "..<", start))
                else:
                    tokens.append(Token("RANGE_INCL", "..", start))
            elif ch == "." and (self._peek(1).isalpha() or self._peek(1) == "_"):
                # Torjane 2 bit slices: x.bits[0..7], x.byte[2].  The classic
                # parser never accepts a DOT, so old programs are unaffected.
                self._advance()
                tokens.append(Token("DOT", ".", start))
            elif ch + self._peek(1) in TWO_CHAR_OPS:
                text = self._advance() + self._advance()
                tokens.append(Token(TWO_CHAR_OPS[text], text, start))
            elif ch in ONE_CHAR_OPS:
                self._advance()
                tokens.append(Token(ONE_CHAR_OPS[ch], ch, start))
            else:
                # Unknown character: report it and keep going so we can
                # find more errors in the same run.
                self._advance()
                hint = "use 'not' for logical negation" if ch == "!" else None
                self.diag.error("lexer", f"unexpected character {ch!r}", start, hint)

        tokens.append(Token("EOF", "", self._loc()))
        return tokens

    def _number(self, start: SourceLocation) -> Token:
        """Read 123, 0x1F (hex), 0b1010 (binary).  '_' may separate digits."""
        base, allowed = 10, "0123456789"
        prefix = (self._peek() + self._peek(1)).lower()
        if prefix in ("0x", "0b"):
            self._advance()
            self._advance()
            base, allowed = (16, "0123456789abcdefABCDEF") if prefix == "0x" else (2, "01")
        text = ""
        while self._peek() and (self._peek() in allowed or self._peek() == "_"):
            text += self._advance()
            if len(text) > self.max_literal_chars:   # stop reading absurd input early
                break
        # A letter glued to a number (e.g. 12abc or 0x) is a typo, not two tokens.
        while self._peek().isalnum() or self._peek() == "_":
            text += "?" + self._advance()
        digits = text.replace("_", "")
        if not digits or "?" in text or len(text) > self.max_literal_chars:
            self.diag.error("lexer", "malformed number literal", start,
                            "examples: 42, 0xff, 0b1010, 1_000_000")
            return Token("INT", 0, start)
        value = int(digits, base)
        if value > self.max_literal:
            hint = (f"the largest literal is {MAX_LITERAL} (0xffff_ffff_ffff_ffff)"
                    if self.max_literal == MAX_LITERAL else "literals are limited to 4096 bits")
            self.diag.error("lexer", "integer literal is too large", start, hint)
            return Token("INT", 0, start)
        return Token("INT", value, start)

    def _identifier(self, start: SourceLocation) -> Token:
        text = ""
        while self._peek().isalnum() or self._peek() == "_":
            text += self._advance()
        if len(text) > MAX_IDENTIFIER_LENGTH:
            self.diag.error("lexer", "identifier is too long", start,
                            f"names may have at most {MAX_IDENTIFIER_LENGTH} characters")
        if text in KEYWORDS:
            return Token(text.upper(), text, start)
        return Token("IDENT", text, start)

    def _string(self, start: SourceLocation):
        self._advance()  # opening quote
        chars = []
        escapes = {"n": "\n", "t": "\t", '"': '"', "\\": "\\"}
        while True:
            ch = self._peek()
            if ch == "" or ch == "\n":
                self.diag.error("lexer", "unterminated string literal", start,
                                'close the string with a double quote (")')
                return None
            self._advance()
            if ch == '"':
                break
            if ch == "\\":
                nxt = self._peek()
                if nxt in escapes:
                    self._advance()
                    chars.append(escapes[nxt])
                else:
                    self.diag.error("lexer", f"unknown escape sequence '\\{nxt}'",
                                    self._loc(), 'valid escapes: \\n \\t \\" \\\\')
                continue
            chars.append(ch)
            if len(chars) > MAX_STRING_LENGTH:
                self.diag.error("lexer", "string literal is too long", start)
                return None
        return Token("STRING", "".join(chars), start)
