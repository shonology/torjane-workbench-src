"""
errors.py - Diagnostics (errors and warnings) shared by every compiler phase.

Every phase (lexer, parser, semantic checker, VM) reports problems as
`Diagnostic` objects instead of crashing with a Python traceback.  This makes
error output consistent, lets us collect *several* errors in one run, and
gives the optional AI assistant structured data to explain.
"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass(frozen=True)
class SourceLocation:
    """A position in the source file (1-based line and column)."""
    line: int
    column: int
    # "" = the file being compiled.  Code brought in by Torjane 2's `use`
    # keeps the library's own file name here (e.g. "lib/sha256.tj").
    file: str = ""

    def __str__(self) -> str:
        if self.file:
            return f"{self.file} {self.line}:{self.column}"
        return f"{self.line}:{self.column}"


@dataclass
class Diagnostic:
    """One error or warning produced by the compiler."""
    phase: str                 # "lexer", "parser", "semantic", "runtime", ...
    severity: str              # "error" or "warning"
    message: str               # Human-readable description
    location: Optional[SourceLocation] = None
    hint: Optional[str] = None  # Deterministic (non-AI) suggestion, if we have one

    def format(self, source: str) -> str:
        """Render the diagnostic with the offending source line and a caret (^)."""
        where = ""
        if self.location:
            where = (f" at {self.location}" if self.location.column >= 1
                     else f" at line {self.location.line}")
        text = f"[{self.phase}] {self.severity}{where}: {self.message}"
        if self.location is not None and not self.location.file:
            lines = source.splitlines()
            if 1 <= self.location.line <= len(lines):
                code_line = lines[self.location.line - 1]
                # Replace tabs so the caret lines up with the code above it.
                code_line = code_line.replace("\t", " ")
                column = self.location.column
                if column < 1:
                    # Unknown column (e.g. runtime errors): point at the
                    # first non-blank character of the line.
                    column = len(code_line) - len(code_line.lstrip()) + 1
                caret = " " * (column - 1) + "^"
                text += f"\n    {code_line}\n    {caret}"
        if self.hint:
            text += f"\n    hint: {self.hint}"
        return text


@dataclass
class DiagnosticBag:
    """A simple collector so phases can report many problems at once."""
    items: List[Diagnostic] = field(default_factory=list)

    def error(self, phase, message, location=None, hint=None):
        self.items.append(Diagnostic(phase, "error", message, location, hint))

    def warning(self, phase, message, location=None, hint=None):
        self.items.append(Diagnostic(phase, "warning", message, location, hint))

    @property
    def has_errors(self) -> bool:
        return any(d.severity == "error" for d in self.items)

    def errors(self) -> List[Diagnostic]:
        return [d for d in self.items if d.severity == "error"]


class CompileError(Exception):
    """Raised to stop compilation when a phase cannot continue."""

    def __init__(self, diagnostics: List[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("; ".join(d.message for d in diagnostics))


class MiniRuntimeError(Exception):
    """Raised by the virtual machine for errors while the program runs."""

    def __init__(self, message: str, location: Optional[SourceLocation] = None):
        self.diagnostic = Diagnostic("runtime", "error", message, location)
        super().__init__(message)
