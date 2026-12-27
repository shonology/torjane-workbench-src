"""
compiler.py - The driver that runs every phase in order.

    source --lexer--> tokens --parser--> AST --semantic--> typed AST
           --security analyzer--> warnings (CWE-tagged)
           --optimizer--> smaller AST --codegen--> bytecode --vm--> output

Each phase stops the pipeline if it found errors, so later phases never see
broken input.  Timings for each phase are recorded for the --stats flag.
"""

import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import ast_nodes, pseudo
from .analyzer import SecurityAnalyzer
from .codegen import CodeGenerator, CompiledProgram
from .errors import Diagnostic, DiagnosticBag
from .lexer import Lexer
from .modlower import ModLowering
from .optimizer import Optimizer
from .parser import Parser
from .semantic import SemanticChecker

MAX_SOURCE_BYTES = 1_000_000   # refuse unreasonably large inputs (1 MB)


@dataclass
class CompileResult:
    program: Optional[CompiledProgram]
    diagnostics: List[Diagnostic]
    timings_ms: Dict[str, float] = field(default_factory=dict)
    optimizations: int = 0
    # The typed, optimized syntax tree; the C backend starts from this.
    ast: Optional[ast_nodes.Program] = None

    @property
    def ok(self) -> bool:
        return self.program is not None


def _sorted(diag: DiagnosticBag) -> List[Diagnostic]:
    """Diagnostics in source order (line, then column), which reads naturally."""
    def key(d: Diagnostic):
        return (d.location.line, d.location.column) if d.location else (0, 0)
    return sorted(diag.items, key=key)


def compile_source(source: str, optimize: bool = True, analyze: bool = True) -> CompileResult:
    # The phases walk the tree recursively.  The parser's nesting limits keep
    # the tree shallow; this gives Python enough headroom for those limits.
    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old_limit, 10_000))
    try:
        return _compile(source, optimize, analyze)
    finally:
        sys.setrecursionlimit(old_limit)


def _compile(source: str, optimize: bool, analyze: bool) -> CompileResult:
    diag = DiagnosticBag()
    timings: Dict[str, float] = {}

    if len(source.encode("utf-8", errors="replace")) > MAX_SOURCE_BYTES:
        diag.error("input", f"source file is larger than {MAX_SOURCE_BYTES} bytes")
        return CompileResult(None, _sorted(diag), timings)

    def timed(name, fn):
        start = time.perf_counter()
        value = fn()
        timings[name] = (time.perf_counter() - start) * 1000
        return value

    if pseudo.is_pseudocode(source):
        # Torjane 2 (pseudocode style): its own lexer layout and parser, but the
        # SAME syntax tree, so every later phase and tool is shared.
        tokens = timed("lex", lambda: pseudo.tokenize(source, diag))
        ast_program = timed("parse", lambda: pseudo.parse_tokens(tokens, diag))
    else:
        tokens = timed("lex", lambda: Lexer(source, diag).tokenize())
        # We still parse after lexer errors: it often finds more real problems.
        ast_program = timed("parse", lambda: Parser(tokens, diag).parse_program())
    if diag.has_errors:
        return CompileResult(None, _sorted(diag), timings)

    timed("semantic", lambda: SemanticChecker(diag).check(ast_program))
    if diag.has_errors:
        return CompileResult(None, _sorted(diag), timings)

    # Static security analysis: warnings only, never blocks compilation.
    if analyze:
        timed("security", lambda: SecurityAnalyzer(diag).analyze(ast_program))

    # Torjane 2 'mod q' values become plain int arithmetic from here on.
    ast_program = timed("lower", lambda: ModLowering(diag).lower(ast_program))

    changes = 0
    if optimize:
        opt = Optimizer()
        ast_program = timed("optimize", lambda: opt.optimize(ast_program))
        changes = opt.changes

    compiled = timed("codegen", lambda: CodeGenerator().generate(ast_program))
    return CompileResult(compiled, _sorted(diag), timings, changes, ast_program)
