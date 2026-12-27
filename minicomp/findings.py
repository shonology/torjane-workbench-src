"""
findings.py - ONE finding format for every tool in the workbench.

The workbench's idea: a hardware person and a software person should read the
same list.  So every tool (the Torjane analyzer, check-c, the Z3 prover, the
timing test, the risk model) reports into the same small record, and two
tools that point at the same line are merged into one finding with two kinds
of evidence ("source rule" + "Z3 counterexample", or "source rule" +
"measured timing").

A finding:
    rule      SEC013, C004, PROOF, TIMING ...
    cwe       CWE-1284 ...
    severity  "error" | "warning" | "note"
    line      1-based line in the file
    function  where it is (if known)
    message   what is wrong, one sentence
    hint      how to fix it
    evidence  which views back it up: "source", "proof", "timing", "runtime", "binary"
    details   extra lines (a counterexample, a t-value)

Everything here is plain data, so the GUI, the command line, JSON export and
the AI agent all use the same functions.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from .compiler import CompileResult, compile_source

_TAG = re.compile(r"^\[(\w+)(?: (CWE-[\w/-]+))?\]\s*")


@dataclass
class Finding:
    rule: str
    cwe: str
    severity: str
    line: int
    message: str
    hint: str = ""
    function: str = ""
    evidence: List[str] = field(default_factory=list)
    details: List[str] = field(default_factory=list)

    def merge(self, other: "Finding") -> None:
        for e in other.evidence:
            if e not in self.evidence:
                self.evidence.append(e)
        for d in other.details:
            if d not in self.details:
                self.details.append(d)


@dataclass
class Analysis:
    """Everything the workbench knows about one file."""
    path: str
    language: str                                   # "torjane" or "c"
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)  # compile errors, missing tools
    result: Optional[CompileResult] = None          # Torjane only
    proofs: list = field(default_factory=list)      # prover.FunctionProof
    timing: list = field(default_factory=list)      # timing.TimingResult

    def to_json(self) -> str:
        return json.dumps({"path": self.path, "language": self.language,
                           "errors": self.errors,
                           "findings": [asdict(f) for f in self.findings]}, indent=2)


def language_of(path: str) -> str:
    return "c" if os.path.splitext(path)[1].lower() in (".c", ".h") else "torjane"


# ------------------------------------------------------------------ converters
def from_diagnostics(result: CompileResult) -> List[Finding]:
    out = []
    for d in result.diagnostics:
        line = d.location.line if d.location else 0
        if d.phase == "security":
            m = _TAG.match(d.message)
            rule, cwe = (m.group(1), m.group(2) or "") if m else ("SEC", "")
            text = _TAG.sub("", d.message)
            out.append(Finding(rule, cwe, "warning", line, text, d.hint or "",
                               evidence=["source"]))
        elif d.severity == "error":
            out.append(Finding(d.phase.upper(), "", "error", line, d.message, d.hint or "",
                               evidence=["source"]))
    return out


def from_c_report(report) -> List[Finding]:
    return [Finding(f.rule, f.cwe, "warning", f.line, f.message, f.hint, f.function,
                    ["source"]) for f in report.findings]


_PROOF_CWE = {"index": "CWE-125/787", "division": "CWE-369", "overflow": "CWE-190",
              "shift": "CWE-1335", "assert": "CWE-617", "ensures": "CWE-670",
              "requires": "CWE-628"}


def from_proofs(proofs) -> List[Finding]:
    out = []
    for fp in proofs:
        for ob in fp.obligations:
            if ob.status != "counterexample":
                continue
            inputs = ", ".join(f"{k} = {v}" for k, v in ob.counterexample.items())
            detail = f"Z3 counterexample: {inputs}" if inputs else \
                "Z3: breaks on every call (no inputs)"
            out.append(Finding("PROOF", _PROOF_CWE.get(ob.kind, ""), "warning", ob.line,
                               f"{ob.what} can fail", "tighten the 'requires' or add a check",
                               fp.name, ["proof"], [detail]))
    return out


def from_timing(results, functions: Dict[str, int]) -> List[Finding]:
    out = []
    for t in results:
        if t.note or not t.leak:
            continue
        out.append(Finding("TIMING", "CWE-208", "warning", functions.get(t.function, 0),
                           f"measured: running time of '{t.function}' depends on the secret",
                           "remove secret-dependent branches and early exits",
                           t.function, ["timing"], [f"Welch t = {t.t:.1f} (leak above 4.5)"]))
    return out


def from_binary_report(report) -> List[Finding]:
    """binary.BinaryReport -> Findings.  A binary has no source lines, so line
    is 0 and `function` says where in the file (a check, an import, an offset)."""
    return [Finding(f.rule, f.cwe, f.severity, 0, f.message, f.hint, f.where, ["binary"])
            for f in report.findings]


def analyze_binary_path(path: str) -> Analysis:
    """The Binary view in the common format (language "binary")."""
    from . import binary
    a = Analysis(path, "binary")
    report = binary.analyze_binary(path)
    if report.error:
        a.errors.append(report.error)
    a.findings = from_binary_report(report)
    return a


def wipe_findings(path: str, source: str) -> List[Finding]:
    """C only: memset/bzero calls that GCC -O2 deletes (CWE-14), placed on the
    source line, so they merge with any check-c finding there.  Compiles a
    private copy of the editor text; nothing is run."""
    import tempfile
    from . import binary
    folder = os.path.dirname(os.path.abspath(path))
    with tempfile.TemporaryDirectory(prefix="minicomp-w-") as tmp:     # private (0700)
        copy = os.path.join(tmp, os.path.basename(path) or "editor.c")
        with open(copy, "w", encoding="utf-8") as f:
            f.write(source)
        removed, error = binary.find_removed_wipes(copy, extra_flags=["-I" + folder])
    if error:
        raise RuntimeError(f"binary-diff: {error}")
    return [Finding("BIN010", "CWE-14", "warning", r.line,
                    "this memset/bzero is REMOVED by the optimizer (-O2): the secret "
                    "stays in memory", "use explicit_bzero / SecureZeroMemory / memset_s, "
                    "or a volatile loop", r.function, ["binary"],
                    ["GCC -O2 optimized code has no wipe here"]) for r in removed]


def merge_findings(items: List[Finding]) -> List[Finding]:
    """Findings from different tools about the same line become one finding
    with more evidence.  A proof or timing finding joins any source finding on
    its line; otherwise it stays on its own."""
    # A measured timing leak belongs with the static timing warning (same
    # function, same CWE) even though the two point at different lines.
    rest = []
    for f in items:
        if "timing" in f.evidence and "source" not in f.evidence:
            twin = next((g for g in items if "source" in g.evidence and g.cwe == f.cwe
                         and g.function == f.function), None)
            if twin is not None:
                twin.merge(f)
                continue
        rest.append(f)
    items = rest
    by_line: Dict[int, List[Finding]] = {}
    for f in items:
        by_line.setdefault(f.line, []).append(f)
    out: List[Finding] = []
    for line in sorted(by_line):
        group = by_line[line]
        primary = [f for f in group if "source" in f.evidence]
        extra = [f for f in group if "source" not in f.evidence]
        if primary:
            for f in extra:
                primary[0].merge(f)
            out.extend(primary)
        else:
            out.extend(extra)
    severity = {"error": 0, "warning": 1, "note": 2}
    out.sort(key=lambda f: (severity.get(f.severity, 3), f.line))
    return out


# ------------------------------------------------------------------ one-call analysis
def analyze_source(path: str, source: str, prove: bool = False, timing: bool = False,
                   samples: int = 1000, binary: bool = False) -> Analysis:
    """Run every tool that fits the file and return one merged list.

    Torjane: compiler errors + analyzer (SEC001-SEC016), optionally Z3 and the
    timing test.  C: the libclang rules (C001-C009), and with binary=True the
    GCC dead-store check (BIN010).  Missing optional tools
    (libclang, z3) are reported in `errors`, never raised."""
    lang = language_of(path)
    a = Analysis(path, lang)
    items: List[Finding] = []
    if lang == "c":
        try:
            items += from_c_report(_analyze_c_text(path, source))
        except Exception as exc:                 # CAnalyzerError, or libclang missing
            a.errors.append(str(exc))
        if binary:
            try:
                items += wipe_findings(path, source)
            except (RuntimeError, OSError) as exc:
                a.errors.append(str(exc))
        a.findings = merge_findings(items)
        return a

    result = compile_source(source)
    a.result = result
    items += from_diagnostics(result)
    if result.ok and prove:
        from . import prover
        try:
            a.proofs = prover.prove_source(source)       # cached while the text is unchanged
            items += from_proofs(a.proofs)
        except prover.ProverError as exc:
            a.errors.append(str(exc))
    if result.ok and timing:
        from . import timing as timing_mod
        a.timing = timing_mod.test_program(result, samples, seed=1)
        lines = {f.name: f.location.line for f in result.ast.functions}
        items += from_timing(a.timing, lines)
    _attach_functions(items, result)
    a.findings = merge_findings(items)
    return a


def _analyze_c_text(path: str, source: str):
    """check-c reads files from disk.  The workbench editor may hold unsaved
    text, so analyse a private temporary copy (same file name, so messages
    look the same) and let #include "..." still find headers next to the
    original file."""
    import tempfile
    from . import c_analyzer
    on_disk = None
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            on_disk = f.read()
    if on_disk == source:
        return c_analyzer.analyze_c_file(path)
    folder = os.path.dirname(os.path.abspath(path))
    with tempfile.TemporaryDirectory(prefix="minicomp-c-") as tmp:   # private (0700)
        copy = os.path.join(tmp, os.path.basename(path) or "editor.c")
        with open(copy, "w", encoding="utf-8") as f:
            f.write(source)
        return c_analyzer.analyze_c_file(copy, include_dirs=[folder])


def _attach_functions(items: List[Finding], result: CompileResult) -> None:
    """Fill in `function` from the line number (the analyzer does not say it)."""
    if not result.ast:
        return
    spans = []
    for fn in result.ast.functions:
        end = max([fn.location.line] + [s.location.line for s in _walk(fn.body.body)])
        spans.append((fn.location.line, end, fn.name))
    for f in items:
        if not f.function:
            for start, end, name in spans:
                if start <= f.line <= end:
                    f.function = name


def _walk(stmts):
    from .analyzer import walk_stmts
    return walk_stmts(stmts)
