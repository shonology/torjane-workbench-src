"""
bench.py - Run one program on BOTH backends, compare results, and time them.

    python -m minicomp bench examples/sha256.tj

Two jobs in one:
  1. Benchmark: how long the Python VM takes versus the native C build.
  2. Differential test: both backends must print exactly the same lines and
     stop with the same runtime error (if any).  If they disagree, one of the
     two backends has a bug.  Comparing two independent implementations like
     this is how real compilers (GCC, LLVM, Rust) are tested at scale - see
     "Csmith" for the classic example.
"""

import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import List, Optional

from .c_backend import build_native, generate_c
from .compiler import CompileResult
import re

from .errors import Diagnostic, MiniRuntimeError, SourceLocation
from .vm import VM

NATIVE_TIMEOUT_SECONDS = 120
MAX_CAPTURED_OUTPUT = 10 * 1024 * 1024     # don't let a chatty program eat all RAM


@dataclass
class RunOutcome:
    lines: List[str]
    error: Optional[str]          # first line of the runtime error, or None
    seconds: float
    detail: str = ""              # e.g. "1,234,567 VM instructions"


@dataclass
class BenchReport:
    vm: Optional[RunOutcome]
    native: Optional[RunOutcome]
    build_seconds: float = 0.0
    problems: List[str] = field(default_factory=list)   # build errors / mismatches
    notes: List[str] = field(default_factory=list)      # C-generator notes

    @property
    def same(self) -> bool:
        return (self.vm is not None and self.native is not None
                and self.vm.lines == self.native.lines and self.vm.error == self.native.error)


def run_vm(result: CompileResult, max_steps: int) -> RunOutcome:
    lines: List[str] = []
    vm = VM(result.program, write=lines.append, max_steps=max_steps)
    start = time.perf_counter()
    error = None
    try:
        vm.run()
    except MiniRuntimeError as exc:
        error = exc.diagnostic.format("").splitlines()[0]
    seconds = time.perf_counter() - start
    # A printed string may itself contain newlines; compare real output lines.
    lines = "\n".join(lines).splitlines() if lines else []
    return RunOutcome(lines, error, seconds, f"{vm.steps:,} VM instructions")


def run_native(path: str, timeout: int = NATIVE_TIMEOUT_SECONDS) -> RunOutcome:
    start = time.perf_counter()
    try:
        proc = subprocess.run([path], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return RunOutcome([], f"native program timed out after {timeout}s", float(timeout))
    seconds = time.perf_counter() - start
    out = proc.stdout[:MAX_CAPTURED_OUTPUT].decode("utf-8", errors="replace")
    err = proc.stderr[:MAX_CAPTURED_OUTPUT].decode("utf-8", errors="replace")
    error = err.splitlines()[0] if proc.returncode != 0 and err else None
    if proc.returncode not in (0, 2) and not error:
        error = f"native program crashed (exit code {proc.returncode})"
    return RunOutcome(out.splitlines(), error, seconds, f"exit code {proc.returncode}")


def native_error_diagnostic(error: str) -> Optional[Diagnostic]:
    """Turn a native program's '[runtime] error at line N: msg' back into a
    Diagnostic, so it can be shown with the source line like a VM error."""
    m = re.fullmatch(r"\[runtime\] error at line (\d+): (.*)", error or "")
    if not m:
        return None
    return Diagnostic("runtime", "error", m.group(2), SourceLocation(int(m.group(1)), 0))


def benchmark(result: CompileResult, filename: str, max_steps: int,
              compiler: Optional[str] = None) -> BenchReport:
    report = BenchReport(None, None)
    report.vm = run_vm(result, max_steps)
    c = generate_c(result.ast, filename)
    report.notes = c.notes
    with tempfile.TemporaryDirectory(prefix="minicomp-bench-") as tmp:
        exe = os.path.join(tmp, "program.exe" if os.name == "nt" else "program")
        start = time.perf_counter()
        built = build_native(c.code, exe, compiler)
        report.build_seconds = time.perf_counter() - start
        if not built.ok:
            report.problems.append("native build failed:\n" + built.log)
            return report
        report.native = run_native(exe)
    if report.vm.error and "step limit" in report.vm.error:
        report.problems.append("the VM hit its step limit, so outputs cannot be compared; "
                               "raise it with --max-steps")
    elif not report.same:
        report.problems.append(_describe_mismatch(report.vm, report.native))
    return report


def _describe_mismatch(vm: RunOutcome, native: RunOutcome) -> str:
    for i, (a, b) in enumerate(zip(vm.lines, native.lines), start=1):
        if a != b:
            return f"MISMATCH at output line {i}: VM printed {a!r}, native printed {b!r}"
    if len(vm.lines) != len(native.lines):
        return (f"MISMATCH: VM printed {len(vm.lines)} line(s), "
                f"native printed {len(native.lines)}")
    return f"MISMATCH in errors: VM {vm.error!r} vs native {native.error!r}"


def format_report(report: BenchReport) -> str:
    out = []
    if report.vm:
        out.append(f"  VM (Python)   {report.vm.seconds * 1000:10.2f} ms   ({report.vm.detail})")
    if report.native:
        out.append(f"  native (C)    {report.native.seconds * 1000:10.2f} ms   "
                   f"(build took {report.build_seconds:.2f} s)")
    if report.vm and report.native and report.native.seconds > 0:
        out.append(f"  speed-up      {report.vm.seconds / report.native.seconds:10.1f} x   "
                   "(native time includes process start-up)")
    if report.same:
        n = len(report.vm.lines)
        tail = f", same error: {report.vm.error}" if report.vm.error else ""
        out.append(f"  differential  OK: both backends printed the same {n} line(s){tail}")
    out += [f"  note: {n}" for n in report.notes]
    out += [f"  problem: {p}" for p in report.problems]
    return "\n".join(out)
