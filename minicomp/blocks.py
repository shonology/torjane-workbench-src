"""
blocks.py - run the 'test' and 'experiment' blocks of a Torjane 2 program.

    python -m minicomp test       lab.tj     # every test block: PASS / FAIL
    python -m minicomp experiment lab.tj     # every experiment: output + a chart

How it works
------------
The parser (pseudo.py) turns each block into a hidden function named
'_test.N' or '_experiment.N' and lists it in program.blocks.  'run' never
calls them.  Here each one is called on its own, in a fresh VM with its own
step limit, so one failing or endless block cannot hide the others.

  * A test PASSES when it finishes; an 'expect' (or 'assert') that is false,
    or any runtime error (index out of range, overflow, ...) makes it FAIL.
  * An experiment's 'plot "series", x, y' lines are printed as tagged lines
    (PLOT_TAG); they are collected here into points for a chart instead of
    being shown as text.

Security: values in plot lines come from the program, so they are parsed
strictly (numbers only, bounded count) and never evaluated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .codegen import CALL, HALT, CodeObject, CompiledProgram
from .compiler import CompileResult
from .errors import MiniRuntimeError
from .pseudo import PLOT_TAG
from .vm import VM

STEPS_PER_BLOCK = 5_000_000       # each block gets its own VM instruction budget
STEPS_PER_EXPERIMENT = 50_000_000  # experiments measure many runs: a bigger budget
MAX_OUTPUT_LINES = 2_000          # per block, so a chatty loop cannot flood memory
MAX_POINTS = 10_000               # per experiment


@dataclass
class BlockResult:
    kind: str                     # "test" or "experiment"
    title: str
    line: int
    ok: bool
    message: str = ""             # why it failed
    output: List[str] = field(default_factory=list)
    points: Dict[str, List[Tuple[int, int]]] = field(default_factory=dict)
    steps: int = 0


def run_blocks(result: CompileResult, kind: str,
               max_steps: Optional[int] = None) -> List[BlockResult]:
    """Run every block of one kind ("test" or "experiment"), in source order."""
    if max_steps is None:
        max_steps = STEPS_PER_EXPERIMENT if kind == "experiment" else STEPS_PER_BLOCK
    program = result.program
    names = [f.name for f in program.functions]
    out: List[BlockResult] = []
    for block_kind, fn_name, title, line in result.ast.blocks:
        if block_kind != kind:
            continue
        res = BlockResult(kind, title, line, ok=True)

        def write(text: str, res=res):
            if text.startswith(PLOT_TAG):
                _add_point(res, text[len(PLOT_TAG):])
            elif len(res.output) < MAX_OUTPUT_LINES:
                res.output.append(text)

        code = [(CALL, names.index(fn_name), 0), (HALT, None, 0)]
        vm = VM(CompiledProgram(CodeObject("<block>", 0, code=code, constants=[]),
                                program.functions), write=write, max_steps=max_steps)
        try:
            vm.run()
        except MiniRuntimeError as exc:
            res.ok = False
            loc = exc.diagnostic.location
            res.message = f"line {loc.line}: {exc}" if loc else str(exc)
        res.steps = getattr(vm, "steps", 0)
        out.append(res)
    return out


def _add_point(res: BlockResult, text: str) -> None:
    parts = text.split("\t")
    if len(parts) != 3:
        return
    series, xs, ys = parts
    try:
        x, y = int(xs), int(ys)
    except ValueError:            # plot of a bool or a string: not a number, skip it
        return
    total = sum(len(v) for v in res.points.values())
    if total < MAX_POINTS:
        res.points.setdefault(series[:40], []).append((x, y))


# ------------------------------------------------------------------ text output
def format_tests(results: List[BlockResult]) -> str:
    if not results:
        return "no test blocks in this file (write: test \"name\" and an indented body)"
    lines = []
    for r in results:
        mark = "PASS" if r.ok else "FAIL"
        lines.append(f"  {mark}  line {r.line:<4} {r.title}")
        if not r.ok:
            lines.append(f"        {r.message}")
    passed = sum(r.ok for r in results)
    lines.append(f"\n{passed} of {len(results)} test(s) passed.")
    return "\n".join(lines)


def format_experiments(results: List[BlockResult], width: int = 60, height: int = 14) -> str:
    if not results:
        return "no experiment blocks in this file"
    parts = []
    for r in results:
        parts.append(f"== experiment (line {r.line}): {r.title}")
        parts += [f"   {line}" for line in r.output]
        if not r.ok:
            parts.append(f"   stopped: {r.message}")
        if r.points:
            parts.append(ascii_chart(r.points, width, height))
        parts.append("")
    return "\n".join(parts).rstrip()


def ascii_chart(points: Dict[str, List[Tuple[int, int]]], width: int = 60,
                height: int = 14) -> str:
    """A small scatter chart in plain text; one letter per series."""
    allp = [p for pts in points.values() for p in pts]
    x0, x1 = min(p[0] for p in allp), max(p[0] for p in allp)
    y0, y1 = min(p[1] for p in allp), max(p[1] for p in allp)
    grid = [[" "] * width for _ in range(height)]
    marks = "*o+x#@%&"
    legend = []
    for n, (series, pts) in enumerate(points.items()):
        m = marks[n % len(marks)]
        legend.append(f"{m} {series} ({len(pts)} points)")
        for x, y in pts:
            col = 0 if x1 == x0 else round((x - x0) * (width - 1) / (x1 - x0))
            row = 0 if y1 == y0 else round((y - y0) * (height - 1) / (y1 - y0))
            grid[height - 1 - row][col] = m
    label_w = max(len(str(y0)), len(str(y1)))
    rows = []
    for i, row in enumerate(grid):
        label = str(y1) if i == 0 else str(y0) if i == height - 1 else ""
        rows.append(f"   {label:>{label_w}} |" + "".join(row))
    rows.append("   " + " " * label_w + " +" + "-" * width)
    rows.append("   " + " " * label_w + f"  {x0}" + str(x1).rjust(width - len(str(x0))))
    rows.append("   " + "   ".join(legend))
    return "\n".join(rows)


def block_counts(result: Optional[CompileResult]) -> Tuple[int, int]:
    """(number of tests, number of experiments) in a compiled program."""
    if result is None or result.ast is None:
        return 0, 0
    kinds = [b[0] for b in result.ast.blocks]
    return kinds.count("test"), kinds.count("experiment")
