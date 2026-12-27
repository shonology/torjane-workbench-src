"""
risk.py - "Mark code to market": a factor model that predicts WHERE an
exploit is most likely to appear, and re-prices code when attacks evolve.

The idea comes from quantitative finance.  A bond does not change, but its
risk changes when interest rates move, so funds re-price it regularly.  In
the same way, code that nobody touches can become exploitable when a new
attack TECHNIQUE is published:

    Spectre (2018)     made ordinary bounds-checked array reads leak memory
    KyberSlash (2023)  made a division on secret data leak the secret key
    Log4Shell (2021)   turned a 2013 logging feature into remote code execution

The model (deliberately simple, so every number can be explained):

    exposure  e[f]   how strongly a function shows code pattern ("factor") f,
                     between 0 and 1.  Found by reading the typed AST.
    price     p[f]   how mature attacks on that pattern are ON A GIVEN DATE.
                     It is the sum of the weights of every technique in
                     TECHNIQUES published on or before that date (max 1).
    prior     P0  =  1 - product over f of (1 - BASE * e[f] * p[f])
                     "the chance at least one factor is exploitable".  BASE (0.5)
                     says one fully exposed, fully priced pattern is a coin flip,
                     not a certainty: most risky-looking code is not exploitable.
    evidence  LR     a likelihood ratio from RUNNING the program: an index that
                     touched the last element ("near miss") or an actual crash
                     in the function makes a real bug more likely.
    risk      P   =  odds(P0) * LR, turned back into a probability (Bayes' rule)

Because the price depends on the date, '--as-of 2017-12' shows the risk a
reviewer could have known then, and '--history' shows the score jump on the
day a technique is published.  That is how you BACKTEST the model: score old
code with only old knowledge, then check where exploits really appeared.

HONEST LIMITS (read before trusting a number):
  * The weights below are hand-set teaching values, NOT fitted to data.  The
    scores are a RANKING aid ("look here first"), not calibrated probabilities.
    Calibrating them needs a real backtest on project histories + CVE data.
  * The detectors are heuristics over Torjane code, so they miss bugs and flag
    some safe code.  A contract ('requires') that bounds the risky value lowers
    a factor's exposure, but does not make it zero.
  * The program is only run with the inputs written in it; untested inputs
    give no runtime evidence.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from . import ast_nodes as ast
from .analyzer import always_exits, names_in, stmt_exprs, walk_expr, walk_stmts
from .compiler import CompileResult
from .errors import MiniRuntimeError
from .vm import VM

# ------------------------------------------------------------------ factors
# id -> (short name, CWE, what it means)
FACTORS: Dict[str, tuple] = {
    "F1": ("caller-chosen length", "CWE-1284",
           "a loop indexes an array up to a length parameter that is not bounded"),
    "F2": ("computed index", "CWE-125/787",
           "an array index is computed with arithmetic on a parameter"),
    "F3": ("early-exit comparison", "CWE-208",
           "a loop compares array elements and returns at the first difference"),
    "F4": ("division on array data", "CWE-208",
           "dividing (/ or %) a value read from an array: its time can leak the value"),
    "F5": ("bounds check, then load", "CWE-1037",
           "'if i < n { a[i] }' with i from the caller: the Spectre v1 pattern"),
    "F6": ("decision read from a buffer", "CWE-1284",
           "the function returns a decision read from an array other code can write"),
}

# ------------------------------------------------------------------ techniques
# (date YYYY-MM, name, source, factors it makes cheaper to exploit, weight)
# The dates are when the technique became PUBLIC.  Weights are teaching
# values: how much each publication raised the "price" of the factors.
TECHNIQUES = [
    ("1996-08", "Timing attacks on implementations",
     "Kocher, CRYPTO 1996", ("F3", "F4"), 0.25),
    ("1996-11", "Stack smashing",
     "Aleph One, 'Smashing the Stack for Fun and Profit', Phrack 49", ("F1", "F2"), 0.55),
    ("2003-08", "Remote timing attacks",
     "Brumley & Boneh, USENIX Security 2003", ("F3", "F4"), 0.30),
    ("2005-08", "Non-control-data attacks",
     "Chen et al., USENIX Security 2005", ("F6", "F1"), 0.35),
    ("2014-04", "Heartbleed over-read",
     "CVE-2014-0160", ("F2", "F1"), 0.30),
    ("2018-01", "Spectre v1 (bounds check bypass)",
     "Kocher et al., CVE-2017-5753", ("F5",), 0.70),
    ("2023-12", "KyberSlash (secret-dependent division)",
     "Bernstein et al., KyberSlash", ("F4",), 0.40),
]

BASE = 0.5              # hazard of one fully exposed, fully priced factor
MITIGATED = 0.25        # exposure left when a 'requires' or guard bounds the value
NEAR_MISS_LR = 1.5      # an index reached the last element of its array
FAILURE_LR = 4.0        # the program actually failed inside this function
BLOCKED_LR = 1.5        # a contract stopped bad input here: attackers reach it, but it held


def price(factor: str, as_of: str) -> float:
    """How mature attacks on `factor` are on date `as_of` (YYYY-MM), 0..1."""
    total = sum(w for date, _n, _s, fs, w in TECHNIQUES if factor in fs and date <= as_of)
    return min(1.0, total)


# ------------------------------------------------------------------ results
@dataclass
class Exposure:
    factor: str
    amount: float           # 0..1
    line: int
    reason: str
    param: Optional[str] = None     # the parameter that drives it (for calls)
    mitigated: bool = False         # a contract or guard bounds that parameter


@dataclass
class RuntimeEvidence:
    index_ops: int = 0
    near_misses: int = 0     # index == length - 1
    closest: float = 0.0     # largest (index + 1) / length seen
    failure: Optional[str] = None
    blocked: bool = False    # the failure was a contract doing its job

@dataclass
class FunctionRisk:
    name: str
    line: int
    exposures: List[Exposure] = field(default_factory=list)
    runtime: RuntimeEvidence = field(default_factory=RuntimeEvidence)
    prior: float = 0.0
    likelihood_ratio: float = 1.0
    risk: float = 0.0


# ------------------------------------------------------------------ static scan
def _int_params(fn: ast.FunctionDecl) -> Set[str]:
    return {p.name for p in fn.params if p.type in ("int", "u8", "u32", "u64")}


def _array_params(fn: ast.FunctionDecl) -> Set[str]:
    return {p.name for p in fn.params if p.type.startswith("[")}


def _bounded_names(fn: ast.FunctionDecl) -> Set[str]:
    """Parameters that a contract or an early-exit guard puts a limit on."""
    names: Set[str] = set()
    for clause in fn.requires:
        names |= names_in(clause.condition)
    for top in fn.body.body:
        if isinstance(top, ast.IfStmt) and top.else_block is None and \
                always_exits(top.then_block):
            names |= names_in(top.condition)
    return names


def _indexes(s: ast.Stmt) -> List[ast.Expr]:
    """Every index expression used by one statement (reads and writes)."""
    found = [x.index for e in stmt_exprs(s) for x in walk_expr(e) if isinstance(x, ast.Index)]
    if isinstance(s, ast.IndexAssignStmt):
        found.append(s.index)
    return found


def scan_function(fn: ast.FunctionDecl) -> List[Exposure]:
    """Find the factor exposures of one function.  Each finding keeps its line
    and a reason in words, so the score can always be explained."""
    ints, arrays, bounded = _int_params(fn), _array_params(fn), _bounded_names(fn)
    out: List[Exposure] = []

    def amount(param_names: Set[str]) -> float:
        return MITIGATED if param_names and param_names <= bounded else 1.0

    def add(factor, amt, line, reason, param=None):
        out.append(Exposure(factor, amt, line, reason, param, amt == MITIGATED))

    stmts = list(walk_stmts(fn.body.body))
    for s in stmts:
        line = s.location.line
        # F1: while i < n with n a parameter, and the body indexes with i
        if isinstance(s, ast.WhileStmt):
            for e in walk_expr(s.condition):
                if isinstance(e, ast.Binary) and e.op in ("<", "<=") and \
                        isinstance(e.left, ast.Name) and isinstance(e.right, ast.Name) and \
                        e.right.ident in ints:
                    counter, bound = e.left.ident, e.right.ident
                    body = list(walk_stmts(s.body.body))
                    if any(counter in names_in(ix) for b in body for ix in _indexes(b)):
                        add("F1", amount({bound}), line,
                            f"loop runs to parameter '{bound}'"
                            + (" (bounded by a contract/guard)" if bound in bounded else ""),
                            bound)
            # F3: inside the loop, 'if a[..] != b[..] { return ...; }'
            for inner in walk_stmts(s.body.body):
                if isinstance(inner, ast.IfStmt) and isinstance(inner.condition, ast.Binary) \
                        and inner.condition.op in ("!=", "==") \
                        and isinstance(inner.condition.left, ast.Index) \
                        and isinstance(inner.condition.right, ast.Index) \
                        and always_exits(inner.then_block):
                    add("F3", 1.0, inner.location.line, "returns at the first differing element")
        # F2: an index computed with + - * using a parameter
        for ix in _indexes(s):
            if isinstance(ix, ast.Binary) and ix.op in ("+", "-", "*"):
                used = names_in(ix) & ints
                if used:
                    add("F2", amount(used), line,
                        f"index '{ast.expr_to_source(ix)}' uses parameter(s) "
                        f"{', '.join(sorted(used))}", sorted(used)[0])
        # F4: / or % whose operand reads an array element
        for e in stmt_exprs(s):
            for x in walk_expr(e):
                if isinstance(x, ast.Binary) and x.op in ("/", "%") and \
                        any(isinstance(y, ast.Index) for y in walk_expr(x)):
                    add("F4", 1.0, line, f"'{ast.expr_to_source(x)}' divides array data")
        # F5: if i < n { ... a[i] ... } with i a parameter
        if isinstance(s, ast.IfStmt) and isinstance(s.condition, ast.Binary) and \
                s.condition.op in ("<", "<=") and isinstance(s.condition.left, ast.Name) and \
                s.condition.left.ident in ints:
            i = s.condition.left.ident
            then = list(walk_stmts(s.then_block.body))
            if any(i in names_in(ix) for b in then for ix in _indexes(b)):
                add("F5", 1.0, line,
                    f"checks '{ast.expr_to_source(s.condition)}', then loads "
                    f"with '{i}' (speculation can skip the check)", i)
        # F6: return <expression reading an array parameter>
        if isinstance(s, ast.ReturnStmt) and s.value is not None and fn.return_type == "bool":
            reads = {x.array.ident for x in walk_expr(s.value)
                     if isinstance(x, ast.Index) and isinstance(x.array, ast.Name)}
            if reads & arrays:
                add("F6", 0.5, line, f"decision comes from buffer '{sorted(reads & arrays)[0]}'")
    # Keep the strongest exposure per factor (one function, one score each).
    best: Dict[str, Exposure] = {}
    for x in out:
        if x.factor not in best or x.amount > best[x.factor].amount:
            best[x.factor] = x
    return sorted(best.values(), key=lambda x: x.factor)


def scan_program(program: ast.Program) -> Dict[str, List[Exposure]]:
    """Scan every function, then follow calls one level: a function that
    passes its OWN unbounded parameter into a callee's risky length parameter
    inherits that risk.  (echo_vulnerable passes claimed_len straight into
    dump(count), so it is as risky as dump; echo_safe checks it first.)"""
    exposures = {fn.name: scan_function(fn) for fn in program.functions}
    params = {fn.name: [p.name for p in fn.params] for fn in program.functions}
    for fn in program.functions:
        ints, bounded = _int_params(fn), _bounded_names(fn)
        inherited: List[Exposure] = []
        for s in walk_stmts(fn.body.body):
            for e in stmt_exprs(s):
                for call in walk_expr(e):
                    if not isinstance(call, ast.Call) or call.callee not in exposures \
                            or call.callee == fn.name:
                        continue
                    for x in exposures[call.callee]:
                        if x.param is None or x.mitigated or x.factor not in ("F1", "F2"):
                            continue
                        pos = params[call.callee].index(x.param)
                        arg = call.args[pos] if pos < len(call.args) else None
                        if isinstance(arg, ast.Name) and arg.ident in ints:
                            mitigated = arg.ident in bounded
                            amt = MITIGATED if mitigated else 0.8
                            inherited.append(Exposure(
                                x.factor, amt, s.location.line,
                                f"passes '{arg.ident}' to {call.callee}({x.param}), "
                                f"which {x.reason}", arg.ident, mitigated))
        merged = {x.factor: x for x in exposures[fn.name]}
        for x in inherited:
            if x.factor not in merged or x.amount > merged[x.factor].amount:
                merged[x.factor] = x
        exposures[fn.name] = sorted(merged.values(), key=lambda x: x.factor)
    return exposures


# ------------------------------------------------------------------ runtime
class IndexProfiler:
    """Passed to the VM: records how close each function's indexes get to
    the end of their array.  It only reads numbers, never changes the run."""

    def __init__(self):
        self.by_function: Dict[str, RuntimeEvidence] = {}

    def record(self, function: str, index: int, length: int) -> None:
        ev = self.by_function.setdefault(function, RuntimeEvidence())
        ev.index_ops += 1
        if length > 0:
            ev.closest = max(ev.closest, (index + 1) / length)
            if index == length - 1:
                ev.near_misses += 1


def profile_run(result: CompileResult, max_steps: int = 5_000_000) -> IndexProfiler:
    """Run the program once with the profiler attached (output discarded)."""
    prof = IndexProfiler()
    vm = VM(result.program, write=lambda _s: None, max_steps=max_steps, profiler=prof)
    try:
        vm.run()
    except MiniRuntimeError as exc:
        where = vm.failed_in or "<main>"
        ev = prof.by_function.setdefault(where, RuntimeEvidence())
        ev.failure = str(exc)
        ev.blocked = "requires failed" in ev.failure or "assert failed" in ev.failure
    return prof


# ------------------------------------------------------------------ scoring
def _evidence(ev: Optional[RuntimeEvidence]) -> float:
    """Likelihood ratio from one run of the program."""
    lr = 1.0
    if ev is None:
        return lr
    if ev.near_misses:
        lr *= NEAR_MISS_LR
    if ev.failure:
        lr *= BLOCKED_LR if ev.blocked else FAILURE_LR
    return lr


def _score(prior: float, lr: float) -> float:
    """Posterior risk.  With no runtime evidence (lr == 1) it is the prior."""
    return prior if lr == 1.0 else _odds_update(prior, lr)


def _odds_update(p: float, lr: float) -> float:
    p = min(max(p, 0.01), 0.99)              # avoid 0 and 1, which never move
    odds = p / (1 - p) * lr
    # Clamp the answer too: a model this rough must never claim certainty.
    return min(max(odds / (1 + odds), 0.01), 0.99)


PROOF_LR = 4.0      # Z3 found real inputs that break a memory check: as strong as a crash


def _apply_proofs(exps: List[Exposure], verdict: Optional[str]) -> List[Exposure]:
    """Use a Z3 result as evidence about the memory factors F1/F2.

    proved          -> no input can index out of bounds: F1/F2 count as mitigated
    counterexample  -> real breaking inputs exist (the likelihood ratio rises)
    anything else   -> no change"""
    if verdict != "proved":
        return exps
    out = []
    for x in exps:
        # A caller's proof does not cover a callee that has no contract, so
        # exposure inherited through a call ("passes 'n' to ...") stays.
        if x.factor in ("F1", "F2") and not x.mitigated and not x.reason.startswith("passes "):
            x = Exposure(x.factor, min(x.amount, MITIGATED), x.line,
                         x.reason + " (Z3 proved it stays in bounds)", x.param, True)
        out.append(x)
    return out


def assess(result: CompileResult, as_of: str = "9999-12",
           run: bool = True, max_steps: int = 5_000_000,
           proofs: Optional[Dict[str, str]] = None) -> List[FunctionRisk]:
    """Score every function of a compiled program, highest risk first.
    `proofs` (optional) maps function name -> Z3 verdict from prover.py."""
    prof = profile_run(result, max_steps) if run else IndexProfiler()
    exposures = scan_program(result.ast)
    proofs = proofs or {}
    report: List[FunctionRisk] = []
    for fn in result.ast.functions:
        if fn.library:                      # `use` code: ranked through its callers
            continue
        verdict = proofs.get(fn.name)
        fr = FunctionRisk(fn.name, fn.location.line,
                          _apply_proofs(exposures[fn.name], verdict))
        survive = 1.0
        for x in fr.exposures:
            survive *= 1 - BASE * x.amount * price(x.factor, as_of)
        fr.prior = 1 - survive
        ev = prof.by_function.get(fn.name, RuntimeEvidence())
        fr.runtime = ev
        lr = _evidence(ev)
        if verdict == "counterexample" and any(x.factor in ("F1", "F2") for x in fr.exposures):
            lr *= PROOF_LR
        fr.likelihood_ratio = lr
        fr.risk = _score(fr.prior, lr)
        report.append(fr)
    report.sort(key=lambda r: (-r.risk, r.line))
    return report


def history(result: CompileResult, run: bool = True) -> List[tuple]:
    """Score the program at every technique date: (date, technique, {fn: risk}).
    The rows show WHEN each function was re-priced, even though its code never
    changed - the 'mark to market' view."""
    prof = profile_run(result) if run else None
    exposures = scan_program(result.ast)
    rows = []
    for date, name, _src, _fs, _w in [("-", "(before any technique)", "", (), 0)] \
            + sorted(TECHNIQUES):
        scores = {}
        for fn in result.ast.functions:
            if fn.library:
                continue
            exps = exposures[fn.name]
            survive = 1.0
            for x in exps:
                survive *= 1 - BASE * x.amount * price(x.factor, date)
            prior = 1 - survive
            lr = _evidence(prof.by_function.get(fn.name) if prof else None)
            scores[fn.name] = _score(prior, lr)
        rows.append((date, name, scores))
    return rows


# ------------------------------------------------------------------ report text
def format_report(report: List[FunctionRisk], as_of: str) -> str:
    known = [t for t in TECHNIQUES if t[0] <= as_of]
    lines = [f"Risk ranking (techniques known as of {as_of}: {len(known)} of {len(TECHNIQUES)})",
             "Scores rank where to look first; they are NOT calibrated probabilities.", ""]
    lines.append(f"  {'#':>2}  {'function':<18} {'risk':>5}  {'static':>6}  {'runtime':<22} factors")
    for n, r in enumerate(report, 1):
        ev = r.runtime
        if ev.failure and ev.blocked:
            rt = "attack blocked by contract"
        elif ev.failure:
            rt = "FAILED here"
        elif ev.near_misses:
            rt = f"{ev.near_misses} near-miss(es)"
        elif ev.index_ops:
            rt = f"closest {ev.closest:.0%} of bound"
        else:
            rt = "-"
        facts = ", ".join(f"{x.factor}" + ("(bounded)" if x.mitigated else "")
                          for x in r.exposures) or "-"
        lines.append(f"  {n:>2}  {r.name:<18} {r.risk:>5.0%}  {r.prior:>6.0%}  {rt:<22} {facts}")
    lines.append("")
    lines.append("Why (top 5):")
    for r in report[:5]:
        if not r.exposures and not r.runtime.failure:
            continue
        lines.append(f"  {r.name} (line {r.line})")
        for x in r.exposures:
            fname, cwe, _ = FACTORS[x.factor]
            lines.append(f"    {x.factor} {fname} [{cwe}] x{x.amount:.2f} "
                         f"price {price(x.factor, as_of):.2f}  line {x.line}: {x.reason}")
        if r.runtime.failure:
            weight = BLOCKED_LR if r.runtime.blocked else FAILURE_LR
            lines.append(f"    runtime: {r.runtime.failure}  (x{weight} evidence)")
        elif r.runtime.near_misses:
            lines.append(f"    runtime: index reached the last element "
                         f"{r.runtime.near_misses} time(s)  (x{NEAR_MISS_LR} evidence)")
    return "\n".join(lines)


def format_history(rows: List[tuple], top: int = 6) -> str:
    last = rows[-1][2]
    names = sorted(last, key=lambda n: -last[n])[:top]
    header = f"  {'date':<8} {'technique published':<40}" + "".join(f"{n[:12]:>13}" for n in names)
    lines = ["Mark-to-market: the same code, re-priced as attack techniques appear", "", header]
    prev: Dict[str, float] = {}
    for date, tech, scores in rows:
        cells = ""
        for n in names:
            jump = " ^" if prev and scores[n] - prev.get(n, 0) >= 0.10 else "  "
            cells += f"{scores[n]:>11.0%}{jump}"
        lines.append(f"  {date:<8} {tech[:40]:<40}{cells}")
        prev = scores
    lines.append("")
    lines.append("  ^ = re-priced by at least 10 points on that date, although the code did not change")
    return "\n".join(lines)
