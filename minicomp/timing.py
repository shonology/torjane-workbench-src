"""
timing.py - a dudect-style timing test for Torjane functions.

The static checker (consttime.py) says where a leak COULD be.  This module
MEASURES one, the way the dudect tool and hardware TVLA do:

  1. Pick two classes of inputs for the function's 'secret' parameters:
       fixed  - the same carefully chosen secret every time
       random - a fresh random secret every time
     The public parameters get the same random values in both classes.
  2. Run the function many times, mixing the classes randomly, and record
     the "time" of each run.
  3. Compare the two groups with Welch's t-test.  If |t| > 4.5, the time
     depends on the secret: a leak (4.5 is the threshold dudect and TVLA use).

What "time" means here
----------------------
We count VM instructions, which is exact and repeatable (no noise from the
operating system).  That catches CONTROL-FLOW leaks: branches, early exits
and loops whose length depends on a secret.  It does NOT see leaks inside a
single instruction, like a slow division (KyberSlash) or a cache miss on a
secret index: those cost one VM instruction either way.  The static rules
SEC015/SEC016 cover them, and real hardware timing (native code + rdtsc, or
a ChipWhisperer power trace) is the next step for those.

How the fixed class is chosen
-----------------------------
A secret that never matches anything tells you little: an early-exit compare
exits at the first byte for most random secrets.  So, like dudect's examples,
the fixed secret is a copy of a public argument of the same type when there
is one (secret == guess: the slowest path), otherwise all zeros.
"""

from __future__ import annotations

import copy
import math
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import ast_nodes as ast
from .codegen import CALL, CONST, HALT, CodeObject, CompiledProgram
from .compiler import CompileResult
from .errors import MiniRuntimeError
from .mtypes import UNSIGNED_BITS, array_info, mod_modulus
from .vm import VM

LEAK_THRESHOLD = 4.5
DEFAULT_SAMPLES = 2000
MAX_SAMPLES = 100_000
STEPS_PER_CALL = 1_000_000           # one measured call may not run longer than this


@dataclass
class TimingResult:
    function: str
    samples: Dict[str, List[int]] = field(default_factory=lambda: {"fixed": [], "random": []})
    t: float = 0.0
    skipped: int = 0                 # runs that stopped with a runtime error (e.g. a 'requires')
    note: str = ""

    @property
    def leak(self) -> bool:
        return abs(self.t) > LEAK_THRESHOLD

    def summary(self) -> str:
        f, r = self.samples["fixed"], self.samples["random"]
        if self.note:
            return f"{self.function}: {self.note}"
        verdict = "LEAK: time depends on the secret" if self.leak else "no leak found"
        return (f"{self.function}: t = {self.t:.1f} ({verdict}; threshold {LEAK_THRESHOLD})\n"
                f"    fixed  secret: mean {_mean(f):.1f} instructions over {len(f)} runs\n"
                f"    random secret: mean {_mean(r):.1f} instructions over {len(r)} runs"
                + (f"\n    {self.skipped} runs skipped (runtime error, e.g. a requires)"
                   if self.skipped else ""))


# ------------------------------------------------------------------ statistics
def _mean(xs: List[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def _var(xs: List[float]) -> float:
    if len(xs) < 2:
        return 0.0
    m = _mean(xs)
    return sum((x - m) ** 2 for x in xs) / (len(xs) - 1)


def welch_t(a: List[float], b: List[float]) -> float:
    """Welch's t statistic: how many 'standard errors' apart the two means are.
    Instruction counts have no noise, so equal groups give exactly 0 and a
    difference with zero variance gives infinity (a certain leak)."""
    if len(a) < 2 or len(b) < 2:
        return 0.0
    diff = _mean(a) - _mean(b)
    se = math.sqrt(_var(a) / len(a) + _var(b) / len(b))
    if se == 0:
        return 0.0 if diff == 0 else math.copysign(math.inf, diff)
    return diff / se


# ------------------------------------------------------------------ running one call
def call_steps(program: CompiledProgram, name: str, args: List[object],
               max_steps: int = STEPS_PER_CALL) -> int:
    """Run one function with the given arguments; return how many VM
    instructions it took.  Raises MiniRuntimeError like a normal run."""
    names = [f.name for f in program.functions]
    index = names.index(name)
    consts = [copy.deepcopy(a) for a in args]      # arrays are mutable: fresh copies
    code = [(CONST, i, 0) for i in range(len(args))]
    code += [(CALL, index, 0), (HALT, None, 0)]
    main = CodeObject("<timing>", 0, code=code, constants=consts)
    vm = VM(CompiledProgram(main, program.functions), write=lambda _s: None,
            max_steps=max_steps)
    vm.run()
    return vm.steps


def call_function(program: CompiledProgram, name: str, args: List[object],
                  max_steps: int = STEPS_PER_CALL):
    """Run one function; return (its return value, the arguments afterwards).
    Arrays are passed by reference, so the arguments show what it wrote."""
    names = [f.name for f in program.functions]
    consts = [copy.deepcopy(a) for a in args]
    code = [(CONST, i, 0) for i in range(len(args))]
    code += [(CALL, names.index(name), 0), (HALT, None, 0)]
    vm = VM(CompiledProgram(CodeObject("<call>", 0, code=code, constants=consts),
                            program.functions), write=lambda _s: None, max_steps=max_steps)
    vm.run()
    return vm.last_value, consts


def random_args(fn: ast.FunctionDecl, rng: random.Random, small: bool = False) -> List[object]:
    """Random arguments for fn.  small=True keeps numbers in 0..4095, where
    most interesting behaviour (indexes, moduli like 3329) happens."""
    types = [getattr(p, "orig_type", p.type) for p in fn.params]   # 'mod q' before lowering
    if small:
        return [_small_value(t, rng) for t in types]
    return [_random_value(t, rng) for t in types]


def _small_value(t: str, rng: random.Random):
    q = mod_modulus(t)
    if q is not None:
        return rng.randrange(min(q, 4096))
    if t == "bool":
        return rng.random() < 0.5
    if t == "int" or t in UNSIGNED_BITS:
        return rng.randint(0, 4095) if t != "u8" else rng.randint(0, 255)
    info = array_info(t)
    if info:
        return [_small_value(info[0], rng) for _ in range(info[1])]
    raise ValueError(f"cannot make values of type {t}")


def _random_value(t: str, rng: random.Random):
    q = mod_modulus(t)
    if q is not None:
        return rng.randrange(q)
    if t == "bool":
        return rng.random() < 0.5
    if t == "int":
        return rng.randint(-1000, 1000)            # small: keeps loops and contracts sane
    if t in UNSIGNED_BITS:
        return rng.getrandbits(UNSIGNED_BITS[t])
    info = array_info(t)
    if info:
        return [_random_value(info[0], rng) for _ in range(info[1])]
    raise ValueError(f"cannot make random values of type {t}")


def _zero(t: str):
    info = array_info(t)
    if info:
        return [_zero(info[0]) for _ in range(info[1])]
    return False if t == "bool" else 0


def test_function(result: CompileResult, name: str, samples: int = DEFAULT_SAMPLES,
                  seed: Optional[int] = None) -> TimingResult:
    """Run the fixed-vs-random test on one function."""
    fns = {f.name: f for f in result.ast.functions}
    if name not in fns:
        raise ValueError(f"no function named '{name}'")
    if not 10 <= samples <= MAX_SAMPLES:
        raise ValueError(f"samples must be between 10 and {MAX_SAMPLES}")
    fn: ast.FunctionDecl = fns[name]
    out = TimingResult(name)
    secrets = [p for p in fn.params if p.secret]
    if not secrets:
        out.note = "no 'secret' parameter to test (mark one: fn f(secret key: ...))"
        return out
    if any(p.type == "string" for p in fn.params):
        out.note = "string parameters are not supported by the timing test"
        return out
    rng = random.Random(seed)
    # The fixed secret: a copy of a public argument of the same type, else zeros.
    publics = [p for p in fn.params if not p.secret]
    for _ in range(samples):
        args = {p.name: _random_value(p.type, rng) for p in fn.params}
        cls = "fixed" if rng.random() < 0.5 else "random"
        if cls == "fixed":
            for s in secrets:
                twin = next((p for p in publics if p.type == s.type), None)
                args[s.name] = copy.deepcopy(args[twin.name]) if twin else _zero(s.type)
        try:
            steps = call_steps(result.program, name, [args[p.name] for p in fn.params])
        except MiniRuntimeError:
            out.skipped += 1
            continue
        out.samples[cls].append(steps)
    out.t = welch_t(out.samples["fixed"], out.samples["random"])
    empty = [c for c in ("fixed", "random") if not out.samples[c]]
    if empty:
        # Welch's test needs measurements in BOTH classes.
        out.note = (f"could not measure: every {' and '.join(empty)}-secret run stopped "
                    f"with a runtime error ({out.skipped} skipped; random inputs out of "
                    "range, e.g. an index)")
    return out


def test_program(result: CompileResult, samples: int = DEFAULT_SAMPLES,
                 seed: Optional[int] = None) -> List[TimingResult]:
    """Test every function that has a 'secret' parameter."""
    return [test_function(result, f.name, samples, seed) for f in result.ast.functions
            if any(p.secret for p in f.params) and not f.library]   # not `use` code
