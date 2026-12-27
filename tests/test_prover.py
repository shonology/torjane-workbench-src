"""Tests for the Z3 prover (minicomp/prover.py).  Skipped without z3-solver.

Run with:  python -m pytest -q tests/test_prover.py
"""

import contextlib
import io
import unittest

from minicomp import prover
from minicomp.cli import main
from minicomp.compiler import compile_source
from minicomp.vm import VM
from minicomp.errors import MiniRuntimeError
from tests.helpers import example

HAVE_Z3 = prover.available()


def verdicts(source: str, **kw) -> dict:
    result = compile_source(source, optimize=False, analyze=False)
    assert result.ok, [d.message for d in result.diagnostics]
    return {p.name: p.verdict for p in prover.prove_program(result.ast, **kw)}


def proof(source: str, name: str):
    result = compile_source(source, optimize=False, analyze=False)
    return next(p for p in prover.prove_program(result.ast) if p.name == name)


@unittest.skipUnless(HAVE_Z3, "z3-solver not installed")
class ProverTests(unittest.TestCase):
    def test_lab_verdicts(self):
        v = verdicts(example("prove_lab.tj"))
        for name in ("get", "copy", "average", "caller"):
            self.assertEqual(v[name], "counterexample", name)
        for name in ("get_safe", "copy_safe", "average_safe", "caller_safe"):
            self.assertEqual(v[name], "proved", name)

    def test_counterexample_is_real(self):
        # Z3 says n = 17 breaks copy(); running copy(…, 17) must really fail.
        fp = proof(example("prove_lab.tj"), "copy")
        n = next(o for o in fp.obligations if o.status == "counterexample").counterexample["n"]
        src = example("prove_lab.tj") + f"\ncopy(dst, src, {n});\n"
        result = compile_source(src)
        with self.assertRaises(MiniRuntimeError):
            VM(result.program, write=lambda s: None).run()

    def test_requires_is_assumed(self):
        src = "fn f(a: [int; 4], i: int) -> int requires i >= 0 and i < 4 { return a[i]; }"
        self.assertEqual(verdicts(src)["f"], "proved")

    def test_division_by_zero(self):
        self.assertEqual(verdicts("fn f(a: int, b: int) -> int { return a % b; }")["f"],
                         "counterexample")
        self.assertEqual(verdicts("fn f(a: int, b: int) -> int requires b > 0 and a >= 0 "
                                  "{ return a % b; }")["f"], "proved")

    def test_unsigned_wraps_without_error(self):
        # u32 arithmetic wraps by design, so there is nothing to break.
        self.assertEqual(verdicts("fn f(x: u32) -> u32 { return x * 3 + 7; }")["f"], "proved")

    def test_shift_amount(self):
        self.assertEqual(verdicts("fn f(x: u32, n: u32) -> u32 { return x << n; }")["f"],
                         "counterexample")
        self.assertEqual(verdicts("fn f(x: u32, n: u32) -> u32 requires n < 32 "
                                  "{ return x << n; }")["f"], "proved")

    def test_long_loop_is_bounded(self):
        src = "fn f(n: int) -> int requires n >= 0 { let i = 0; while i < n { i = i + 1; } return i; }"
        self.assertEqual(verdicts(src, unroll=5)["f"], "bounded")

    def test_sha256_is_proved(self):
        v = verdicts(example("sha256.tj"))
        self.assertTrue(all(x == "proved" for x in v.values()), v)

    def test_bad_arguments(self):
        with self.assertRaises(prover.ProverError):
            verdicts("fn f() {}", unroll=-1)
        with self.assertRaises(prover.ProverError):
            verdicts("fn f() {}", only="nope")

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["prove", "examples/prove_lab.tj"])
        self.assertEqual(code, 2)
        self.assertIn("n = 17", out.getvalue())

    def test_risk_uses_proofs(self):
        from minicomp import risk
        src = example("prove_lab.tj")
        result = compile_source(src)
        plain = {r.name: r.risk for r in risk.assess(result)}
        proofs = verdicts(src)
        proved = {r.name: r.risk for r in risk.assess(result, proofs=proofs)}
        self.assertGreater(proved["copy"], plain["copy"])        # counterexample raises it
        self.assertLessEqual(proved["copy_safe"], plain["copy_safe"])


if __name__ == "__main__":
    unittest.main()
