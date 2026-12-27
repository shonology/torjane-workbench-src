"""Tests for the 'mark code to market' risk predictor (minicomp/risk.py).

Run with:  python -m pytest -q tests/test_risk.py

What we check:
  * technique prices respect their public dates (no look-ahead),
  * the same unchanged code is RE-PRICED when a new technique appears,
  * the vulnerable version of a function ranks above the safe one,
  * runtime evidence moves the score the right way,
  * the profiler never changes what the program prints,
  * the CLI rejects bad --as-of dates.
"""

import contextlib
import io
import unittest

from minicomp import risk
from minicomp.cli import main
from minicomp.compiler import compile_source
from tests.helpers import example, run_source


def scores(source: str, as_of: str = "9999-12", run: bool = True) -> dict:
    """Compile `source` and return {function name: risk} at date `as_of`."""
    result = compile_source(source)
    assert result.ok, [d.message for d in result.diagnostics]
    return {r.name: r.risk for r in risk.assess(result, as_of, run=run)}


class PriceTests(unittest.TestCase):
    def test_no_technique_before_it_was_published(self):
        # Spectre v1 (F5) was disclosed in 2018-01: nothing earlier may use it.
        self.assertEqual(risk.price("F5", "2017-12"), 0.0)
        self.assertGreater(risk.price("F5", "2018-01"), 0.0)

    def test_prices_only_grow_and_stay_bounded(self):
        for factor in ("F1", "F2", "F3", "F4", "F5", "F6"):
            before = 0.0
            for date, *_rest in sorted(risk.TECHNIQUES):
                now = risk.price(factor, date)
                self.assertGreaterEqual(now, before)
                self.assertLessEqual(now, 1.0)
                before = now


class RepricingTests(unittest.TestCase):
    SRC = example("repricing_lab.tj")

    def test_spectre_pattern_repriced_in_2018(self):
        self.assertEqual(scores(self.SRC, "2017-12")["lookup"], 0.0)
        self.assertGreater(scores(self.SRC, "2018-01")["lookup"], 0.2)

    def test_kyberslash_pattern_jumps_in_2023(self):
        before = scores(self.SRC, "2023-11")["compress"]
        after = scores(self.SRC, "2023-12")["compress"]
        self.assertGreater(after - before, 0.10)

    def test_control_function_stays_low(self):
        for date in ("1990-01", "2018-01", "9999-12"):
            self.assertLess(scores(self.SRC, date)["checksum"], 0.05)

    def test_history_rows_start_before_any_technique(self):
        result = compile_source(self.SRC)
        rows = risk.history(result)
        self.assertEqual(rows[0][0], "-")
        self.assertEqual(len(rows), len(risk.TECHNIQUES) + 1)
        text = risk.format_history(rows)
        self.assertIn("Spectre", text)


class RankingTests(unittest.TestCase):
    def test_vulnerable_ranks_above_safe(self):
        s = scores(example("overflow_lab.tj"))
        self.assertGreater(s["echo_vulnerable"], s["echo_safe"])
        self.assertGreater(s["vulnerable_copy"], s["safe_copy"])

    def test_contracts_lower_the_score(self):
        # The same copy loop, once without and once with 'requires'.
        open_src = """
fn fill(buf: [u8; 4], n: int) {
    let i = 0;
    while i < n { buf[i] = 1 as u8; i = i + 1; }
}
let b = [0 as u8; 4];
fill(b, 2);
"""
        guarded = open_src.replace("n: int) {", "n: int)\n    requires n >= 0 and n <= 4\n{")
        self.assertLess(scores(guarded)["fill"], scores(open_src)["fill"])

    def test_empty_program_has_empty_report(self):
        self.assertEqual(scores('print("hi");'), {})


class EvidenceTests(unittest.TestCase):
    def test_no_evidence_keeps_the_prior(self):
        self.assertEqual(risk._score(0.3, 1.0), 0.3)

    def test_failure_counts_more_than_a_blocked_attack(self):
        failed = risk._evidence(risk.RuntimeEvidence(failure="index out of range"))
        blocked = risk._evidence(risk.RuntimeEvidence(failure="requires failed", blocked=True))
        self.assertGreater(failed, blocked)
        self.assertGreater(blocked, 1.0)

    def test_posterior_is_clamped(self):
        self.assertLessEqual(risk._odds_update(0.99, 1000.0), 0.99)
        self.assertGreaterEqual(risk._odds_update(0.01, 0.001), 0.01)


class ProfilerTests(unittest.TestCase):
    def test_profiler_does_not_change_output(self):
        src = example("repricing_lab.tj")
        plain = run_source(src)
        prof = risk.IndexProfiler()
        self.assertEqual(run_source(src, profiler=prof), plain)
        self.assertTrue(prof.by_function)     # it did record index operations


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:       # argparse exits on bad input
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_bad_month_is_rejected(self):
        for bad in ("2018-13", "18-01", "2018-1", "2018-01; rm -rf /"):
            code, _out, _err = self.run_cli("risk", "examples/repricing_lab.tj", "--as-of", bad)
            self.assertNotEqual(code, 0, bad)

    def test_risk_command_prints_report(self):
        code, out, _err = self.run_cli("risk", "examples/repricing_lab.tj", "--as-of", "2018-01")
        self.assertEqual(code, 0)
        self.assertIn("lookup", out)


if __name__ == "__main__":
    unittest.main()
