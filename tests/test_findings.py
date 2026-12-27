"""Tests for the shared finding format (findings.py) and the timing test (timing.py)."""

import os
import unittest

from minicomp import findings, timing
from minicomp.compiler import compile_source
from tests.helpers import EXAMPLES, example

try:
    import z3  # noqa: F401
    HAVE_Z3 = True
except ImportError:
    HAVE_Z3 = False


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.result = compile_source(example("kyberslash_lab.tj"))
        self.assertTrue(self.result.ok)

    def test_early_exit_compare_leaks(self):
        r = timing.test_function(self.result, "equal_leaky", samples=400, seed=1)
        self.assertTrue(r.leak)
        self.assertGreater(abs(r.t), timing.LEAK_THRESHOLD)

    def test_constant_time_compare_does_not_leak(self):
        r = timing.test_function(self.result, "equal_fixed", samples=400, seed=1)
        self.assertFalse(r.leak)

    def test_out_of_range_secret_reports_a_note(self):
        r = timing.test_function(self.result, "lookup_leaky", samples=100, seed=1)
        self.assertIn("could not measure", r.note)
        self.assertFalse(r.leak)

    def test_function_without_secret(self):
        src = "fn f(x: int) -> int { return x; }\nprint(f(1));\n"
        r = timing.test_function(compile_source(src), "f", samples=20, seed=1)
        self.assertIn("no 'secret' parameter", r.note)

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            timing.test_function(self.result, "nope")
        with self.assertRaises(ValueError):
            timing.test_function(self.result, "equal_leaky", samples=1)

    def test_welch_t(self):
        self.assertEqual(timing.welch_t([5, 5, 5], [5, 5, 5]), 0.0)
        self.assertGreater(abs(timing.welch_t([1, 2, 1, 2], [9, 10, 9, 10])), 4.5)


class FindingsTests(unittest.TestCase):
    def test_language_of(self):
        self.assertEqual(findings.language_of("a.c"), "c")
        self.assertEqual(findings.language_of("a.TJ"), "torjane")

    def test_compile_error_is_a_finding(self):
        a = findings.analyze_source("x.tj", "let x = ;\n")
        self.assertTrue(any(f.severity == "error" for f in a.findings))

    def test_source_and_timing_evidence_merge(self):
        a = findings.analyze_source("k.tj", example("kyberslash_lab.tj"), timing=True)
        sec014 = [f for f in a.findings if f.rule == "SEC014"]
        self.assertEqual(len(sec014), 1)
        self.assertEqual(sec014[0].evidence, ["source", "timing"])
        self.assertEqual(sec014[0].function, "equal_leaky")
        self.assertFalse(any(f.rule == "TIMING" for f in a.findings))   # merged, not doubled

    @unittest.skipUnless(HAVE_Z3, "z3-solver not installed")
    def test_proof_evidence_merges_into_source_finding(self):
        a = findings.analyze_source("k.tj", example("kyberslash_lab.tj"), prove=True)
        sec015 = next(f for f in a.findings if f.rule == "SEC015")
        self.assertIn("proof", sec015.evidence)
        self.assertTrue(any("x = -1" in d for d in sec015.details))

    def test_json_export(self):
        import json
        a = findings.analyze_source("s.tj", example("security_issues.tj"))
        data = json.loads(a.to_json())
        self.assertEqual(data["language"], "torjane")
        self.assertTrue(all("rule" in f and "evidence" in f for f in data["findings"]))

    def test_c_file_uses_editor_text_not_disk(self):
        try:
            from minicomp import c_analyzer
            if not c_analyzer.available():
                raise ImportError
        except ImportError:
            self.skipTest("libclang not installed")
        path = os.path.join(EXAMPLES, "c", "vuln_lab.c")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        on_disk = findings.analyze_source(path, text)
        edited = findings.analyze_source(path, text + "\nvoid extra(char *s) { char b[4]; "
                                         "strcpy(b, s); }\n")
        self.assertEqual(len(edited.findings), len(on_disk.findings) + 1)


if __name__ == "__main__":
    unittest.main()
