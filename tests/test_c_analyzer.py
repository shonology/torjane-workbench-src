"""Tests for the real-C security checks (minicomp/c_analyzer.py).

They are skipped when libclang is not installed (pip install libclang).
Run with:  python -m pytest -q tests/test_c_analyzer.py
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

from minicomp import c_analyzer as ca
from minicomp.cli import main

HAVE_LIBCLANG = ca.available()
LAB = os.path.join(os.path.dirname(__file__), "..", "examples", "c", "vuln_lab.c")


def rules_for(code: str) -> list:
    """Analyze a C snippet; return the sorted rule ids that fired."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "t.c")
        with open(path, "w", encoding="utf-8") as f:
            f.write("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                    "#include <assert.h>\n" + code)
        return sorted(f.rule for f in ca.analyze_c_file(path).findings)


@unittest.skipUnless(HAVE_LIBCLANG, "libclang not installed")
class LabTests(unittest.TestCase):
    def setUp(self):
        self.report = ca.analyze_c_file(LAB)

    def test_every_rule_fires_on_the_lab(self):
        fired = {f.rule for f in self.report.findings}
        self.assertEqual(fired, {"C001", "C002", "C003", "C004", "C005", "C006"})

    def test_only_vulnerable_functions_are_flagged(self):
        for f in self.report.findings:
            self.assertTrue(f.function.startswith("vulnerable_"), f)

    def test_every_vulnerable_function_is_flagged(self):
        flagged = {f.function for f in self.report.findings}
        vulnerable = {n for n in self.report.functions if n.startswith("vulnerable_")}
        self.assertEqual(flagged, vulnerable)

    def test_json_round_trip(self):
        data = json.loads(self.report.to_json())
        self.assertEqual(len(data["findings"]), len(self.report.findings))


@unittest.skipUnless(HAVE_LIBCLANG, "libclang not installed")
class RuleTests(unittest.TestCase):
    LOOP = "void f(char *d, int n) { %s for (int i = 0; i < n; i++) d[i] = 0; }"

    def test_unchecked_length_fires(self):
        self.assertEqual(rules_for(self.LOOP % ""), ["C003"])

    def test_if_check_silences_it(self):
        self.assertEqual(rules_for(self.LOOP % "if (n > 16) return;"), [])

    def test_assert_counts_as_a_check(self):
        self.assertEqual(rules_for(self.LOOP % "assert(n <= 16);"), [])

    def test_check_after_the_loop_does_not_count(self):
        code = "void f(char *d, int n) { for (int i = 0; i < n; i++) d[i] = 0; if (n > 16) return; }"
        self.assertEqual(rules_for(code), ["C003"])

    def test_argc_is_not_a_caller_chosen_length(self):
        code = "int main(int argc, char **argv) { for (int i = 0; i < argc; i++) puts(argv[i]); return 0; }"
        self.assertEqual(rules_for(code), [])

    def test_scanf_width(self):
        self.assertEqual(rules_for('void f(void){ char b[16]; scanf("%s", b); }'), ["C001"])
        self.assertEqual(rules_for('void f(void){ char b[16]; scanf("%15s", b); }'), [])

    def test_gets_is_always_flagged(self):
        # gets() was removed in C11, so declare it ourselves like old code did.
        self.assertEqual(rules_for("char *gets(char *); void f(void){ char b[8]; gets(b); }"),
                         ["C001"])

    def test_literal_format_is_fine(self):
        self.assertEqual(rules_for('void f(const char *s){ printf("%s", s); }'), [])
        self.assertEqual(rules_for('void f(const char *s){ fprintf(stderr, s); }'), ["C002"])

    def test_constant_malloc_is_fine(self):
        self.assertEqual(rules_for("void *f(void){ return malloc(16 * 4); }"), [])
        self.assertEqual(rules_for("void *f(size_t n){ return malloc(n * 8); }"), ["C005"])

    def test_timing_only_for_secret_names(self):
        self.assertEqual(rules_for("int f(const char *a, const char *b){ return strcmp(a, b); }"), [])
        self.assertEqual(rules_for("int f(const char *mac, const char *b){ return memcmp(mac, b, 16); }"),
                         ["C004"])

    def test_literal_command_is_fine(self):
        self.assertEqual(rules_for('void f(void){ system("ls"); }'), [])


@unittest.skipUnless(HAVE_LIBCLANG, "libclang not installed")
class SafetyTests(unittest.TestCase):
    def test_bad_define_rejected(self):
        with self.assertRaises(ca.CAnalyzerError):
            ca.analyze_c_file(LAB, defines=["X;rm -rf /"])

    def test_too_large_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "big.c")
            with open(path, "w") as f:
                f.write("/*" + "x" * (ca.MAX_C_BYTES + 1) + "*/")
            with self.assertRaises(ca.CAnalyzerError):
                ca.analyze_c_file(path)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(argv))
        return code, out.getvalue()

    def test_cli_exit_codes(self):
        code, out = self.run_cli("check-c", LAB)
        self.assertEqual(code, 2)                    # findings
        self.assertIn("C004", out)
        self.assertEqual(self.run_cli("check-c", "no_such_file.c")[0], 3)


if __name__ == "__main__":
    unittest.main()
