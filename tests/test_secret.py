"""Tests for the 'secret' constant-time checker (SEC014-SEC016, C007-C009).

Run with:  python -m pytest -q tests/test_secret.py
"""

import os
import unittest

from minicomp import c_analyzer as ca
from minicomp.compiler import compile_source
from tests.helpers import example, run_source


def warnings(source: str) -> list:
    """Compile; return (rule, line) for every SEC014-016 warning."""
    result = compile_source(source)
    assert result.ok, [d.message for d in result.diagnostics if d.severity == "error"]
    out = []
    for d in result.diagnostics:
        for rule in ("SEC014", "SEC015", "SEC016"):
            if d.phase == "security" and d.message.startswith(f"[{rule}"):
                out.append((rule, d.location.line))
    return out


def rules(source: str) -> list:
    return sorted(r for r, _line in warnings(source))


class LanguageTests(unittest.TestCase):
    def test_secret_is_a_contextual_keyword(self):
        # Old code that uses 'secret' as a plain name still compiles and runs.
        self.assertEqual(run_source("let secret = 5; print(secret + 1);"), ["6"])
        self.assertTrue(compile_source(example("overflow_lab.tj")).ok)

    def test_secret_does_not_change_behaviour(self):
        src = "fn f(secret k: int) -> int { return k * 2; } let secret s = 4; print(f(s));"
        self.assertEqual(run_source(src), ["8"])


class RuleTests(unittest.TestCase):
    def test_no_marks_no_warnings(self):
        self.assertEqual(rules("fn f(k: int) -> int { if k == 1 { return 0; } return 10 / (k + 1); }"
                               " print(f(3));"), [])

    def test_branch_index_division(self):
        src = """
fn f(secret k: int, t: [int; 4]) -> int {
    if k == 1 { return 0; }
    let x = t[k % 4];
    return x;
}
let t = [1, 2, 3, 4];
print(f(2, t));
"""
        self.assertEqual(rules(src), ["SEC014", "SEC015", "SEC016"])

    def test_taint_follows_assignments(self):
        src = "fn f(secret k: int) -> int { let a = k + 1; let b = a * 2; if b > 3 { return 1; } return 0; } print(f(1));"
        self.assertEqual(rules(src), ["SEC014"])

    def test_taint_follows_calls_into_helpers(self):
        src = "fn half(v: int) -> int { return v / 2; } fn f(secret k: int) -> int { return half(k); } print(f(4));"
        self.assertEqual(rules(src), ["SEC016"])

    def test_return_value_is_public(self):
        # The constant-time compare's final yes/no may be revealed.
        src = """
fn ct(secret a: [u8; 4], b: [u8; 4]) -> bool {
    let d = 0 as u8; let i = 0;
    while i < 4 { d = d | (a[i] ^ b[i]); i = i + 1; }
    return d == 0 as u8;
}
let a = [1 as u8; 4];
if ct(a, a) { print("same"); }
"""
        self.assertEqual(rules(src), [])

    def test_implicit_flow(self):
        # 'x' is assigned inside a secret branch, so x is secret afterwards.
        src = """
fn f(secret k: int, t: [int; 4]) -> int {
    let x = 0;
    if k > 2 { x = 1; }
    return t[x];
}
let t = [1, 2, 3, 4];
print(f(3, t));
"""
        self.assertEqual(rules(src), ["SEC014", "SEC015"])

    def test_len_of_a_secret_is_public(self):
        src = "fn f(secret k: [u8; 4]) -> int { let i = 0; while i < len(k) { i = i + 1; } return i; } let k = [0 as u8; 4]; print(f(k));"
        self.assertEqual(rules(src), [])

    def test_let_secret(self):
        self.assertEqual(rules("let secret k = 9; print(100 / k);"), ["SEC016"])


class LabTests(unittest.TestCase):
    def test_kyberslash_lab(self):
        src = example("kyberslash_lab.tj")
        self.assertEqual(rules(src), ["SEC014", "SEC015", "SEC016"])
        out = run_source(src)
        self.assertIn("agree on 3329 of 3329 values", out[0])


@unittest.skipUnless(ca.available(), "libclang not installed")
class CTests(unittest.TestCase):
    def test_c_kyberslash(self):
        path = os.path.join(os.path.dirname(__file__), "..", "examples", "c", "kyberslash.c")
        report = ca.analyze_c_file(path)
        self.assertEqual(sorted(f.rule for f in report.findings), ["C007", "C008", "C009"])
        for f in report.findings:
            self.assertTrue(f.function.endswith("_leaky"), f)


if __name__ == "__main__":
    unittest.main()
