"""Tests for the lexer, parser and semantic checker."""

import unittest

from minicomp.errors import DiagnosticBag
from minicomp.lexer import Lexer
from tests.helpers import messages


class LexerTests(unittest.TestCase):
    def kinds(self, src):
        return [t.kind for t in Lexer(src, DiagnosticBag()).tokenize()]

    def test_basic_tokens(self):
        self.assertEqual(self.kinds("let x = 4 >= 2;"),
                         ["LET", "IDENT", "ASSIGN", "INT", "GE", "INT", "SEMICOLON", "EOF"])

    def test_comments_are_skipped(self):
        self.assertEqual(self.kinds("// hello\n1"), ["INT", "EOF"])

    def test_string_escapes(self):
        toks = Lexer(r'"a\n\"b\""', DiagnosticBag()).tokenize()
        self.assertEqual(toks[0].value, 'a\n"b"')

    def test_bad_input_is_reported_not_crashed(self):
        bag = DiagnosticBag()
        Lexer('let a = 1 @ 2; "open', bag).tokenize()
        text = " ".join(d.message for d in bag.items)
        self.assertIn("unexpected character", text)
        self.assertIn("unterminated string", text)

    def test_int_literal_limit(self):
        bag = DiagnosticBag()
        Lexer("18446744073709551616", bag).tokenize()     # 2**64: too big for any type
        self.assertTrue(bag.has_errors)
        # 2**63 is a valid u64 literal, but it does not fit in an int.
        errs = messages("let x: int = 9223372036854775808;", severity="error")
        self.assertTrue(any("cannot assign a u64" in e for e in errs))


class ParserTests(unittest.TestCase):
    def test_recovers_and_reports_multiple_errors(self):
        errs = messages("let x = 10\nlet y = (x + 2;\nprint(x);", severity="error")
        self.assertEqual(len(errs), 2)

    def test_deep_nesting_is_rejected_safely(self):
        errs = messages("print(" + "(" * 5000 + "1" + ")" * 5000 + ");", severity="error")
        self.assertTrue(any("nested too deeply" in e for e in errs))

    def test_long_operator_chain_is_rejected_safely(self):
        errs = messages("print(" + " + ".join(["1"] * 5000) + ");", severity="error")
        self.assertTrue(any("too long" in e for e in errs))

    def test_function_inside_block_rejected(self):
        errs = messages("{ fn f() { } }", severity="error")
        self.assertTrue(any("top level" in e for e in errs))


class SemanticTests(unittest.TestCase):
    def test_undeclared_with_suggestion(self):
        from minicomp.compiler import compile_source
        r = compile_source("let total = 1; print(totl);")
        d = [d for d in r.diagnostics if d.severity == "error"][0]
        self.assertIn("undeclared", d.message)
        self.assertIn("total", d.hint)

    def test_type_errors(self):
        errs = messages('let a: int = "x"; if 1 { } print(1 + true);', severity="error")
        self.assertEqual(len(errs), 3)

    def test_call_checks(self):
        errs = messages("fn f(a: int) -> int { return a; } print(f()); print(f(true));",
                        severity="error")
        self.assertEqual(len(errs), 2)

    def test_missing_return(self):
        errs = messages("fn f(a: int) -> int { if a > 0 { return 1; } }", severity="error")
        self.assertTrue(any("every path" in e for e in errs))

    def test_functions_cannot_see_globals(self):
        errs = messages("let g = 1; fn f() -> int { return g; } print(f());", severity="error")
        self.assertTrue(any("undeclared variable 'g'" in e for e in errs))

    def test_valid_program_has_no_errors(self):
        self.assertEqual(messages("fn sq(n: int) -> int { return n * n; } print(sq(3));",
                                  severity="error"), [])


if __name__ == "__main__":
    unittest.main()
