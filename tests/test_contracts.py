"""Tests for contracts: requires / ensures / assert (and the Torjane rename).

Run with:  python -m pytest -q tests/test_contracts.py
"""

import unittest

from minicomp import codegen as op
from minicomp.bench import benchmark
from minicomp.bytecode_format import BytecodeError, assemble, decode, load
from minicomp.c_backend import find_c_compiler, generate_c
from minicomp.compiler import compile_source
from minicomp.disassembler import disassemble_bytes
from minicomp.errors import MiniRuntimeError
from minicomp.vm import VM
from tests.helpers import example, messages, run_source

HAVE_CC = find_c_compiler() is not None

COPY = """
fn copy(n: int) -> int
    requires n >= 0
    requires n <= 16
    ensures result == n * 2
{
    return n * 2;
}
"""


def run_error(source: str) -> str:
    """Run a program that must stop with a runtime error; return its text."""
    result = compile_source(source)
    assert result.ok, [d.message for d in result.diagnostics]
    try:
        VM(result.program, write=lambda s: None).run()
    except MiniRuntimeError as exc:
        return str(exc)
    raise AssertionError("the program did not fail")


# =========================================================================
class ParseAndCheckTests(unittest.TestCase):
    def test_contracts_compile_and_pass(self):
        self.assertEqual(run_source(COPY + "print(copy(3));"), ["6"])

    def test_several_clauses_and_void_ensures(self):
        src = """fn show(x: int) requires x > 0 ensures x > 0 { print(x); }
                 show(4);"""
        self.assertEqual(run_source(src), ["4"])

    def test_requires_must_be_bool(self):
        msgs = messages("fn f(n: int) requires n + 1 { } f(1);", severity="error")
        self.assertTrue(any("'requires' condition must be bool" in m for m in msgs), msgs)

    def test_result_only_in_ensures(self):
        msgs = messages("fn f(n: int) -> int requires result > 0 { return n; } print(f(1));",
                        severity="error")
        self.assertTrue(any("'result' cannot be used in 'requires'" in m for m in msgs), msgs)

    def test_result_not_available_in_void_function(self):
        msgs = messages("fn f(n: int) ensures result > 0 { } f(1);", severity="error")
        self.assertTrue(any("undeclared variable 'result'" in m for m in msgs), msgs)

    def test_contracts_cannot_call_user_functions(self):
        # A contract must not have side effects (printing, looping, ...).
        src = """fn noisy() -> bool { print("side effect"); return true; }
                 fn f(n: int) requires noisy() { } f(1);"""
        msgs = messages(src, severity="error")
        self.assertTrue(any("may only call built-in functions" in m for m in msgs), msgs)

    def test_builtins_are_allowed_in_contracts(self):
        src = """fn f(a: [u8; 4], n: int) requires n <= len(a) { print(n); }
                 let a = [0 as u8; 4]; f(a, 4);"""
        self.assertEqual(run_source(src), ["4"])

    def test_ensures_forbids_changing_a_parameter(self):
        src = "fn f(n: int) -> int ensures result > n { n = n - 5; return n + 1; } print(f(1));"
        msgs = messages(src, severity="error")
        self.assertTrue(any("cannot change parameter 'n'" in m for m in msgs), msgs)

    def test_shadowing_local_is_not_the_parameter(self):
        # A new variable inside a block may reuse the name: that is allowed.
        src = """fn f(n: int) -> int ensures result == n + 1
                 { { let n = 100; n = n + 1; print(n); } return n + 1; }
                 print(f(1));"""
        self.assertEqual(run_source(src), ["101", "2"])

    def test_requires_outside_function_header_is_an_error(self):
        msgs = messages("let x = 1; requires x > 0;", severity="error")
        self.assertTrue(any("only be used in a function header" in m for m in msgs), msgs)

    def test_assert_needs_bool_and_string_message(self):
        self.assertTrue(any("'assert' condition must be bool" in m
                            for m in messages("assert 5;", severity="error")))
        self.assertTrue(any("a message string" in m
                            for m in messages("assert true, 5;", severity="error")))

    def test_language_is_called_torjane(self):
        with self.assertRaises(BytecodeError) as ctx:
            decode(b"NOPE" + bytes(16))
        self.assertIn("not a Torjane bytecode file", str(ctx.exception))


# =========================================================================
class RuntimeTests(unittest.TestCase):
    def test_requires_failure_blames_the_caller(self):
        err = run_error(COPY + "print(copy(3));\nprint(copy(17));")
        self.assertIn("requires failed in 'copy': n <= 16", err)
        self.assertIn("called from line 10", err)

    def test_ensures_failure(self):
        src = "fn bad(n: int) -> int ensures result > 0 { return 0 - n; } print(bad(5));"
        self.assertIn("ensures failed in 'bad': result > 0", run_error(src))

    def test_ensures_checked_on_every_return(self):
        src = """fn pick(a: bool) -> int ensures result != 2
                 { if a { return 1; } return 2; }
                 print(pick(true)); print(pick(false));"""
        self.assertIn("ensures failed in 'pick'", run_error(src))

    def test_assert_with_and_without_message(self):
        self.assertIn("assert failed: x > 5", run_error("let x = 3; assert x > 5;"))
        self.assertIn("assert failed: too small",
                      run_error('let x = 3; assert x > 5, "too small";'))

    def test_constant_true_assert_is_optimised_away(self):
        program = compile_source("assert 1 + 1 == 2; print(1);").program
        self.assertNotIn(op.CHECK, [o for o, _, _ in program.main.code])

    def test_contracts_lab_stops_the_attack(self):
        result = compile_source(example("contracts_lab.tj"))
        out = []
        with self.assertRaises(MiniRuntimeError) as ctx:
            VM(result.program, write=out.append).run()
        self.assertIn("requires failed in 'contract_copy': n <= 16", str(ctx.exception))
        self.assertIn("access granted = true", out[1])
        self.assertIn("access granted = false", out[2])
        self.assertNotIn("(this line is never reached)", out)


# =========================================================================
class BytecodeTests(unittest.TestCase):
    def test_check_roundtrips_through_mbc_and_disassembly(self):
        program = compile_source(COPY + "print(copy(2));").program
        blob = assemble(program)
        self.assertEqual(blob[4], 3)                     # format version 3
        out = []
        VM(load(blob)[0], write=out.append).run()
        self.assertEqual(out, ["4"])
        listing = disassemble_bytes(decode(blob))
        self.assertIn("CHECK", listing)
        self.assertIn("contract guard", listing)

    def test_version_2_files_cannot_use_check(self):
        blob = bytearray(assemble(compile_source("let x = 1; assert x == 1;").program))
        blob[4] = 2
        with self.assertRaises(BytecodeError):
            decode(bytes(blob))

    def test_check_message_must_be_a_string(self):
        # A crafted file pointing CHECK at an int constant is rejected.
        program = compile_source("let x = 7; assert x == 7;").program
        code = program.main.code
        int_const = program.main.constants.index(7)
        idx = [o for o, _, _ in code].index(op.CHECK)
        code[idx] = (op.CHECK, int_const, code[idx][2])
        with self.assertRaises(BytecodeError):
            decode(assemble(program))


# =========================================================================
class AnalyzerTests(unittest.TestCase):
    def test_sec013_flags_unchecked_length_parameter(self):
        warnings = messages(example("overflow_lab.tj"), phase="security")
        self.assertTrue(any("SEC013" in w and "'vulnerable_copy'" in w for w in warnings),
                        warnings)
        self.assertFalse(any("'safe_copy'" in w for w in warnings), warnings)

    def test_contracts_silence_sec013(self):
        self.assertEqual(messages(example("contracts_lab.tj"), phase="security"), [])

    def test_assert_counts_as_a_zero_check(self):
        src = "fn f(a: int, b: int) -> int { assert b != 0; return a / b; } print(f(4, 2));"
        self.assertFalse(any("SEC001" in w for w in messages(src, phase="security")))

    def test_requires_counts_as_a_zero_check(self):
        src = "fn f(a: int, b: int) -> int requires b != 0 { return a / b; } print(f(4, 2));"
        self.assertFalse(any("SEC001" in w for w in messages(src, phase="security")))

    def test_constant_false_contract_warns(self):
        warnings = messages("fn f() requires false { } f();", phase="security")
        self.assertTrue(any("ALWAYS fails" in w for w in warnings), warnings)


# =========================================================================
@unittest.skipUnless(HAVE_CC, "no C compiler installed")
class NativeContractTests(unittest.TestCase):
    def check_same(self, src, name="contracts.tj"):
        result = compile_source(src)
        self.assertTrue(result.ok)
        report = benchmark(result, name, 10_000_000)
        self.assertEqual(report.problems, [])
        self.assertTrue(report.same)
        return report

    def test_contract_errors_match_the_vm(self):
        for src in (COPY + "print(copy(3));\nprint(copy(17));",
                    "fn bad(n: int) -> int ensures result > 0 { return 0 - n; } print(bad(5));",
                    'let x = 3; assert x > 5, "too small";',
                    "fn show(x: int) ensures x > 9 { print(x); } show(4);"):
            with self.subTest(src=src):
                self.check_same(src)

    def test_contracts_lab_matches(self):
        self.check_same(example("contracts_lab.tj"))

    def test_percent_in_message_is_not_a_format_string(self):
        # CWE-134: the message is printed with "%s", so '%n' is harmless text.
        src = 'let x = 1; assert x == 2, "100%n done %s %x";'
        report = self.check_same(src)
        self.assertIn("100%n done %s %x", report.native.error)
        c_code = generate_c(compile_source(src).ast).code
        self.assertIn('mc_trap(line, "%s", msg)', c_code)


if __name__ == "__main__":
    unittest.main()
