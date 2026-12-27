"""Tests for Torjane 2, the pseudocode style (minicomp/pseudo.py, convert.py).

Each test is small and says in its name what it checks.  The most important
group is TwinTests: every classic example has a Torjane 2 twin in
examples/tj2/, and the twin must print the same output and give the same
diagnostics and proofs - so all the earlier tools keep working on the new style.
"""

import contextlib
import io
import os
import unittest

from minicomp import convert, pseudo
from minicomp.c_backend import generate_c
from minicomp.cli import main
from minicomp.compiler import compile_source
from tests.helpers import EXAMPLES, example, messages, run_source

H = "# torjane 2\n"            # the header that switches a file to Torjane 2


def tj2(body: str) -> list:
    """Run a Torjane 2 program and return its printed lines."""
    return run_source(H + body)


def errors(body: str) -> list:
    return messages(H + body, severity="error")


class DetectionTests(unittest.TestCase):
    def test_header_switches_style(self):
        self.assertTrue(pseudo.is_pseudocode("# torjane 2\nprint 1\n"))

    def test_classic_file_is_not_pseudocode(self):
        self.assertFalse(pseudo.is_pseudocode(example("fib.tj")))

    def test_no_braces_and_no_semicolons_is_pseudocode(self):
        self.assertTrue(pseudo.is_pseudocode("x = 1\nprint x\n"))

    def test_braces_inside_strings_do_not_count(self):
        self.assertTrue(pseudo.is_pseudocode('x = 1\nprint "{ not a block; }"\n'))


class BasicSyntaxTests(unittest.TestCase):
    def test_first_assignment_declares(self):
        self.assertEqual(tj2("x = 2\nx = x + 3\nprint x\n"), ["5"])

    def test_arrows_assign(self):
        self.assertEqual(tj2("x ← 4\ny <- x * 2\nprint y\n"), ["8"])

    def test_typed_declaration(self):
        self.assertEqual(tj2("w: u8 = 250\nw = w + 10\nprint w\n"), ["4"])

    def test_if_elif_else(self):
        src = ("function sign(x: int) -> int\n"
               "    if x > 0\n        return 1\n"
               "    elif x is 0\n        return 0\n"
               "    else\n        return -1\n"
               "print sign(5)\nprint sign(0)\nprint sign(-7)\n")
        self.assertEqual(tj2(src), ["1", "0", "-1"])

    def test_python_colon_and_then_are_allowed(self):
        self.assertEqual(tj2("x = 3\nif x > 1:\n    print 1\nif x > 2 then\n    print 2\n"),
                         ["1", "2"])

    def test_one_line_block(self):
        self.assertEqual(tj2("x = 5\nif x > 1: print x; print x + 1\n"), ["5", "6"])

    def test_algorithm_and_procedure_mean_function(self):
        src = ("algorithm double(x: int) -> int\n    return 2 * x\n"
               "procedure show(x: int)\n    print x\n"
               "show(double(21))\n")
        self.assertEqual(tj2(src), ["42"])

    def test_xor_and_is_not(self):
        self.assertEqual(tj2("a = 6 xor 3\nprint a\nprint a is not 5\n"), ["5", "false"])

    def test_rotations(self):
        src = "h: u32 = 0x80000001\nprint hex(h <<< 1)\nprint hex(h >>> 1)\n"
        self.assertEqual(tj2(src), ["00000003", "c0000000"])

    def test_bytes_type(self):
        self.assertEqual(tj2("b: bytes[4] = [1, 2, 3, 255]\nprint len(b)\nprint b[3]\n"),
                         ["4", "255"])

    def test_long_formula_continues_on_next_line(self):
        self.assertEqual(tj2("x = 1\n    | 2\n    | 4\nprint x\n"), ["7"])

    def test_newline_inside_brackets_continues(self):
        self.assertEqual(tj2("a: [int; 3] = [1,\n    2,\n    3]\nprint a[2]\n"), ["3"])

    def test_end_markers_are_optional_and_checked(self):
        self.assertEqual(tj2("x = 1\nif x > 0\n    print x\nend if\n"), ["1"])
        self.assertTrue(errors("x = 1\nif x > 0\n    print x\nend loop\n"))

    def test_contracts_are_the_first_indented_lines(self):
        src = ("function half(x: int) -> int\n    requires x >= 0\n    return x / 2\n"
               "print half(8)\nprint half(-2)\n")
        result = compile_source(H + src)
        self.assertTrue(result.ok)
        with self.assertRaises(Exception):
            tj2(src)


class ScopeTests(unittest.TestCase):
    def test_functions_do_not_see_globals(self):
        src = "g = 5\nfunction f() -> int\n    return g\nprint f()\n"
        self.assertTrue(errors(src))

    def test_assignment_in_block_updates_outer_variable(self):
        self.assertEqual(tj2("x = 1\nif x > 0\n    x = 9\nprint x\n"), ["9"])


class LoopTests(unittest.TestCase):
    def test_counted_loop_includes_the_end(self):
        self.assertEqual(tj2("loop(i from 1 to 3)\n    print i\n"), ["1", "2", "3"])

    def test_downto_with_step(self):
        self.assertEqual(tj2("loop(i from 10 downto 0 step 5)\n    print i\n"),
                         ["10", "5", "0"])

    def test_range_exclusive_and_inclusive(self):
        self.assertEqual(tj2("loop(i in 0 ..< 3)\n    print i\n"), ["0", "1", "2"])
        self.assertEqual(tj2("loop(i in 0 .. 2)\n    print i\n"), ["0", "1", "2"])

    def test_each(self):
        self.assertEqual(tj2("a: [int; 3] = [4, 5, 6]\nloop(each x in a)\n    print x\n"),
                         ["4", "5", "6"])

    def test_times(self):
        self.assertEqual(tj2("loop(2 times)\n    print 7\n"), ["7", "7"])

    def test_while(self):
        self.assertEqual(tj2("n = 3\nloop(while n > 0)\n    n = n - 1\nprint n\n"), ["0"])

    def test_bare_loop_with_stop(self):
        self.assertEqual(tj2("n = 0\nloop\n    n = n + 1\n    if n is 4\n        stop\n"
                             "print n\n"), ["4"])

    def test_skip(self):
        self.assertEqual(tj2("loop(i from 1 to 5)\n    if i % 2 is 0\n        skip\n"
                             "    print i\n"), ["1", "3", "5"])

    def test_nested_loops_stop_only_the_inner(self):
        src = ("loop(i from 1 to 2)\n    loop(j from 1 to 9)\n        if j > 2\n"
               "            stop\n        print i * 10 + j\n")
        self.assertEqual(tj2(src), ["11", "12", "21", "22"])

    def test_end_evaluated_once(self):
        src = ("calls: [int; 1] = [0]\nfunction n(c: [int; 1]) -> int\n"
               "    c[0] = c[0] + 1\n    return 3\n"
               "loop(i from 1 to n(calls))\n    print i\nprint calls[0]\n")
        self.assertEqual(tj2(src), ["1", "2", "3", "1"])

    def test_stop_outside_a_loop_is_an_error(self):
        self.assertTrue(errors("stop\n"))

    def test_loop_variable_name_cannot_be_hidden_name(self):
        # Hidden loop variables contain '.', which users cannot type.
        self.assertTrue(errors("_loop1.i = 3\n"))


class FriendlyErrorTests(unittest.TestCase):
    def test_semicolon_at_end_of_line(self):
        self.assertTrue(any("no ';'" in m for m in errors("x = 1;\n")))

    def test_braces_are_explained(self):
        self.assertTrue(errors("x = 1\nif x > 0 {\n    print x\n}\n"))

    def test_bad_indentation(self):
        self.assertTrue(any("indent" in m for m in errors("x = 1\n    print x\n")))

    def test_bad_loop_form(self):
        self.assertTrue(errors("loop(i from 0 too 5)\n    print i\n"))

    def test_all_errors_of_a_bad_file_are_reported(self):
        bad = ("function f(x: int) -> int\n    if x > 0\n    return 1\n  y = 2;\n    stop\n"
               "loop(i from 0 too 5)\n    print i\n")
        self.assertGreaterEqual(len(errors(bad)), 3)


class SecurityToolsTests(unittest.TestCase):
    """The analyzer, the secret checker and the prover see the same syntax tree."""

    def test_secret_branch_is_found(self):
        src = ("function check(secret pw: int, guess: int) -> bool\n"
               "    if pw is guess\n        return true\n    return false\n")
        self.assertTrue(any("SEC014" in m for m in messages(H + src)))

    def test_prover_on_lowered_loop(self):
        from minicomp import prover
        src = ("function copy(dst: bytes[4], src: bytes[4], n: int)\n"
               "    requires n >= 0\n"
               "    loop(i in 0 ..< n)\n        dst[i] = src[i]\n")
        result = compile_source(H + src)
        verdicts = {r.name: r.verdict for r in prover.prove_program(result.ast)}
        self.assertEqual(verdicts["copy"], "counterexample")

    def test_c_backend_accepts_hidden_loop_names(self):
        result = compile_source(H + "loop(i from 1 to 3)\n    print i\n")
        c = generate_c(result.ast).code
        self.assertNotIn("_loop1.i", c)


class ConvertTests(unittest.TestCase):
    def test_keeps_line_numbers(self):
        src = example("fib.tj")
        self.assertEqual(len(convert.convert(src).splitlines()), len(src.splitlines()))

    def test_bare_block_is_refused(self):
        with self.assertRaises(convert.ConvertError):
            convert.convert("let x = 1;\n{\n    let y = 2;\n}\n")

    def test_cli_refuses_to_overwrite(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["convert", os.path.join(EXAMPLES, "fib.tj"),
                         "-o", os.path.join(EXAMPLES, "fib.tj")])
        self.assertEqual(code, 3)


class TwinTests(unittest.TestCase):
    """examples/tj2/X.tj must behave exactly like examples/X.tj."""

    def twins(self):
        folder = os.path.join(EXAMPLES, "tj2")
        return [n for n in sorted(os.listdir(folder))
                if os.path.exists(os.path.join(EXAMPLES, n))]

    def test_every_twin_gives_the_same_diagnostics(self):
        names = self.twins()
        self.assertGreaterEqual(len(names), 10)
        for name in names:
            with self.subTest(name=name):
                twin = example(os.path.join("tj2", name))
                self.assertTrue(pseudo.is_pseudocode(twin))
                self.assertIsNone(convert.check_same(example(name), twin))

    def test_twins_print_the_same(self):
        for name in ("fib.tj", "sha256.tj", "collision16.tj", "kyberslash_lab.tj"):
            with self.subTest(name=name):
                self.assertEqual(run_source(example(name)),
                                 run_source(example(os.path.join("tj2", name))))

    def test_twin_proofs_are_the_same(self):
        from minicomp import prover
        for name in ("prove_lab.tj",):
            a = prover.prove_program(compile_source(example(name)).ast)
            b = prover.prove_program(compile_source(example(os.path.join("tj2", name))).ast)
            self.assertEqual([(r.name, r.verdict) for r in a],
                             [(r.name, r.verdict) for r in b])

    def test_welcome_tour_runs(self):
        out = run_source(example(os.path.join("tj2", "welcome.tj")))
        self.assertEqual(out[0], "equal: true")
        self.assertIn("total = 75", out)


class Stage1Tests(unittest.TestCase):
    """Bit slices, size units, test blocks and experiment blocks."""

    def test_byte_slices(self):
        self.assertEqual(tj2("w: u32 = 0x12345678\nprint w.byte[0]\nprint w.byte[3]\n"),
                         ["120", "18"])

    def test_byte_slice_with_variable_index(self):
        src = "w: u32 = 0x12345678\nloop(k in 0 ..< 4)\n    print w.byte[k]\n"
        self.assertEqual(tj2(src), ["120", "86", "52", "18"])

    def test_bit_and_bits(self):
        src = "w: u64 = 0xf0\nprint w.bit[4]\nprint w.bit[3]\nprint w.bits[4..7]\n"
        self.assertEqual(tj2(src), ["1", "0", "15"])

    def test_bit_with_int_index_on_u32(self):
        src = "x: u32 = 5\np: u32 = 0\nloop(i in 0 ..< 32)\n    p = p xor x.bit[i]\nprint p\n"
        self.assertEqual(tj2(src), ["0"])

    def test_bad_bit_range(self):
        self.assertTrue(errors("w: u32 = 1\nprint w.bits[7..2]\n"))
        self.assertTrue(errors("w: u32 = 1\nn = 3\nprint w.bits[0..n]\n"))
        self.assertTrue(errors("w: u32 = 1\nprint w.nibble[0]\n"))

    def test_units(self):
        self.assertEqual(tj2("k: bytes[128 bits] = [0; 16 bytes]\nprint len(k)\n"), ["16"])
        self.assertTrue(any("whole number of bytes" in m for m in errors("n = 12 bits\n")))

    def test_bytes_type_is_not_a_unit(self):
        self.assertEqual(tj2("b: bytes[4] = [1, 2, 3, 4]\nprint b[0]\n"), ["1"])

    def test_classic_files_reject_dot(self):
        self.assertTrue(messages("let w = 1;\nprint(w.bit[0]);\n", severity="error"))

    def _blocks(self, body, kind):
        from minicomp import blocks
        result = compile_source(H + body)
        self.assertTrue(result.ok, [d.message for d in result.diagnostics])
        return blocks.run_blocks(result, kind)

    def test_tests_pass_and_fail(self):
        res = self._blocks('test "ok"\n    expect 1 + 1 is 2\n'
                           'test "bad"\n    x = 3\n    expect x is 4, "x should be 4"\n'
                           'test "crash"\n    a: [int; 2] = [1, 2]\n    i = 5\n    print a[i]\n',
                           "test")
        self.assertEqual([r.ok for r in res], [True, False, False])
        self.assertIn("x should be 4", res[1].message)
        self.assertIn("line", res[2].message)

    def test_run_skips_blocks(self):
        self.assertEqual(tj2('print 1\ntest "never in run"\n    print 99\n'), ["1"])

    def test_blocks_do_not_see_globals(self):
        self.assertTrue(errors('g = 1\ntest "t"\n    expect g is 1\n'))

    def test_experiment_points(self):
        res = self._blocks('experiment "squares"\n    loop(n from 1 to 3)\n'
                           '        plot "sq", n, n * n\n        print n\n', "experiment")
        self.assertEqual(res[0].points, {"sq": [(1, 1), (2, 4), (3, 9)]})
        self.assertEqual(res[0].output, ["1", "2", "3"])
        from minicomp import blocks
        self.assertIn("sq (3 points)", blocks.format_experiments(res))

    def test_endless_block_is_stopped(self):
        from minicomp import blocks
        result = compile_source(H + 'test "forever"\n    loop\n        x = 1\n')
        res = blocks.run_blocks(result, "test", max_steps=10_000)
        self.assertFalse(res[0].ok)

    def test_cli_test_exit_code(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["test", os.path.join(EXAMPLES, "tj2", "bits_lab.tj")])
        self.assertEqual(code, 0)
        self.assertIn("4 of 4 test(s) passed", out.getvalue())

    def test_bits_lab_on_c_backend(self):
        result = compile_source(example(os.path.join("tj2", "bits_lab.tj")))
        self.assertTrue(result.ok)
        self.assertNotIn("<same type>", generate_c(result.ast).code)


if __name__ == "__main__":
    unittest.main()
