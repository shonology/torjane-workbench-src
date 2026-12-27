"""Tests for the optimizer, code generator and virtual machine."""

import unittest

from minicomp.compiler import compile_source
from minicomp.errors import MiniRuntimeError
from minicomp.optimizer import int_div, int_mod
from tests.helpers import example, run_source


class OptimizerTests(unittest.TestCase):
    def consts(self, src):
        main = compile_source(src).program.main
        return main.constants

    def test_constant_folding(self):
        self.assertIn(86400, self.consts("print(60 * 60 * 24);"))

    def test_division_by_zero_is_not_folded(self):
        # Must stay in the code so the VM reports it at runtime.
        with self.assertRaises(MiniRuntimeError):
            run_source("print(1 / 0);")

    def test_dead_branch_removed(self):
        r = compile_source('if false { print("no"); } print("yes");')
        self.assertNotIn("no", r.program.main.constants)

    def test_optimizer_does_not_change_results(self):
        for name in ("fib.tj", "features.tj", "hello.tj"):
            src = example(name)
            optimized = run_source(src)
            r = compile_source(src, optimize=False)
            from minicomp.vm import VM
            plain = []
            VM(r.program, write=plain.append).run()
            self.assertEqual(optimized, plain, name)

    def test_c_style_division(self):
        self.assertEqual((int_div(-7, 2), int_mod(-7, 2)), (-3, -1))
        self.assertEqual((int_div(7, -2), int_mod(7, -2)), (-3, 1))


class VMTests(unittest.TestCase):
    def test_examples(self):
        self.assertEqual(run_source(example("hello.tj")), ["Hello from Torjane!"])
        self.assertEqual(run_source(example("fib.tj")),
                         ["fib(20) recursive = 6765",
                          "fib(90) iterative = 2880067194370816120"])
        self.assertEqual(run_source(example("features.tj")),
                         ["86400", "primes up to 50: 15", "Hi, Ada (3 letters)",
                          "true", "-3", "-1"])

    def test_short_circuit(self):
        # The right side would divide by zero if it were evaluated.
        self.assertEqual(run_source("let z = 0; print(z != 0 and 10 / z > 1);"), ["false"])

    def test_shadowing_in_blocks(self):
        self.assertEqual(run_source("let x = 1; { let x = 2; print(x); } print(x);"),
                         ["2", "1"])

    def test_runtime_errors(self):
        cases = {
            "let z = 0; print(5 % z);": "modulo by zero",
            "let x = 9223372036854775807; print(x + 1);": "overflow",
            "fn f(n: int) -> int { return f(n + 1); } print(f(0));": "call depth",
        }
        for src, expected in cases.items():
            with self.assertRaises(MiniRuntimeError) as ctx:
                run_source(src)
            self.assertIn(expected, str(ctx.exception))

    def test_infinite_loop_stopped(self):
        with self.assertRaises(MiniRuntimeError) as ctx:
            run_source("let i = 0; while true { i = i + 0; }", max_steps=10_000)
        self.assertIn("step limit", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
