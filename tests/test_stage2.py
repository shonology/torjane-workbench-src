"""Tests for Torjane 2 stage 2: 'mod q' numbers, constant-time built-ins and
'big' integers (modlower.py, semantic.py, vm.py, c_backend.py, bytecode_format.py)."""

import os
import random
import unittest

from minicomp import timing
from minicomp.bench import benchmark
from minicomp.bytecode_format import BytecodeError, assemble, decode, to_program
from minicomp.c_backend import CUnsupported, find_c_compiler, generate_c
from minicomp.compiler import compile_source
from minicomp.errors import MiniRuntimeError
from minicomp.vm import VM
from tests.helpers import example, messages, run_source

H = "# torjane 2\n"
HAVE_CC = find_c_compiler() is not None


def tj2(body: str) -> list:
    return run_source(H + body)


def errors(body: str) -> list:
    return messages(H + body, severity="error")


def same_on_both_backends(test: unittest.TestCase, source: str) -> None:
    result = compile_source(source)
    test.assertTrue(result.ok, [d.message for d in result.diagnostics])
    report = benchmark(result, "t.tj", 10_000_000)
    test.assertTrue(report.same, report)


class ModTests(unittest.TestCase):
    def test_arithmetic_reduces(self):
        src = ("x: mod 3329 = 3000\nprint x + x\nprint x - 3001 as mod 3329\nprint -x\n"
               "print x * x\n")
        self.assertEqual(tj2(src), ["2671", "3328", "329", "1713"])

    def test_inverse_and_power(self):
        src = "x: mod 3329 = 3000\nprint inv(x)\nprint x * inv(x)\nprint pow(x, 3)\n"
        self.assertEqual(tj2(src), ["1366", "1", "2353"])

    def test_inverse_of_zero_is_an_error(self):
        with self.assertRaises(MiniRuntimeError):
            tj2("z: mod 7 = 0\nprint inv(z)\n")

    def test_conversions(self):
        src = ("n = -5\nprint n as mod 3329\nw: u8 = 200\nprint w as mod 7\n"
               "big_u: u64 = 18446744073709551615\nprint big_u as mod 1000\n"
               "x: mod 3329 = 7\nprint (x as int) * 1000\nprint x as u8\n")
        self.assertEqual(tj2(src), ["3324", "4", "615", "7000", "7"])

    def test_constants_are_reduced(self):
        self.assertEqual(tj2("x: mod 10 = 0 - 1\nprint x\ny: mod 10 = 123\nprint y\n"),
                         ["9", "3"])

    def test_arrays_and_functions(self):
        src = ("function total(a: [mod 17; 3]) -> mod 17\n    s: mod 17 = 0\n"
               "    loop(each v in a)\n        s = s + v\n    return s\n"
               "a: [mod 17; 3] = [10, 10, 10]\nprint total(a)\n")
        self.assertEqual(tj2(src), ["13"])

    def test_type_errors(self):
        self.assertTrue(errors("a: mod 7 = 1\nb: mod 11 = 1\nprint a + b\n"))
        self.assertTrue(errors("a: mod 7 = 1\nprint a / a\n"))
        self.assertTrue(errors("a: mod 7 = 1\nprint a < a\n"))
        self.assertTrue(errors("a: mod 8 = 3\nprint inv(a)\n"))       # 8 is not prime
        self.assertTrue(errors("a: mod 7 = 1\nn = 3\nprint a + n\n"))   # int never mixes
        self.assertTrue(errors("a: mod 1 = 0\n"))                       # modulus too small

    def test_parameters_must_be_reduced(self):
        result = compile_source(H + "function f(a: mod 7) -> mod 7\n    return a * a\n")
        with self.assertRaises(MiniRuntimeError):
            timing.call_function(result.program, "f", [9])
        self.assertEqual(timing.call_function(result.program, "f", [3])[0], 2)

    def test_tools_make_valid_inputs(self):
        result = compile_source(H + "function f(secret a: mod 3329) -> mod 3329\n"
                                    "    return a * a\n")
        fn = next(f for f in result.ast.functions if f.name == "f")
        rng = random.Random(1)
        for _ in range(200):
            self.assertTrue(0 <= timing.random_args(fn, rng)[0] < 3329)
            self.assertTrue(0 <= timing.random_args(fn, rng, small=True)[0] < 3329)

    @unittest.skipUnless(HAVE_CC, "no C compiler installed")
    def test_c_backend_agrees(self):
        src = H + (
            "function stress(seed: u64) -> int\n"
            "    s: u64 = seed\n    acc = 0\n"
            "    loop(3000 times)\n"
            "        s = s * 6364136223846793005 + 1442695040888963407\n"
            "        a: mod 2147483647 = (s >> 33) as int as mod 2147483647\n"
            "        s = s * 6364136223846793005 + 1442695040888963407\n"
            "        b: mod 2147483647 = (s >> 33) as int as mod 2147483647\n"
            "        acc = (acc + ((a * b - a + b) as int)) % 1000000007\n"
            "        d: mod 3329 = (s >> 40) as int as mod 3329\n"
            "        acc = (acc + ((pow(d, 5) - inv(((d as int) % 3000 + 1) as mod 3329)) as int)) % 1000000007\n"
            "    return acc\n"
            "print stress(1)\nprint stress(2)\n")
        same_on_both_backends(self, src)

    def test_c_uses_barrett_not_division(self):
        c = generate_c(compile_source(H + "function f(a: mod 3329, b: mod 3329) -> mod 3329\n"
                                          "    return a * b\n").ast).code
        self.assertIn("mc_modq(", c)
        body = c[c.index("f_f("):]
        self.assertNotIn("mc_mod(", body)

    def test_prover_assumes_the_range(self):
        from minicomp import prover
        src = H + ("function bad(a: mod 3329) -> int\n    t: [int; 3329] = [0; 3329]\n"
                   "    return t[(a as int) + 1]\n"
                   "function good(a: mod 3329) -> int\n    t: [int; 3329] = [0; 3329]\n"
                   "    return t[a as int]\n")
        proofs = {p.name: p for p in prover.prove_program(compile_source(src).ast)}
        self.assertEqual(proofs["good"].verdict, "proved")
        self.assertEqual(proofs["bad"].verdict, "counterexample")
        text = prover.format_report(list(proofs.values()))
        self.assertIn("a = 3328", text)


class ConstantTimeBuiltinTests(unittest.TestCase):
    SRC = H + (
        "function check(secret pw: bytes[8], guess: bytes[8]) -> bool\n"
        "    return ct_equal(pw, guess)\n"
        "function pick(secret c: bool, a: u32, b: u32) -> u32\n"
        "    return ct_select(c, a, b)\n"
        "function sbox(secret x: int) -> u8\n"
        "    t: bytes[4] = [10, 20, 30, 40]\n"
        "    return ct_lookup(t, x)\n"
        "a: bytes[8] = [1, 2, 3, 4, 5, 6, 7, 8]\n"
        "b: bytes[8] = [1, 2, 3, 4, 5, 6, 7, 9]\n"
        "print check(a, a)\nprint check(a, b)\nprint pick(true, 5, 6)\n"
        "print pick(false, 5, 6)\nprint sbox(2)\nx = -3\nprint ct_select(x < 0, 0 - x, x)\n")

    def test_results(self):
        self.assertEqual(run_source(self.SRC), ["true", "false", "5", "6", "30", "3"])

    def test_no_timing_warnings(self):
        self.assertFalse(messages(self.SRC, phase="security"))

    def test_lookup_checks_the_index(self):
        with self.assertRaises(MiniRuntimeError):
            tj2("t: bytes[4] = [1, 2, 3, 4]\nprint ct_lookup(t, 4)\n")

    def test_type_errors(self):
        self.assertTrue(errors("a: bytes[4] = [0; 4]\nb: bytes[3] = [0; 3]\n"
                               "print ct_equal(a, b)\n"))
        self.assertTrue(errors("print ct_select(1, 2, 3)\n"))

    def test_bytecode_round_trip(self):
        result = compile_source(self.SRC)
        program = to_program(decode(assemble(result.program)))
        out = []
        VM(program, write=out.append).run()
        self.assertEqual(out, run_source(self.SRC))

    @unittest.skipUnless(HAVE_CC, "no C compiler installed")
    def test_c_backend_agrees(self):
        same_on_both_backends(self, self.SRC)

    def test_own_function_with_the_same_name_wins(self):
        # contracts_lab.tj (written before these built-ins) defines ct_equal.
        result = compile_source(example("contracts_lab.tj"))
        self.assertTrue(result.ok, [d.message for d in result.diagnostics])


class BigTests(unittest.TestCase):
    def test_rsa_and_arithmetic(self):
        src = ("p: big = 1000000007\nq: big = 998244353\nn = p * q\ne: big = 65537\n"
               "d = invmod(e, (p - 1) * (q - 1))\nc = powmod(123456789, e, n)\n"
               "print powmod(c, d, n)\nprint n\nprint -n\n"
               "x: big = 7\nprint (x << 100) >> 98\nprint x / -2\nprint x % -2\n"
               "print gcd(n, p * 7)\nprint isqrt(n)\nprint bitlen(n)\n")
        self.assertEqual(tj2(src), ["123456789", "998244359987710471",
                                    "-998244359987710471", "28", "-3", "1", "1000000007",
                                    "999121794", "60"])

    def test_huge_literals_and_hex(self):
        src = "h: big = 0xffffffffffffffffffffffffffffffffffffffff\nprint hex(h + 1)\n"
        self.assertEqual(tj2(src), ["1" + "0" * 40])

    def test_classic_files_keep_the_literal_limit(self):
        self.assertTrue(messages("let h = 0x1ffffffffffffffff;\n", severity="error"))

    def test_runtime_errors(self):
        with self.assertRaises(MiniRuntimeError):
            tj2("a: big = 6\nprint invmod(a, 9)\n")          # gcd 3: no inverse
        with self.assertRaises(MiniRuntimeError):
            tj2("a: big = 2\nprint powmod(a, -1, 7)\n")
        with self.assertRaises(MiniRuntimeError):
            tj2("a: big = 2\nloop(13 times)\n    a = a * a\n")   # 2^8192: over 4096 bits

    def test_no_silent_mixing(self):
        self.assertTrue(errors("a: big = 1\nn = 2\nprint a + n\n"))
        self.assertEqual(tj2("a: big = 1\nn = 2\nprint a + (n as big)\n"), ["3"])

    def test_c_backend_refuses(self):
        result = compile_source(H + "a: big = 2\nprint a * a\n")
        with self.assertRaises(CUnsupported):
            generate_c(result.ast)

    def test_bytecode_round_trip(self):
        src = H + "h: big = 0x" + "f" * 300 + "\nprint h % 1000003\nprint -h / h\n"
        result = compile_source(src)
        program = to_program(decode(assemble(result.program)))
        out = []
        VM(program, write=out.append).run()
        self.assertEqual(out, run_source(src))

    def test_verifier_rejects_a_small_value_in_a_big_constant(self):
        result = compile_source(H + "h: big = 0x" + "f" * 30 + "\nprint h\n")
        blob = bytearray(assemble(result.program))
        data = (2 ** 120 - 1).to_bytes(16, "little", signed=True)   # placeholder search
        i = blob.find(b"\x04" + len(data).to_bytes(2, "little"))
        self.assertGreater(i, 0)
        blob[i + 3:i + 3 + len(data)] = (5).to_bytes(len(data), "little", signed=True)
        with self.assertRaises(BytecodeError):
            decode(bytes(blob))


class LabTests(unittest.TestCase):
    def test_crypto_lab(self):
        from minicomp import blocks
        src = example(os.path.join("tj2", "crypto_lab.tj"))
        out = run_source(src)
        self.assertIn("RSA: decrypt(encrypt(42)) = 42", out)
        self.assertIn("Fermat attack found p = 1000000007 and q = 1000000021", out)
        results = blocks.run_blocks(compile_source(src), "test")
        self.assertTrue(results and all(r.ok for r in results), results)
        self.assertFalse(messages(src, phase="security"))


if __name__ == "__main__":
    unittest.main()
