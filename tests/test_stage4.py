"""Tests for Torjane 2 stage 4: pipelines (|>), `use` libraries (minicomp/lib),
text in bytes[N], and the first labs (examples/labs)."""

import os
import unittest

from minicomp import blocks, prover, pseudo, timing
from minicomp.bench import benchmark
from minicomp.c_backend import find_c_compiler
from minicomp.compiler import compile_source
from minicomp.errors import MiniRuntimeError
from minicomp.vm import VM
from tests.helpers import EXAMPLES, messages, run_source

H = "# torjane 2\n"
HAVE_CC = find_c_compiler() is not None
LABS = os.path.join(EXAMPLES, "labs")


def tj2(body: str) -> list:
    return run_source(H + body)


def errors(body: str) -> list:
    return messages(H + body, severity="error")


def compiled(path: str):
    with open(path, encoding="utf-8") as f:
        result = compile_source(f.read())
    assert result.ok, [d.format("") for d in result.diagnostics]
    return result


class PipelineTests(unittest.TestCase):
    def test_pipeline_is_a_call(self):
        src = ("function double(x: int) -> int\n    return 2 * x\n"
               "function add(x: int, y: int) -> int\n    return x + y\n"
               "print 5 |> double\nprint 5 |> double |> add(1)\nprint 1 + 2 |> double\n")
        self.assertEqual(tj2(src), ["10", "11", "6"])        # |> binds loosest

    def test_pipeline_with_builtins_and_parentheses(self):
        self.assertEqual(tj2("print (255 as u8 |> hex) + \"!\"\n"), ["ff!"])

    def test_pipeline_continues_on_next_line(self):
        src = ("function inc(x: int) -> int\n    return x + 1\n"
               "y = 1\n    |> inc\n    |> inc\nprint y\n")
        self.assertEqual(tj2(src), ["3"])

    def test_pipeline_errors(self):
        self.assertTrue(any("function name after '|>'" in m for m in errors("print 1 |> 2\n")))
        self.assertTrue(any("undefined function 'nope'" in m for m in errors("print 1 |> nope\n")))


class TextBytesTests(unittest.TestCase):
    def test_text_fills_bytes(self):
        self.assertEqual(tj2('m: bytes[4] = "ab"\nprint m[0]\nprint m[1]\nprint m[3]\n'),
                         ["97", "98", "0"])

    def test_text_too_long_or_not_ascii(self):
        self.assertTrue(any("holds only 2" in m for m in errors('m: bytes[2] = "abc"\n')))
        self.assertTrue(any("plain ASCII" in m for m in errors('m: bytes[4] = "é"\n')))


class UseTests(unittest.TestCase):
    def test_use_sha256(self):
        src = 'use sha256\nmsg: bytes[64] = "abc"\nprint sha256_hex(msg, 3)\n'
        self.assertEqual(tj2(src), [
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"])

    def test_use_several_and_pipeline(self):
        src = "use aes, bits\nprint 0x53 |> aes_sbox |> hex\n" \
              "print 0x53 as u8 |> aes_sbox |> aes_inv_sbox |> hamming_weight8\n"
        self.assertEqual(tj2(src), ["ed", "4"])

    def test_unknown_library_and_name_clash(self):
        self.assertTrue(any("unknown library 'nope'" in m for m in errors("use nope\n")))
        clash = "use bits\nfunction parity32(x: u32) -> int\n    return 0\n"
        self.assertTrue(any("already defined by 'use bits'" in m for m in errors(clash)))

    def test_use_is_still_a_variable_name(self):
        self.assertEqual(tj2("use = 3\nprint use + 1\n"), ["4"])

    def test_library_error_points_at_the_users_line(self):
        src = H + "use sha256\nmsg = [0 as u8; 64]\nx = 1\nprint sha256_hex(msg, 60)\n"
        result = compile_source(src)
        with self.assertRaises(MiniRuntimeError) as ctx:
            VM(result.program, write=lambda _t: None).run()
        d = ctx.exception.diagnostic
        self.assertEqual(d.location.line, 5)
        self.assertIn("sha256_hex", d.message)

    @unittest.skipUnless(HAVE_CC, "no C compiler")
    def test_native_matches_vm_with_libraries(self):
        src = H + ('use sha256, aes\nmsg: bytes[64] = "abc"\nprint sha256_hex(msg, 3)\n'
                   "print aes_sbox(1)\nprint sha256_hex(msg, 70)\n")
        report = benchmark(compile_source(src), "t.tj", 10_000_000)
        self.assertTrue(report.same, report)

    def test_cache_is_not_changed_by_a_compile(self):
        src = H + "use bits\nprint hamming_weight(255)\n"
        compile_source(src)
        before = [fn.name for fn in pseudo._load_library("bits")]
        compile_source(src)
        self.assertEqual(before, [fn.name for fn in pseudo._load_library("bits")])

    def test_tools_skip_library_code(self):
        result = compile_source(H + "use aes\nfunction f(secret k: u8) -> u8\n"
                                    "    return k |> aes_sbox\n")
        self.assertTrue(result.ok)
        plain = compile_source(H + "use aes\nfunction f(secret k: u8) -> u8\n"
                                   "    return k |> aes_sbox\n", optimize=False, analyze=False)
        self.assertEqual([p.name for p in prover.prove_program(plain.ast)], ["f"])
        self.assertEqual([t.function for t in timing.test_program(result, 200, seed=1)], ["f"])


class LibraryTests(unittest.TestCase):
    def test_every_library_is_clean_and_its_tests_pass(self):
        for name in pseudo.LIBRARIES:
            with self.subTest(library=name):
                result = compile_source(pseudo.library_source(name))
                self.assertTrue(result.ok)
                warnings = [d.message for d in result.diagnostics if d.severity == "warning"]
                self.assertEqual(warnings, [])          # incl. the secret checker
                outcome = blocks.run_blocks(result, "test")
                self.assertTrue(outcome and all(r.ok for r in outcome),
                                [(r.title, r.message) for r in outcome])

    def test_ntt_matches_python_reference(self):
        # Independent check of the library's NTT against Python big-int maths.
        import random
        q, rnd = 3329, random.Random(4)
        a = [rnd.randrange(q) for _ in range(256)]
        b = [rnd.randrange(q) for _ in range(256)]
        want = [0] * 256
        for i in range(256):
            for j in range(256):
                k, p = i + j, a[i] * b[j]
                if k < 256:
                    want[k] = (want[k] + p) % q
                else:
                    want[k - 256] = (want[k - 256] - p) % q
        lit = lambda xs: "[" + ", ".join(str(x) for x in xs) + "]"
        src = (f"use ntt\na: [mod 3329; 256] = {lit(a)}\nb: [mod 3329; 256] = {lit(b)}\n"
               "c = [0 as mod 3329; 256]\npoly_mul_ntt(a, b, c)\n"
               "loop(i in 0 ..< 256)\n    print c[i]\n")
        self.assertEqual(tj2(src), [str(x) for x in want])


class LabTests(unittest.TestCase):
    def test_lab_tests_pass_and_demos_run(self):
        for name in sorted(os.listdir(LABS)):
            if not name.endswith(".tj"):
                continue
            with self.subTest(lab=name):
                result = compiled(os.path.join(LABS, name))
                warnings = [d.message for d in result.diagnostics if d.severity == "warning"]
                self.assertEqual(warnings, [])
                out = []
                VM(result.program, write=out.append, max_steps=20_000_000).run()
                self.assertTrue(out)
                outcome = blocks.run_blocks(result, "test")
                self.assertTrue(outcome and all(r.ok for r in outcome),
                                [(r.title, r.message) for r in outcome])

    def test_length_extension_matches_python(self):
        import hashlib
        out = []
        VM(compiled(os.path.join(LABS, "1_2_length_extension.tj")).program,
           write=out.append).run()
        m = b"k3y-only-server!user=bob"
        pad = b"\x80" + b"\x00" * (64 - len(m) - 9) + (len(m) * 8).to_bytes(8, "big")
        self.assertIn(hashlib.sha256(m).hexdigest(), out[0])
        self.assertIn(hashlib.sha256(m + pad + b";admin=1").hexdigest(), out[2])
        self.assertIn("ACCEPTED", out[3])

    def test_cpa_recovers_the_key(self):
        out = []
        VM(compiled(os.path.join(LABS, "3_3_power_analysis_aes.tj")).program,
           write=out.append, max_steps=50_000_000).run()
        self.assertIn("best key guess: 3c", out[-1])


if __name__ == "__main__":
    unittest.main()
