"""Tests for stage 7: the ascii() built-in, AES-128 in 'use aes', and the
remaining labs (their printed results are checked against Python here)."""

import os
import unittest

from minicomp.c_backend import find_c_compiler
from minicomp.compiler import compile_source
from minicomp.vm import VM
from tests.helpers import EXAMPLES, messages, run_source

H = "# torjane 2\n"
LABS = os.path.join(EXAMPLES, "labs")
HAVE_CC = find_c_compiler() is not None


def lab_output(name: str) -> list:
    """Run a lab's demo on the VM and return its printed lines."""
    with open(os.path.join(LABS, name), encoding="utf-8") as f:
        result = compile_source(f.read())
    assert result.ok, [d.message for d in result.diagnostics]
    out = []
    VM(result.program, write=out.append, max_steps=20_000_000).run()
    return out


class AsciiTests(unittest.TestCase):
    def test_printable_only(self):
        # control codes (7 = bell, 27 = escape) and bytes above 126 become '.'
        src = H + "print ascii(72) + ascii(105) + ascii(7) + ascii(27) + ascii(200 as u8) + ascii(126)\n"
        self.assertEqual(run_source(src), ["Hi...~"])

    def test_type_errors(self):
        self.assertTrue(any("'ascii' cannot be used" in m
                            for m in messages(H + 'print ascii("a")\n', severity="error")))
        self.assertTrue(any("'ascii' cannot be used" in m
                            for m in messages(H + "x: big = 65\nprint ascii(x)\n", severity="error")))

    def test_user_function_named_ascii_still_wins(self):
        src = H + "function ascii(x: int) -> string\n    return \"mine\"\nprint ascii(65)\n"
        self.assertEqual(run_source(src), ["mine"])

    @unittest.skipUnless(HAVE_CC, "no C compiler")
    def test_native_matches_vm(self):
        from minicomp.bench import benchmark
        src = H + "s = \"\"\nloop(c in 0 ..< 130)\n    s = s + ascii(c)\nprint s\n"
        report = benchmark(compile_source(src), "t.tj", 10_000_000)
        self.assertTrue(report.same, report)


class AesLibraryTests(unittest.TestCase):
    def test_matches_python_cryptography(self):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ImportError:
            self.skipTest("cryptography is not installed")
        key = bytes(range(100, 116))
        block = bytes((7 * i + 3) % 256 for i in range(16))
        lst = lambda b: "[" + ", ".join(str(x) for x in b) + "]"
        src = (H + "use aes\nsbox = [0 as u8; 256]\naes_sbox_table(sbox)\n"
               f"key: bytes[16] = {lst(key)}\nb: bytes[16] = {lst(block)}\n"
               "rk = [0 as u8; 176]\naes128_expand_key(key, sbox, rk)\n"
               "aes128_encrypt(rk, sbox, b)\nloop(i in 0 ..< 16)\n    print b[i]\n")
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        want = enc.update(block) + enc.finalize()
        self.assertEqual(run_source(src), [str(x) for x in want])


class LabResultTests(unittest.TestCase):
    def test_rsa_attacks(self):
        out = "\n".join(lab_output("1_3_rsa_attacks.tj"))
        self.assertIn('"PIN 4711"', out)
        self.assertIn('"meet at the old mill at 9pm, ok"', out)
        self.assertIn("gcd = 213336319294994208394315793924870802541", out)
        self.assertIn("d = 936939191989039019", out)

    def test_nonce_reuse(self):
        out = lab_output("1_4_nonce_reuse.tj")
        self.assertIn("recovered key:     3455969377853197007385141301933594104", out)
        self.assertTrue(out[-1].endswith("valid: true"))

    def test_lwe(self):
        out = lab_output("2_1_lwe.tj")
        self.assertTrue(out[1].endswith("right: true"))           # no errors: elimination works
        self.assertIn("right: false", out[2])                     # with errors it fails
        self.assertIn("right: true", out[3])                      # brute force works

    def test_decryption_failures(self):
        out = lab_output("2_4_decryption_failures.tj")
        self.assertIn("failures 0 of 40", out[1])                 # real ML-KEM-512
        too_greedy = int(out[3].split("failures ")[1].split(" ")[0])
        self.assertGreater(too_greedy, 5)

    def test_lattice_reduction_finds_private_key(self):
        out = "\n".join(lab_output("2_5_lattice_reduction.tj"))
        self.assertIn("(54364196807761, 555914517578368)", out)
        self.assertIn("m = 328081237461496", out)

    def test_cache_attack(self):
        out = lab_output("3_2_cache_attack.tj")
        self.assertIn("16 of 16", out[0])

    def test_rsa_crt_fault_factors_n(self):
        p = 80934121466274582310392575440465586396378492152154208089948514411160624844393
        self.assertIn(f"gcd(s'^e - m, n) = {p}", lab_output("3_4_rsa_crt_fault.tj"))

    def test_aes_trace_matches_fips197(self):
        out = lab_output("4_1_spn_and_aes.tj")
        self.assertTrue(any(line.endswith("3925841d02dc09fbdc118597196a0b32")
                            and "round 10" in line for line in out))

    def test_modes(self):
        out = lab_output("4_2_modes.tj")
        self.assertIn('"Our new door code is 4-9-1-7, please do not write it down!"', out[-1])

    def test_padding_oracle(self):
        out = lab_output("4_3_padding_oracle.tj")
        self.assertIn('"user=bob;role=guest"', out[1])

    def test_differential_linear(self):
        out = lab_output("4_4_differential_linear.tj")
        self.assertTrue(out[-1].endswith("00000e05") and out[-2].endswith("00000e05"))

    def test_lab_index_lists_every_lab(self):
        with open(os.path.join(LABS, "README.md"), encoding="utf-8") as f:
            index = f.read()
        for name in os.listdir(LABS):
            if name.endswith(".tj"):
                self.assertIn(f"`{name}`", index)
        self.assertNotIn("| later |", index)


if __name__ == "__main__":
    unittest.main()
