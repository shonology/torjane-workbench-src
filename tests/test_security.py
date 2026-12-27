"""Tests for the static security analyzer and the bytecode loader/verifier."""

import random
import struct
import unittest

from minicomp.analyzer import RULES
from minicomp.bytecode_format import BytecodeError, assemble, decode, load
from minicomp.compiler import compile_source
from minicomp.disassembler import disassemble_bytes
from tests.helpers import example, messages


def rules(src):
    found = set()
    for m in messages(src, phase="security"):
        found.add(m[1:7])          # "[SEC001 ..." -> "SEC001"
    return found


class AnalyzerTests(unittest.TestCase):
    def test_every_rule_fires_on_the_demo(self):
        self.assertEqual(rules(example("security_issues.tj")),
                         set(RULES))     # all SEC001 ... SEC016

    def test_no_false_positives_on_clean_examples(self):
        for name in ("fib.tj", "features.tj", "hello.tj"):
            self.assertEqual(rules(example(name)), set(), name)

    def test_division_guards(self):
        guarded = [
            "fn f(a: int, b: int) -> int { if b == 0 { return 0; } return a / b; }",
            "fn f(a: int, b: int) -> int { if b != 0 { return a / b; } return 0; }",
            "fn f(a: int, b: int) -> bool { return b > 0 and a / b > 1; }",
            "fn f(a: int, b: int) -> bool { return b == 0 or a / b > 1; }",
        ]
        for src in guarded:
            self.assertNotIn("SEC001", rules(src + " print(f(1, 1));"), src)
        self.assertIn("SEC001", rules("fn f(a: int, b: int) -> int { return a / b; } print(f(1,1));"))

    def test_reassignment_removes_guard(self):
        src = ("fn f(a: int, b: int) -> int { if b == 0 { return 0; } b = b - 1; return a / b; }"
               " print(f(1, 2));")
        self.assertIn("SEC001", rules(src))


class BytecodeTests(unittest.TestCase):
    def blob(self):
        return assemble(compile_source(example("features.tj")).program)

    def test_round_trip(self):
        program, functions = load(self.blob())
        self.assertEqual(len(functions), 3)
        listing = disassemble_bytes(functions, example("features.tj"))
        self.assertIn("XREF", listing)
        self.assertIn("loop back-edge", listing)

    def test_rejects_bad_magic_and_truncation(self):
        data = self.blob()
        for bad in (b"EVIL" + data[4:], data[:-3], data + b"\x00"):
            with self.assertRaises(BytecodeError):
                decode(bad)

    def test_rejects_stack_underflow(self):
        # Hand-made <main>: a single ADD then HALT -> pops from an empty stack.
        code = bytes([4, 27])
        blob = (b"MINI" + struct.pack("<BH", 1, 1) + b"\x06<main>" + struct.pack("<BBH", 0, 0, 0)
                + struct.pack("<H", 0) + struct.pack("<I", len(code)) + code
                + struct.pack("<I", 0))
        with self.assertRaises(BytecodeError) as ctx:
            decode(blob)
        self.assertIn("underflow", str(ctx.exception))

    def test_fuzzing_never_crashes_the_loader(self):
        # Flip random bytes: the loader must either accept the file or raise
        # BytecodeError - never an unexpected Python exception.
        data = bytearray(self.blob())
        rng = random.Random(1234)
        for _ in range(2000):
            mutated = bytearray(data)
            for _ in range(rng.randint(1, 4)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            try:
                decode(bytes(mutated))
            except BytecodeError:
                pass


if __name__ == "__main__":
    unittest.main()
