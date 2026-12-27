"""Tests for milestone M1: fixed-width integers, bit operations, arrays,
bytecode format v2, and the C backend (with differential testing)."""

import hashlib
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest

from minicomp import codegen as op
from minicomp.bench import benchmark
from minicomp.bytecode_format import BytecodeError, assemble, decode, load
from minicomp.c_backend import c_string_literal, find_c_compiler, generate_c
from minicomp.compiler import compile_source
from minicomp.errors import DiagnosticBag, MiniRuntimeError
from minicomp.lexer import Lexer
from minicomp.vm import VM
from tests.helpers import example, messages, run_source

HAVE_CC = find_c_compiler() is not None
ROOT = os.path.join(os.path.dirname(__file__), "..")


def errors(src):
    return messages(src, severity="error")


def sha256_chain(n: int) -> tuple:
    h = hashlib.sha256(b"abc").digest()
    first = h.hex()
    for _ in range(n):
        h = hashlib.sha256(h).digest()
    return first, h.hex()


# =========================================================================
class LiteralTests(unittest.TestCase):
    def tokens(self, text):
        bag = DiagnosticBag()
        toks = Lexer(text, bag).tokenize()
        return [t.value for t in toks if t.kind == "INT"], bag

    def test_hex_binary_and_underscores(self):
        values, bag = self.tokens("0xff 0b1010 1_000_000 0xFFFF_FFFF")
        self.assertFalse(bag.has_errors)
        self.assertEqual(values, [255, 10, 1_000_000, 0xFFFFFFFF])

    def test_malformed_numbers_are_errors(self):
        for text in ("0x", "12abc", "0b102", "0xfffffffffffffffff"):
            _, bag = self.tokens(text)
            self.assertTrue(bag.has_errors, text)


# =========================================================================
class TypeCheckTests(unittest.TestCase):
    def test_literals_adapt_to_context(self):
        self.assertEqual(errors("let a: u8 = 255; let b: u32 = a as u32 + 1; print(b);"), [])

    def test_constant_expressions_adapt_like_literals(self):
        self.assertEqual(run_source("let x: u32 = 5; let y: u32 = x + 2 * 3; print(y);"
                                    "let m: u32 = ~0; print(m); let q: u64 = 1 << 40; print(q);"),
                         ["11", "4294967295", str(1 << 40)])
        result = compile_source("let b: u8 = 200 + 100;")
        self.assertTrue(any(d.hint and "300 does not fit in u8" in d.hint
                            for d in result.diagnostics))

    def test_literal_must_fit(self):
        self.assertTrue(any("cannot assign" in e for e in errors("let a: u8 = 256;")))

    def test_integer_types_never_mix(self):
        errs = errors("let a: u32 = 1; let b: u64 = 2; print(a + b);")
        self.assertTrue(any("cannot be applied to u32 and u64" in e for e in errs))
        hints = [d.hint for d in compile_source("let a: u32 = 1; let b: u64 = 2; print(a + b);")
                 .diagnostics if d.hint]
        self.assertTrue(any("as u32" in h for h in hints))

    def test_unsigned_cannot_be_negated(self):
        self.assertTrue(errors("let a: u32 = 1; print(-a);"))
        self.assertTrue(errors("let a: u32 = -1;"))

    def test_bool_and_int_operators_are_separate(self):
        self.assertTrue(errors("print(not 5);"))
        self.assertTrue(errors("print(~true);"))
        self.assertTrue(errors("print(true & false);"))

    def test_array_rules(self):
        cases = {
            "fn f() -> [u8; 2] { let a = [1 as u8, 2]; return a; }": "cannot return an array",
            "print([1, 2][0]);": "array literals can only be used",
            "let a = [1, 2]; let b = [1, 2]; print(a == b);": "cannot be compared",
            "let a = [1, 2]; print(a[true]);": "index must be an integer",
            'let a: [string; 2] = ["x", "y"];': "arrays cannot hold string",
            "let a: [u8; 2] = [1, 2, 3];": "cannot assign",
            "let a = 5; a[0] = 1;": "not an array",
            "let a = [0; 0];": "between 1 and",
        }
        for src, expected in cases.items():
            errs = errors(src)
            self.assertTrue(any(expected in e for e in errs), f"{src}: {errs}")

    def test_builtin_checks(self):
        self.assertTrue(errors("print(rotl(5, 1));"))               # int is not unsigned
        self.assertTrue(errors("let a: u32 = 1; let n: u8 = 1; print(rotl(a, n));"))
        self.assertTrue(errors('print(hex("ff"));'))
        self.assertEqual(errors("let a: u32 = 1; print(rotl(a, 3));"), [])

    def test_precedence_bitwise_binds_tighter_than_comparison(self):
        # In C, 'x & 1 == 0' means 'x & (1 == 0)'. Torjane reads it as (x & 1) == 0.
        self.assertEqual(run_source("let x = 6; print(x & 1 == 0);"), ["true"])


# =========================================================================
class SemanticsTests(unittest.TestCase):
    def test_unsigned_wraps(self):
        out = run_source("""
            let a: u8 = 250;  print(a + 10);
            let b: u32 = 0;   print(b - 1);
            let c: u64 = 0xffffffffffffffff; print(c * c);
            let d: u32 = 0x10000; print(d * d);
        """)
        self.assertEqual(out, ["4", "4294967295", "1", "0"])

    def test_int_still_checks_overflow(self):
        with self.assertRaises(MiniRuntimeError):
            run_source("let x = 9223372036854775807; print(x << 1);")

    def test_unsigned_division_of_large_values(self):
        self.assertEqual(run_source("let a: u64 = 0xffffffffffffffff; print(a / 3);"),
                         [str((2 ** 64 - 1) // 3)])

    def test_shifts_rotations_and_hex(self):
        out = run_source("""
            let x: u32 = 0x12345678;
            print(hex(x << 4)); print(hex(x >> 28)); print(hex(~x));
            print(hex(rotl(x, 8))); print(hex(rotr(x, 8))); print(hex(rotl(x, 40)));
            print(hex(255 as u8)); print(hex(-1)); print(-16 >> 2);
        """)
        self.assertEqual(out, ["23456780", "00000001", "edcba987", "34567812", "78123456",
                               "34567812", "ff", "ffffffffffffffff", "-4"])

    def test_bad_shift_amount_is_a_runtime_error(self):
        for src in ("let x: u32 = 1; let n: u32 = 32; print(x << n);",
                    "let x = 1; let n = -1; print(x >> n);"):
            with self.assertRaises(MiniRuntimeError) as ctx:
                run_source(src)
            self.assertIn("shift amount", str(ctx.exception))

    def test_casts(self):
        out = run_source("""
            print(300 as u8); print(-1 as u32); print(0xffffffffffffffff as int);
            print(true as u8); let big: u64 = 0x1_0000_0001; print(big as u32);
        """)
        self.assertEqual(out, ["44", "4294967295", "-1", "1", "1"])

    def test_arrays_bounds_checked(self):
        with self.assertRaises(MiniRuntimeError) as ctx:
            run_source("let a = [1, 2, 3]; let i = 3; print(a[i]);")
        self.assertIn("index 3 is out of bounds for length 3", str(ctx.exception))
        with self.assertRaises(MiniRuntimeError):
            run_source("let a = [1, 2, 3]; let i = -1; a[i] = 0;")

    def test_arrays_reference_and_copy_semantics(self):
        out = run_source("""
            fn set_first(a: [int; 3], v: int) { a[0] = v; }
            fn replace(a: [int; 3]) { a = [7, 8, 9]; }
            let x = [1, 2, 3];
            let y = x;            // a copy
            set_first(x, 100);    // passed by reference: changes x only
            print(x); print(y);
            replace(y);           // assigning to a parameter fills the caller's array
            print(y);
            x = [x[1], x[0], x[2]];   // the right side reads the old x
            print(x); print(len(x));
        """)
        self.assertEqual(out, ["[100, 2, 3]", "[1, 2, 3]", "[7, 8, 9]", "[2, 100, 3]", "3"])

    def test_sha256_example_is_correct(self):
        first, chained = sha256_chain(200)
        out = run_source(example("sha256.tj"))
        self.assertEqual(out[0], "sha256(abc) = " + first)
        self.assertEqual(out[1], "after 200 more rounds: " + chained)

    def test_collision_example_finds_a_real_collision(self):
        out = run_source(example("collision16.tj"))
        a = int(out[1].split("(")[1].split(")")[0])
        b = int(out[2].split("(")[1].split(")")[0])

        def fnv(x):
            h = 0x811C9DC5
            for i in range(4):
                h = ((h ^ ((x >> (8 * i)) & 0xFF)) * 0x01000193) & 0xFFFFFFFF
            return (h ^ (h >> 16)) & 0xFFFF
        self.assertNotEqual(a, b)
        self.assertEqual(fnv(a), fnv(b))


# =========================================================================
def random_program(rng: random.Random, n_exprs: int = 25) -> str:
    """Random integer expressions over every integer type (for fuzzing)."""
    types = ["int", "u8", "u32", "u64"]

    def lit(t):
        if t == "int":
            return str(rng.choice([0, 1, -1, 7, 63, 255, 2 ** 31, -(2 ** 40), 2 ** 62,
                                   rng.randint(-2 ** 63 + 1, 2 ** 63 - 1)]))
        w = {"u8": 8, "u32": 32, "u64": 64}[t]
        v = rng.choice([0, 1, 7, w - 1, w, (1 << w) - 1, rng.randint(0, (1 << w) - 1)])
        return f"({v} as {t})" if v < 2 ** 63 else str(v)

    def gen(t, depth):
        if depth == 0 or rng.random() < 0.25:
            return rng.choice([lit(t), "a_" + t, "b_" + t])
        kind = rng.choice(["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "~", "rot", "as"])
        if kind == "~":
            return f"(~{gen(t, depth - 1)})"
        if kind == "as":
            return f"({gen(rng.choice(types), depth - 1)} as {t})"
        if kind == "rot" and t != "int":
            return f"{rng.choice(['rotl', 'rotr'])}({gen(t, depth - 1)}, {gen(t, depth - 1)})"
        if kind == "rot":
            kind = "+"
        if kind in ("<<", ">>"):
            amount = rng.randint(0, 70 if rng.random() < 0.1 else 7)
            return f"({gen(t, depth - 1)} {kind} ({amount} as {t}))"
        return f"({gen(t, depth - 1)} {kind} {gen(t, depth - 1)})"

    lines = []
    for t in types:
        lines += [f"let a_{t}: {t} = {lit(t)};", f"let b_{t}: {t} = {lit(t)};"]
    lines += [f"print(hex({gen(rng.choice(types), 3)}));" for _ in range(n_exprs)]
    return "\n".join(lines)


def vm_outcome(result):
    out = []
    try:
        VM(result.program, write=out.append).run()
        return out, None
    except MiniRuntimeError as exc:
        return out, str(exc)


class OptimizerFuzzTests(unittest.TestCase):
    def test_constant_folding_matches_the_vm(self):
        """The optimizer folds with its own code; it must agree with the VM."""
        rng = random.Random(2026)
        for _ in range(60):
            src = random_program(rng)
            optimized = compile_source(src, optimize=True)
            plain = compile_source(src, optimize=False)
            self.assertEqual(vm_outcome(optimized), vm_outcome(plain), src)


# =========================================================================
class BytecodeV2Tests(unittest.TestCase):
    def test_round_trip_keeps_behaviour(self):
        program = compile_source(example("sha256.tj")).program
        loaded, _ = load(assemble(program))
        out = []
        VM(loaded, write=out.append).run()
        self.assertEqual(out[0].split()[-1], sha256_chain(0)[0])

    def test_u64_constants_survive(self):
        program = compile_source("print(0xffffffffffffffff);").program
        out = []
        VM(load(assemble(program))[0], write=out.append).run()
        self.assertEqual(out, [str(2 ** 64 - 1)])

    def _find(self, blob: bytes, opcode: int) -> int:
        # The first instruction is right after the header in these tiny programs;
        # search for the opcode byte followed by a plausible operand instead.
        return blob.index(bytes([opcode]))

    def test_verifier_rejects_bad_typed_operands(self):
        blob = bytearray(assemble(compile_source("let a: u32 = 5; print(a + a);").program))
        pos = blob.index(bytes([op.ADD_U, 5]))      # ADD_U u32
        blob[pos + 1] = 1                           # ADD_U with type 'int' is invalid
        with self.assertRaises(BytecodeError):
            decode(bytes(blob))

    def test_verifier_rejects_huge_arrays(self):
        blob = bytearray(assemble(compile_source("let a = [0; 4]; print(a);").program))
        pos = blob.index(bytes([op.ARRAY_FILL]) + struct.pack("<I", 4))
        blob[pos + 1:pos + 5] = struct.pack("<I", 10 ** 9)   # memory-exhaustion attempt
        with self.assertRaises(BytecodeError):
            decode(bytes(blob))

    def test_type_confusion_is_a_clean_error(self):
        # Swap INDEX's operands' meaning: index an int.  The verifier only
        # checks stack depth, so the VM itself must fail safely.
        blob = bytearray(assemble(compile_source("let a = [1, 2]; let i = 0; print(a[i]);")
                                  .program))
        program, _ = load(bytes(blob))
        code = program.main.code
        # Replace 'LOAD a' (first load before INDEX) with 'LOAD i' -> int[int]
        idx = next(k for k, (o, _, _) in enumerate(code) if o == op.INDEX)
        o, arg, line = code[idx - 2]
        code[idx - 2] = (o, code[idx - 1][1], line)
        with self.assertRaises(MiniRuntimeError) as ctx:
            VM(program, write=lambda s: None).run()
        self.assertIn("corrupt bytecode", str(ctx.exception))

    def test_version_1_files_still_load(self):
        blob = bytearray(assemble(compile_source(example("fib.tj")).program))
        blob[4] = 1                                   # version byte
        out = []
        VM(load(bytes(blob))[0], write=out.append).run()
        self.assertEqual(out, run_source(example("fib.tj")))

    def test_version_1_rejects_new_opcodes(self):
        blob = bytearray(assemble(compile_source("let a: u32 = 5; print(a + a);").program))
        blob[4] = 1
        with self.assertRaises(BytecodeError):
            decode(bytes(blob))


# =========================================================================
class CStringSafetyTests(unittest.TestCase):
    def test_c_string_literal_cannot_break_out(self):
        nasty = 'a"b\\c\n*/ ??= \x00 é'
        lit = c_string_literal(nasty)
        body = lit[1:-1]
        self.assertTrue(lit.startswith('"') and lit.endswith('"'))
        self.assertNotIn('"', body)
        self.assertNotIn("\n", body)
        self.assertNotIn("??", body)
        self.assertTrue(all(32 <= ord(c) < 127 for c in body))


@unittest.skipUnless(HAVE_CC, "no C compiler installed")
class NativeBackendTests(unittest.TestCase):
    def check_same(self, src, name="test.tj", max_steps=50_000_000):
        result = compile_source(src)
        self.assertTrue(result.ok, [d.message for d in result.diagnostics])
        report = benchmark(result, name, max_steps)
        self.assertEqual(report.problems, [], src)
        self.assertTrue(report.same)
        return report

    def test_examples_match_the_vm(self):
        for name in ("hello.tj", "fib.tj", "features.tj", "runtime_error.tj",
                     "security_issues.tj", "sha256.tj", "collision16.tj"):
            with self.subTest(name=name):
                self.check_same(example(name), name)

    def test_sha256_native_is_correct(self):
        report = self.check_same(example("sha256.tj"))
        self.assertEqual(report.native.lines[1].split()[-1], sha256_chain(200)[1])

    def test_runtime_errors_match(self):
        for src in ("let a = [1, 2]; let i = 2; print(a[i]);",
                    "let x: u32 = 1; let n: u32 = 40; print(x << n);",
                    "let x = 9223372036854775807; print(x + 1);",
                    "let m = -9223372036854775807 - 1; let z = -1; print(m / z);",
                    "fn f(n: int) -> int { return f(n + 1); } print(f(0));",
                    "let a: u64 = 5; let z: u64 = 0; print(a % z);"):
            with self.subTest(src=src):
                report = self.check_same(src)
                self.assertIsNotNone(report.native.error)

    def test_left_to_right_evaluation(self):
        # Both operands print: C alone would not guarantee this order.
        self.check_same("""
            fn say(x: int) -> int { print(x); return x; }
            print(say(1) + say(2));
            print(say(3) * say(4) - say(5));
            let a = [0, 0];
            a[say(1)] = say(7);
        """)

    def test_hostile_names_and_strings(self):
        # Identifiers that are C keywords / libc names, Unicode names, and
        # strings full of C syntax must all compile and behave the same.
        self.check_same('''
            fn printf(char: int, static: int) -> int { return char + static; }
            fn main() -> string { return "*/ \\" \\\\ ??= #include <x> \\n done"; }
            let malloc = printf(1, 2);
            let mc_trap = 5;
            let café = "naïve ✓";
            print(malloc + mc_trap); print(main()); print(café); print(len(café));
        ''', name='evil"name\n.tj')

    def test_random_programs_match(self):
        rng = random.Random(7)
        for _ in range(4):
            self.check_same(random_program(rng, 40))

    def test_cli_native_and_emit_c(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "hello")
            cfile = os.path.join(tmp, "hello.c")
            env = dict(os.environ, PYTHONPATH=os.path.abspath(ROOT))
            src = os.path.join(ROOT, "examples", "hello.tj")
            subprocess.run([sys.executable, "-m", "minicomp", "emit-c", src, "-o", cfile],
                           check=True, capture_output=True, env=env)
            with open(cfile, encoding="utf-8") as f:
                self.assertRegex(f.read(), r'#line \d+ "hello\.tj"')
            proc = subprocess.run([sys.executable, "-m", "minicomp", "native", src, "-o", exe,
                                   "--run", "--quiet"], capture_output=True, text=True, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "\n".join(run_source(example("hello.tj"))))


if __name__ == "__main__":
    unittest.main()
