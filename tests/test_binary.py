"""Tests of the Binary view (minicomp/binary.py).

Small programs are compiled on the fly: a hardened and a weak Linux ELF with
gcc, and a Windows PE with the MinGW cross compiler.  Tests skip when a
compiler or a parser package is missing, so the suite still runs anywhere."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from minicomp import binary
from minicomp.cli import main as cli_main

FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"          # matches the AWS key pattern; not a real key
PROGRAM = r'''
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
const char *setting = "api_key=sk_test_0123456789abcdef";   /* fake test key, gitleaks:allow */
const char *cloud = "%s";
int main(int argc, char **argv) {
    char buf[16];
    if (argc > 1) strcpy(buf, argv[1]);
    printf("%%s %%s %%s\n", buf, setting, cloud);
    return system("true");
}
''' % FAKE_KEY

WIPE = r'''
#include <string.h>
int use(const char *p);
int check(void) {              /* line 4 */
    char buf[64];
    int r = use(buf);
    memset(buf, 0, sizeof buf); /* line 7: dead store, removed at -O2 */
    return r;
}
void check_safe(void) {
    char buf[64];
    use(buf);
    volatile char *p = buf;      /* a volatile loop survives -O2 */
    for (unsigned i = 0; i < sizeof buf; i++) p[i] = 0;
}
void fill(char *out) { memset(out, 0, 32); }   /* caller can see it: kept */
'''


def _have(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


def _compile(cc, src, out, flags):
    proc = subprocess.run([cc, *flags, src, "-o", out], capture_output=True, timeout=120)
    return proc.returncode == 0


@unittest.skipUnless(_have("elftools") and _have("pefile"), "pip install pyelftools pefile")
class BinaryViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mc-bin-test-")
        cls.src = os.path.join(cls.tmp, "prog.c")
        with open(cls.src, "w") as f:
            f.write(PROGRAM)
        cls.samples = {}
        gcc = shutil.which("gcc")
        if gcc:
            hard = os.path.join(cls.tmp, "hard")
            weak = os.path.join(cls.tmp, "weak")
            if _compile(gcc, cls.src, hard, ["-O2", "-D_FORTIFY_SOURCE=2", "-fPIE", "-pie",
                                             "-fstack-protector-strong",
                                             "-Wl,-z,relro,-z,now"]):
                cls.samples["hard"] = hard
            if _compile(gcc, cls.src, weak, ["-O0", "-fno-stack-protector", "-no-pie",
                                             "-z", "execstack", "-Wl,-z,norelro"]):
                cls.samples["weak"] = weak
        mingw = shutil.which("x86_64-w64-mingw32-gcc")
        if mingw:
            exe = os.path.join(cls.tmp, "prog.exe")
            if _compile(mingw, cls.src, exe, ["-O2"]):
                cls.samples["pe"] = exe

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def sample(self, name):
        if name not in self.samples:
            self.skipTest(f"could not build the {name} sample (compiler missing)")
        return self.samples[name]

    @staticmethod
    def status(report):
        return {c.name: c.status for c in report.checks}

    # ---------------------------------------------------------------- ELF
    def test_hardened_elf_passes(self):
        r = binary.analyze_binary(self.sample("hard"))
        self.assertEqual((r.error, r.format, r.kind), ("", "ELF", "executable"))
        st = self.status(r)
        for name in ("NX", "PIE", "RELRO", "Canary", "FORTIFY"):
            self.assertEqual(st[name], "yes", name)
        self.assertFalse([f for f in r.findings if f.cwe == "CWE-693"])

    def test_weak_elf_fails(self):
        r = binary.analyze_binary(self.sample("weak"))
        st = self.status(r)
        self.assertEqual(st["NX"], "no")
        self.assertEqual(st["PIE"], "no")
        self.assertEqual(st["RELRO"], "no")
        self.assertEqual(st["Canary"], "no")
        rules = {f.rule for f in r.findings}
        self.assertTrue({"BIN001", "BIN002", "BIN003", "BIN004"} <= rules)
        risky = {f.where for f in r.findings if f.rule == "BIN008"}
        self.assertIn("import strcpy", risky)
        self.assertIn("import system", risky)

    # ---------------------------------------------------------------- PE
    def test_pe_checks(self):
        r = binary.analyze_binary(self.sample("pe"))
        self.assertEqual((r.error, r.format, r.bits), ("", "PE", 64))
        st = self.status(r)
        self.assertIn(st["ASLR"], ("yes", "partial"))
        self.assertIn("DEP/NX", st)
        self.assertEqual(st["CFG"], "no")             # MinGW cannot make CFG
        self.assertIn("strcpy", r.imports)

    # ---------------------------------------------------------------- secrets
    def test_secrets_found_and_redacted(self):
        for name in ("hard", "pe"):
            if name not in self.samples:
                continue
            r = binary.analyze_binary(self.samples[name])
            secrets = [f for f in r.findings if f.rule == "BIN009"]
            labels = " ".join(f.message for f in secrets)
            self.assertIn("AWS access key", labels)
            self.assertIn("password or key in a setting", labels)
            text = r.to_json() + binary.format_report(r)
            # The report must never contain the secret values themselves.
            self.assertNotIn(FAKE_KEY, text)
            self.assertNotIn("sk_test_0123456789abcdef", text)   # fake test key, gitleaks:allow

    def test_utf16_secret(self):
        data = b"\x00" * 64 + "password=Winter2026!".encode("utf-16-le") + b"\x00" * 8
        r = binary.BinaryReport("mem")
        binary._scan_secrets(data, r)
        self.assertEqual(len(r.findings), 1)
        self.assertNotIn("Winter2026", r.findings[0].message)

    def test_redact(self):
        self.assertEqual(binary.redact("abcdefgh"), "abcd…(8 chars)")
        self.assertEqual(binary.redact("abc"), "…")

    # ---------------------------------------------------------------- robustness
    def test_bad_inputs_do_not_crash(self):
        cases = {"text": b"hello world, not a program",
                 "truncated_elf": b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
                 "truncated_pe": b"MZ" + b"\x00" * 30}
        if "hard" in self.samples:
            with open(self.samples["hard"], "rb") as f:
                cases["cut_elf"] = f.read()[:300]
        for name, data in cases.items():
            path = os.path.join(self.tmp, name)
            with open(path, "wb") as f:
                f.write(data)
            r = binary.analyze_binary(path)
            self.assertTrue(r.error, name)

    def test_disassemble(self):
        if not _have("capstone"):
            self.skipTest("pip install capstone")
        text = binary.disassemble_symbol(self.sample("weak"), "main")
        self.assertIn("main at 0x", text)
        self.assertIn("ret", text)
        with self.assertRaises(binary.BinaryError):
            binary.disassemble_symbol(self.sample("weak"), "no_such_function")

    def test_cli_exit_codes(self):
        self.assertEqual(cli_main(["binary", self.sample("weak"), "--json"]), 2)
        self.assertEqual(cli_main(["binary", self.src]), 3)          # C text, not a program


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class RemovedWipeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mc-wipe-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "wipe.c")
        with open(self.path, "w") as f:
            f.write(WIPE)

    def test_dead_store_is_found(self):
        removed, error = binary.find_removed_wipes(self.path)
        self.assertEqual(error, "")
        self.assertEqual([(r.function, r.line) for r in removed], [("check", 7)])

    def test_findings_merge_and_cli(self):
        from minicomp.findings import analyze_source
        a = analyze_source(self.path, WIPE, binary=True)
        wipes = [f for f in a.findings if f.rule == "BIN010"]
        self.assertEqual([(f.line, f.function, f.evidence) for f in wipes],
                         [(7, "check", ["binary"])])
        self.assertEqual(cli_main(["binary-diff", self.path]), 2)
        self.assertEqual(cli_main(["binary-diff", self.path, "-I", "bad;rm -rf"]), 3)

    def test_compile_error_reported(self):
        with open(self.path, "w") as f:
            f.write("int main( {")
        removed, error = binary.find_removed_wipes(self.path)
        self.assertEqual(removed, [])
        self.assertIn("does not compile", error)


class WorkbenchBinaryTest(unittest.TestCase):
    def test_open_binary_shows_report(self):
        if not (shutil.which("gcc") and _have("elftools") and _have("pefile")):
            self.skipTest("needs gcc, pyelftools, pefile")
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception as exc:
            self.skipTest(f"no GUI available: {exc}")
        self.addCleanup(root.destroy)
        from minicomp import workbench
        from tests.test_workbench import wait
        tmp = tempfile.mkdtemp(prefix="mc-wb-bin-")
        self.addCleanup(shutil.rmtree, tmp, True)
        src, exe = os.path.join(tmp, "p.c"), os.path.join(tmp, "p")
        with open(src, "w") as f:
            f.write("int main(void){return 0;}\n")
        self.assertTrue(_compile("gcc", src, exe, ["-O0"]))
        wb = workbench.Workbench(root, None)
        root.update()
        wb._open_path(exe)                       # a program is analysed, not opened as text
        wait(wb, root)
        self.assertIn("Hardening:", wb.reports.get("1.0", "end"))
        self.assertEqual(wb.editor.get("1.0", "end-1c").count("\x7fELF"), 0)
        # C file in the editor: the Binary button runs the -O0/-O2 wipe check.
        c_path = os.path.join(tmp, "wipe.c")
        with open(c_path, "w") as f:
            f.write(WIPE)
        wb._open_path(c_path)
        wb.binary_view()
        wait(wb, root, 120)
        self.assertIn("line 7 in check()", wb.reports.get("1.0", "end"))


if __name__ == "__main__":
    unittest.main()
