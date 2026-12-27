"""
cli.py - Command-line interface.

    python -m minicomp run    prog.tj            compile and run (also runs .mbc files)
    python -m minicomp check  prog.tj --ai       errors + security warnings, AI explains them
    python -m minicomp build  prog.tj -o prog.mbc   write a binary bytecode file
    python -m minicomp disasm prog.mbc --ai        Ghidra-style listing, AI annotates it
    python -m minicomp emit-c prog.tj -o prog.c  translate to readable C (with #line)
    python -m minicomp native prog.tj -o prog    build a native executable with GCC/Clang
    python -m minicomp native prog.tj --run      ... and run it  (--sanitize: ASan+UBSan)
    python -m minicomp bench  prog.tj            VM vs native: timing + output cross-check
    python -m minicomp risk   prog.tj            rank functions by exploit risk (factor model)
    python -m minicomp risk   prog.tj --history  ... re-priced at each attack-technique date
    python -m minicomp check-c file.c            security checks on REAL C (libclang)
    python -m minicomp prove  prog.tj            prove contracts for ALL inputs (Z3)
    python -m minicomp findings prog.tj --prove  every tool's findings, merged
    python -m minicomp workbench [prog.tj]       the security workbench window
    python -m minicomp agent  prog.tj "question" local AI agent (Ollama), read-only tools
    python -m minicomp probe --lab               PQC TLS handshake probe (local test server)
    python -m minicomp clean [--yes]             list / delete agent logs and caches
    ... and binary, binary-diff, backtest, risk-repo, cps-experiment, timing,
    test, experiment, convert: see `python -m minicomp --help` and docs/GUIDE.md.

AI options (any command):  --ai  --backend {auto,claude,ollama,offline}  --no-ai-cache

Exit codes: 0 success, 1 compile error, 2 runtime error, 3 bad input/usage.
"""

import argparse
import subprocess
import os
import re
import sys
import time

from . import ai_assist, banner
from .bench import benchmark, format_report, native_error_diagnostic, run_native
from .c_backend import build_native, generate_c
from .bytecode_format import BytecodeError, assemble, decode, load, to_program
from .compiler import MAX_SOURCE_BYTES, compile_source
from .disassembler import disassemble_bytes
from .errors import MiniRuntimeError
from .vm import VM


def _err(*parts) -> None:
    print(*parts, file=sys.stderr)


def _read_file(path: str, binary: bool):
    """Read an input file safely: must be a regular file under the size limit."""
    if not os.path.isfile(path):
        raise ValueError(f"'{path}' is not a file")
    if os.path.getsize(path) > MAX_SOURCE_BYTES * 16:
        raise ValueError(f"'{path}' is too large")
    if binary:
        with open(path, "rb") as f:
            return f.read()
    with open(path, "r", encoding="utf-8") as f:     # raises on invalid UTF-8
        return f.read()


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _ai_print(title: str, result) -> None:
    backend, answer = result
    _err(f"\n--- {title} [{backend}] (AI can be wrong; the compiler output is authoritative) ---")
    _err(answer)


def _month(text: str) -> str:
    """argparse type for --as-of: a month written YYYY-MM (validated, so the
    string comparison with technique dates is always meaningful)."""
    import re
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", text):
        raise argparse.ArgumentTypeError("use the form YYYY-MM, e.g. 2017-12")
    return text


def build_arg_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("file", help="a .tj source file (or .mbc bytecode for run/disasm)")
    common.add_argument("--ai", action="store_true",
                        help="ask the AI assistant to explain (sends code to the chosen backend)")
    common.add_argument("--backend", choices=["auto", "claude", "ollama", "offline"],
                        default=None, help="AI backend (default: $MINICOMP_AI_BACKEND or auto)")
    common.add_argument("--no-ai-cache", action="store_true", help="ignore cached AI answers")
    common.add_argument("--no-optimize", action="store_true", help="disable the optimizer")
    common.add_argument("--stats", action="store_true", help="show timings")

    p = argparse.ArgumentParser(prog="minicomp",
                                description="Torjane compiler with security analysis, "
                                            "a Ghidra-style disassembler and AI explanations")
    sub = p.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", parents=[common], help="compile and run")
    run.add_argument("--max-steps", type=_positive_int, default=10_000_000,
                     help="VM instruction limit (default 10,000,000)")
    run.add_argument("--quiet", action="store_true",
                     help="hide the green 'Program executing' banner")
    sub.add_parser("check", parents=[common], help="compile + security analysis only")
    build = sub.add_parser("build", parents=[common], help="write a .mbc bytecode file")
    build.add_argument("-o", "--output", help="output path (default: FILE with .mbc)")
    dis = sub.add_parser("disasm", parents=[common], help="Ghidra-style disassembly listing")
    dis.add_argument("--source", help="original .tj file, for source-line comments")
    dis.add_argument("-o", "--output", help="also save the listing to this file")
    emit = sub.add_parser("emit-c", parents=[common], help="translate to C source code")
    emit.add_argument("-o", "--output", help="write the C code here (default: print it)")
    native = sub.add_parser("native", parents=[common],
                            help="build a native executable through C (needs GCC or Clang)")
    native.add_argument("-o", "--output", help="executable path (default: FILE without .tj)")
    native.add_argument("--run", action="store_true", help="run the program after building")
    native.add_argument("--sanitize", action="store_true",
                        help="build with AddressSanitizer + UndefinedBehaviorSanitizer")
    native.add_argument("--keep-c", action="store_true", help="keep the generated .c file")
    native.add_argument("--cc", help="C compiler to use (default: $CC, cc, gcc, clang)")
    native.add_argument("--quiet", action="store_true", help="hide the banner when running")
    bench = sub.add_parser("bench", parents=[common],
                           help="run on the VM and natively; compare output and speed")
    bench.add_argument("--max-steps", type=_positive_int, default=100_000_000,
                       help="VM instruction limit (default 100,000,000)")
    bench.add_argument("--cc", help="C compiler to use (default: $CC, cc, gcc, clang)")
    risk = sub.add_parser("risk", parents=[common],
                          help="rank functions by exploit risk ('mark code to market')")
    risk.add_argument("--as-of", type=_month, default="9999-12", metavar="YYYY-MM",
                      help="only use attack techniques published by this month (backtesting)")
    risk.add_argument("--history", action="store_true",
                      help="show how each function's risk changed at every technique date")
    risk.add_argument("--no-run", action="store_true",
                      help="static factors only; do not run the program for runtime evidence")
    risk.add_argument("--prove", action="store_true",
                      help="also use Z3 proofs as evidence (needs: pip install z3-solver)")
    prove = sub.add_parser("prove", parents=[common],
                           help="prove contracts and safety checks for ALL inputs (needs: pip install z3-solver)")
    prove.add_argument("--unroll", type=int, default=None, metavar="N",
                       help="unroll each loop at most N times (default: a little more "
                            "than the largest array, at least 20)")
    prove.add_argument("--function", metavar="NAME", help="only prove this function")
    prove.add_argument("--json", action="store_true", help="print the results as JSON")
    cc = sub.add_parser("check-c", help="security checks on a REAL C file (needs: pip install libclang)")
    cc.add_argument("file", help="a .c source file (it is only parsed, never compiled or run)")
    cc.add_argument("-I", dest="include", action="append", default=[], metavar="DIR",
                    help="extra include directory (repeatable)")
    cc.add_argument("-D", dest="define", action="append", default=[], metavar="NAME[=VALUE]",
                    help="define a macro (repeatable)")
    cc.add_argument("--json", action="store_true", help="print the findings as JSON")
    cc.add_argument("--no-system-headers", action="store_true",
                    help="do not ask the installed C compiler where its headers are")
    bn = sub.add_parser("binary", help="security checks on a REAL .exe/.dll or ELF file "
                                       "(read only, never run; needs pyelftools + pefile)")
    bn.add_argument("file", help="the compiled program to check")
    bn.add_argument("--json", action="store_true", help="print the report as JSON")
    bn.add_argument("--disasm", metavar="FUNCTION",
                    help="also print the machine code of one function (needs capstone; "
                         "'entry' = PE entry point)")
    bd = sub.add_parser("binary-diff", help="compile a C file at -O0 and -O2 (GCC) and show "
                                            "memset/bzero wipes the optimizer removed (CWE-14)")
    bd.add_argument("file", help="a .c source file")
    bd.add_argument("-I", dest="include", action="append", default=[], metavar="DIR",
                    help="extra include directory (repeatable)")
    bd.add_argument("--json", action="store_true", help="print as JSON")
    bt = sub.add_parser("backtest", help="risk predictor v2: test it on a git project's "
                                         "past (e.g. OpenSSL), without look-ahead")
    bt.add_argument("repo", help="a local git clone (it is only read)")
    bt.add_argument("--start", default="2012-01", type=_month_or_day, help="first date (YYYY-MM)")
    bt.add_argument("--end", default="2024-01", type=_month_or_day, help="last date (YYYY-MM)")
    bt.add_argument("--horizon", type=int, default=24, help="months to look ahead (default 24)")
    bt.add_argument("--branch", help="branch to analyse (default master or main)")
    bt.add_argument("--json", action="store_true", help="print the report as JSON")
    rr = sub.add_parser("risk-repo", help="rank a git project's C files by the chance of a "
                                          "security fix (model trained on its own history)")
    rr.add_argument("repo", help="a local git clone (it is only read)")
    rr.add_argument("--as-of", required=True, type=_month_or_day,
                    help="the date to rank at (YYYY-MM); only older history is used")
    rr.add_argument("--top", type=_positive_int, default=20, help="how many files to show")
    rr.add_argument("--branch", help="branch to analyse (default master or main)")
    cp = sub.add_parser("cps-experiment", help="AI agent on a SIMULATED power grid under "
                                               "attack, with and without defences")
    cp.add_argument("--agent", choices=["careful", "naive", "ollama"], default="naive",
                    help="careful = rule-based, naive = obeys text, ollama = a local model")
    cp.add_argument("--runs", type=_positive_int, default=20, help="simulated days per cell")
    cp.add_argument("--defenses", default="none,D1,D2,D3,all",
                    help="comma list from none, D1, D2, D3, all")
    cp.add_argument("--model", help="Ollama model (default qwen2.5-coder:7b)")
    cp.add_argument("--json", action="store_true", help="print the results as JSON")
    cp.add_argument("--no-log", action="store_true",
                    help="do not save the hour-by-hour log (~/.cache/minicomp/cps_logs)")
    tm = sub.add_parser("timing", parents=[common],
                        help="measure timing leaks of functions with 'secret' params (dudect-style)")
    tm.add_argument("--function", metavar="NAME", help="only test this function")
    tm.add_argument("--samples", type=_positive_int, default=2000,
                    help="measured calls per function (default 2000)")
    tm.add_argument("--seed", type=int, default=None, help="random seed (repeatable results)")
    fd = sub.add_parser("findings", help="every tool's findings for a .tj or .c file, merged")
    fd.add_argument("file", help="a .tj or .c source file")
    fd.add_argument("--prove", action="store_true", help="include Z3 counterexamples (.tj)")
    fd.add_argument("--timing", action="store_true", help="include measured timing leaks (.tj)")
    fd.add_argument("--binary", action="store_true",
                    help="C: add the GCC -O2 removed-wipe check; a compiled file: the Binary view")
    fd.add_argument("--json", action="store_true", help="print as JSON")
    ag = sub.add_parser("agent", help="ask the local AI agent (Ollama) to investigate a file "
                                      "with the workbench tools")
    ag.add_argument("file", help="a .tj or .c source file")
    ag.add_argument("question", help='what to investigate, e.g. "is copy() safe?"')
    ag.add_argument("--model", help="Ollama model (default: $MINICOMP_OLLAMA_MODEL or "
                                    "qwen2.5-coder:7b)")
    ag.add_argument("--max-steps", type=int, default=8, help="tool calls allowed (1-20)")
    sub.add_parser("test", parents=[common],
                   help="run the 'test' blocks of a Torjane 2 file (PASS / FAIL)")
    sub.add_parser("experiment", parents=[common],
                   help="run the 'experiment' blocks of a Torjane 2 file and chart their plots")
    cv = sub.add_parser("convert", help="rewrite a classic Torjane file (braces) as "
                                        "Torjane 2 (pseudocode style)")
    cv.add_argument("file", help="classic .tj file")
    cv.add_argument("-o", "--output", help="where to write (default: print to the screen)")
    cv.add_argument("--force", action="store_true", help="overwrite an existing output file")
    pr = sub.add_parser("probe", help="PQC TLS handshake probe: post-quantum support, "
                                      "downgrade and handshake-DoS checks (your own servers only)")
    where = pr.add_mutually_exclusive_group(required=True)
    where.add_argument("--lab", action="store_true",
                       help="start a local OpenSSL 3.5+ test server and probe it")
    where.add_argument("--host", help="server to probe (this computer, or one listed in "
                                      "MINICOMP_PROBE_ALLOW)")
    pr.add_argument("--port", type=int, default=443, help="TLS port (default 443)")
    pr.add_argument("--openssl", default="", help="path to the openssl program (lab mode)")
    pr.add_argument("--lab-groups", default="",
                    help="groups for the lab server, e.g. x25519:secp256r1 (default: OpenSSL's)")
    pr.add_argument("--slow-seconds", type=float, default=10.0,
                    help="how long the stalled-handshake test waits (max 30)")
    pr.add_argument("--json", action="store_true", help="print the report as JSON")
    cl = sub.add_parser("clean", help="list (and with --yes delete) agent logs and "
                                      "other files MiniComp keeps in ~/.cache/minicomp")
    cl.add_argument("--yes", action="store_true", help="really delete them")
    # "ide" is the old command name; it now opens the workbench too.
    wb = sub.add_parser("workbench", aliases=["ide"], help="open the security workbench window "
                                          "(findings, risk, timing, proofs, AI agent)")
    wb.add_argument("file", nargs="?", help="optional .tj or .c file to open")
    return p


def _cmd_probe(args) -> int:
    """PQC handshake probe.  Exit 0 = no warnings, 2 = warnings, 3 = could not run."""
    import json
    from . import handshake
    try:
        if args.lab:
            report = handshake.run_lab(args.openssl, args.lab_groups, args.slow_seconds)
        else:
            report = handshake.run_probe(args.host, args.port, args.slow_seconds)
    except (handshake.ProbeError, OSError, subprocess.SubprocessError) as exc:
        _err(f"error: {exc}")
        return 3
    print(json.dumps(report.as_dict(), indent=2) if args.json else report.text())
    if report.error:
        return 3
    return 2 if any(f.severity == "warning" for f in report.findings) else 0


def _compile(args, source):
    """Compile, print diagnostics, return the result (or None on failure)."""
    result = compile_source(source, optimize=not args.no_optimize)
    for d in result.diagnostics:
        if args.command == "risk" and d.severity != "error":
            continue            # the risk report covers the same ground
        _err(d.format(source))
    if args.stats:
        timings = ", ".join(f"{k} {v:.2f}ms" for k, v in result.timings_ms.items())
        _err(f"[stats] {timings}; optimizer rewrites: {result.optimizations}")
    errors = [d for d in result.diagnostics if d.severity == "error"]
    if errors:
        _err(f"\ncompilation failed with {len(errors)} error(s).")
    if args.ai and (errors or (args.command == "check" and result.diagnostics)):
        _ai_print("AI explanation", ai_assist.explain_diagnostics(
            source, result.diagnostics, args.backend, not args.no_ai_cache))
    elif errors:
        _err("tip: add --ai for a plain-language explanation and a suggested fix.")
    return result if result.ok else None


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.command == "probe":
        return _cmd_probe(args)
    if args.command == "clean":
        from . import clean as clean_mod
        clean_mod.clean(yes=args.yes)
        return 0
    if args.command in ("workbench", "ide"):
        try:
            from .workbench import launch as launch_wb   # tkinter is optional
        except ImportError:
            _err("error: the workbench needs tkinter (Linux: sudo apt install python3-tk)")
            return 3
        return launch_wb(args.file)
    if args.command == "check-c":
        return _check_c(args)
    if args.command == "findings":
        return _findings(args)
    if args.command == "binary":
        return _binary(args)
    if args.command in ("backtest", "risk-repo"):
        return _repo_risk(args)
    if args.command == "cps-experiment":
        return _cps(args)
    if args.command == "binary-diff":
        return _binary_diff(args)
    if args.command == "agent":
        return _agent(args)
    if args.command == "convert":
        return _convert(args)
    is_bytecode = args.file.endswith(".mbc")
    if is_bytecode and args.command in ("check", "build", "emit-c", "native", "bench", "risk", "prove",
                                         "timing", "test", "experiment"):
        _err(f"error: '{args.command}' needs a .tj source file")
        return 3
    try:
        data = _read_file(args.file, binary=is_bytecode)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        _err(f"error: cannot read input: {exc}")
        return 3

    source = None if is_bytecode else data
    findings = []
    if is_bytecode:
        # Untrusted binary input: decode() validates and verifies everything.
        try:
            functions = decode(data)
        except BytecodeError as exc:
            _err(f"error: invalid bytecode file: {exc}")
            return 3
        program = to_program(functions)
    else:
        result = _compile(args, source)
        if result is None:
            return 1
        findings = [d for d in result.diagnostics if d.phase == "security"]
        program = result.program

    if args.command == "check":
        _err(f"check passed: no errors, {len(findings)} security warning(s).")
        return 0

    if args.command == "prove":
        return _prove(args, source)

    if args.command == "timing":
        return _timing(args, result)

    if args.command in ("test", "experiment"):
        from . import blocks
        results = blocks.run_blocks(result, args.command)
        if args.command == "test":
            print(blocks.format_tests(results))
        else:
            print(blocks.format_experiments(results))
        return 0 if all(r.ok for r in results) else 2

    if args.command == "risk":
        from . import risk as risk_model
        if args.history:
            print(risk_model.format_history(risk_model.history(result, run=not args.no_run)))
        else:
            proofs = None
            if args.prove:
                from . import prover
                try:
                    plain = compile_source(source, optimize=False, analyze=False)
                    proofs = {p.name: p.verdict for p in prover.prove_program(plain.ast)}
                except prover.ProverError as exc:
                    _err(f"error: {exc}")
                    return 3
            report = risk_model.assess(result, args.as_of, run=not args.no_run, proofs=proofs)
            print(risk_model.format_report(report, args.as_of))
        return 0

    if args.command in ("emit-c", "native", "bench"):
        from .c_backend import CUnsupported
        try:
            return _native_commands(args, result, source)
        except CUnsupported as exc:
            _err(f"error: {exc}")
            return 3

    if args.command == "build":
        out = args.output or os.path.splitext(args.file)[0] + ".mbc"
        blob = assemble(program)
        with open(out, "wb") as f:
            f.write(blob)
        _err(f"wrote {out} ({len(blob)} bytes)")
        return 0

    if args.command == "disasm":
        if not is_bytecode:
            # Go through real bytes so the listing matches a .mbc file exactly.
            _, functions = load(assemble(program))
        if args.source:
            try:
                source = _read_file(args.source, binary=False)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                _err(f"warning: cannot read --source: {exc}")
        listing = disassemble_bytes(functions, source, os.path.basename(args.file))
        print(listing)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(listing + "\n")
        if args.ai:
            _ai_print("AI analyst notes", ai_assist.explain_disassembly(
                listing, findings, args.backend, not args.no_ai_cache))
        return 0

    # ---- run ----
    vm = VM(program, max_steps=args.max_steps)
    if not args.quiet:
        banner.show("Program executing ....")      # green blackletter banner (stderr)
    start = time.perf_counter()
    try:
        vm.run()
    except MiniRuntimeError as exc:
        if not args.quiet:
            banner.show_finished(ok=False)
        _err(exc.diagnostic.format(source or ""))
        if args.ai and source is not None:
            _ai_print("AI explanation", ai_assist.explain_diagnostics(
                source, [exc.diagnostic] + findings, args.backend, not args.no_ai_cache))
        return 2
    finally:
        if args.stats:
            _err(f"[stats] run {(time.perf_counter() - start) * 1000:.2f}ms, "
                 f"{vm.steps:,} VM instructions")
    if not args.quiet:
        banner.show_finished(ok=True)
    if not is_bytecode:
        from .blocks import block_counts
        tests, experiments = block_counts(result)
        if tests or experiments:
            _err(f"note: {tests} test and {experiments} experiment block(s) were not run; "
                 f"use 'python -m minicomp test' or 'experiment' on this file")
    return 0


def _convert(args) -> int:
    """Classic -> Torjane 2.  Both versions are compiled and must agree before
    anything is written, so a conversion is never silently wrong."""
    from . import convert, pseudo
    try:
        with open(args.file, encoding="utf-8") as fh:
            source = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        _err(f"error: cannot read {args.file}: {exc}")
        return 3
    if pseudo.is_pseudocode(source):
        _err(f"{args.file} is already Torjane 2; nothing to do.")
        return 0
    try:
        new = convert.convert(source)
    except convert.ConvertError as exc:
        _err(f"cannot convert: {exc}")
        return 2
    problem = convert.check_same(source, new)
    if problem:
        _err(f"not written: the converted file would behave differently.\n  {problem}")
        return 2
    if not args.output:
        print(new, end="")
        return 0
    if os.path.exists(args.output) and not args.force:
        _err(f"error: {args.output} exists (add --force to overwrite)")
        return 3
    if os.path.abspath(args.output) == os.path.abspath(args.file):
        _err("error: choose a different output file; the original is kept as it is")
        return 3
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(new)
    print(f"wrote {args.output} (same diagnostics as {args.file})")
    return 0


def _timing(args, result) -> int:
    """dudect-style test: exit 0 = no leak measured, 2 = a leak, 3 = bad input."""
    from . import timing as timing_mod
    try:
        if args.function:
            results = [timing_mod.test_function(result, args.function, args.samples, args.seed)]
        else:
            results = timing_mod.test_program(result, args.samples, args.seed)
    except ValueError as exc:
        _err(f"error: {exc}")
        return 3
    if not results:
        print("no function has a 'secret' parameter; mark one, e.g. fn f(secret key: u32)")
        return 0
    print("Timing test: fixed secret vs random secret, counting VM instructions.")
    print("It finds control-flow leaks (branches, early exits); not cache or division timing.\n")
    for r in results:
        print(r.summary())
    return 2 if any(r.leak for r in results) else 0


def _findings(args) -> int:
    """Merged findings from every tool; exit 0 = none, 2 = some, 3 = could not analyse."""
    from .binary import is_binary_file
    from .findings import analyze_binary_path, analyze_source
    if is_binary_file(args.file):
        a = analyze_binary_path(args.file)
    else:
        try:
            source = _read_file(args.file, binary=False)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            _err(f"error: cannot read input: {exc}")
            return 3
        a = analyze_source(args.file, source, prove=args.prove, timing=args.timing,
                           binary=args.binary)
    if args.json:
        print(a.to_json())
    else:
        for e in a.errors:
            _err(f"note: {e}")
        for f in a.findings:
            where = f" in {f.function}" if f.function else ""
            spot = f"line {f.line:>4}" if f.line else "binary   "
            print(f"{spot}  {f.rule:<7} {f.cwe:<12} {f.message}{where}")
            print(f"            evidence: {', '.join(f.evidence)}"
                  + "".join(f"\n            {d}" for d in f.details))
        print(f"\n{len(a.findings)} finding(s).")
    if a.errors and not a.findings:
        return 3
    return 2 if a.findings else 0


def _agent(args) -> int:
    """Run the local AI agent.  Each proposed change is shown and needs 'y'."""
    from . import agent as agent_mod
    try:
        source = _read_file(args.file, binary=False)
        model = agent_mod.OllamaModel(args.model)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        _err(f"error: cannot read input: {exc}")
        return 3
    except (agent_mod.AgentError, ai_assist.BackendUnavailable) as exc:
        _err(f"error: {exc}")
        return 3
    print(f"Agent ({model.model}, local) investigating {args.file}. Steps:")

    def show(step):
        text = ai_assist.sanitize_for_terminal(step.text)
        print(f"  [{step.kind}] {text}")

    try:
        run = agent_mod.run_agent(args.file, args.question, lambda: source, model,
                                  on_step=show, max_steps=args.max_steps)
    except agent_mod.AgentError as exc:
        _err(f"error: {exc}")
        return 3
    if run.verdicts:
        # The tool's verdicts are printed last: the model cannot change them.
        print("\nVerdicts (from the checkers and Z3, not the model):")
        for v in run.verdicts:
            print("  " + ai_assist.sanitize_for_terminal(v.text()))
    if run.unverified_lines:
        print(f"\nWARNING: line(s) {run.unverified_lines} in the answer were not in any "
              "tool result (UNVERIFIED, may be a hallucination).")
    if run.log_path:
        print(f"log: {run.log_path}")
    if not run.final:
        return 3                     # the model never answered (see the [error] step)
    if not run.proposals:
        return 0
    if not sys.stdin.isatty():
        print("\nproposed changes were not applied (approval needs an interactive terminal)")
        return 0
    changed = source
    for p in run.proposals:
        print(f"\nProposed change, line {p.line}: {p.reason}")
        print(f"  - {p.old}\n  + {p.new}")
        if p.check:
            print(("  WARNING, automatic check: " if p.risky else "  automatic check: ") + p.check)
        if input("Apply this change? [y/N] ").strip().lower() != "y":
            p.status = "rejected"
            agent_mod.log_decision(run.log_path, p)
            continue
        try:
            changed = agent_mod.apply_proposal(changed, p)
            p.status = "approved"
        except agent_mod.AgentError as exc:
            p.status = "failed"
            print(f"  not applied: {exc}")
        agent_mod.log_decision(run.log_path, p)       # accountability: who decided what
    if changed != source:
        backup = args.file + ".bak"
        with open(backup, "w", encoding="utf-8") as f:     # keep the original
            f.write(source)
        with open(args.file, "w", encoding="utf-8") as f:
            f.write(changed)
        print(f"saved {args.file} (original kept in {backup})")
    return 0


def _prove(args, source: str) -> int:
    """`prove`: ask Z3 whether any input can break a contract or a safety check.
    Exit code 0 = nothing broken, 2 = a counterexample was found, 3 = no Z3."""
    from . import prover
    # Prove the program as written: the optimizer may drop or fold contracts.
    result = compile_source(source, optimize=False, analyze=False)
    try:
        proofs = prover.prove_program(result.ast, args.unroll, args.function)
    except prover.ProverError as exc:
        _err(f"error: {exc}")
        return 3
    print(prover.to_json(proofs) if args.json else prover.format_report(proofs))
    return 2 if any(p.verdict == "counterexample" for p in proofs) else 0


def _cps(args) -> int:
    import json as _json
    from dataclasses import asdict
    from . import cps
    defences = [d.strip() for d in args.defenses.split(",") if d.strip()]
    log_dir = None if args.no_log else os.path.join(str(ai_assist.CACHE_DIR), "cps_logs")
    try:
        if args.agent == "ollama":
            _err("note: every simulated hour is one model call; this can take a while "
                 "(try --runs 1 --defenses none,all first)")
        cells = cps.run_experiment(args.agent, args.runs, defences, model=args.model,
                                   log_dir=log_dir,
                                   progress=(lambda m: _err(f"... {m}"))
                                   if args.agent == "ollama" else None)
    except cps.CPSError as exc:
        _err(f"error: {exc}")
        return 3
    except Exception as exc:                     # e.g. Ollama not running
        _err(f"error: {exc}")
        return 3
    if args.json:
        print(_json.dumps([asdict(c) for c in cells], indent=2))
    else:
        print(cps.format_cells(cells, args.agent))
        if log_dir:
            print(f"\nhour-by-hour log saved in {log_dir}")
    return 0


def _month_or_day(text: str) -> str:
    if not re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", text):
        raise argparse.ArgumentTypeError("use YYYY-MM or YYYY-MM-DD")
    return text


def _repo_risk(args) -> int:
    """backtest / risk-repo (minicomp/backtest.py).  Exit 0 ok, 3 error."""
    from . import backtest
    try:
        if args.command == "backtest":
            report = backtest.run_backtest(
                args.repo, args.start, args.end, args.horizon, args.branch,
                progress=lambda m: _err(f"... {m}"))
            print(report.to_json() if args.json else backtest.format_backtest(report))
        else:
            ranked, model = backtest.rank_files(args.repo, args.as_of, branch=args.branch,
                                                top=args.top)
            print(backtest.format_ranking(ranked, model, args.as_of))
    except backtest.BacktestError as exc:
        _err(f"error: {exc}")
        return 3
    return 0


def _binary(args) -> int:
    """`binary`: hardening, risky imports and secret strings of a compiled file.
    Exit 0 = no findings, 2 = findings, 3 = could not analyse."""
    from . import binary
    report = binary.analyze_binary(args.file)
    print(report.to_json() if args.json else binary.format_report(report))
    if report.error:
        return 3
    if args.disasm:
        try:
            print("\n" + binary.disassemble_symbol(args.file, args.disasm))
        except ImportError:
            _err("error: --disasm needs capstone: pip install capstone")
            return 3
        except (binary.BinaryError, OSError, ValueError) as exc:
            _err(f"error: {exc}")
            return 3
    return 2 if report.findings else 0


_SAFE_INCLUDE = re.compile(r"^[\w./\\:+-]+$")


def _binary_diff(args) -> int:
    """`binary-diff`: which memory wipes did -O2 delete?"""
    import json as _json
    from . import binary
    if not os.path.isfile(args.file):
        _err(f"error: no such file: {args.file}")
        return 3
    flags = []
    for inc in args.include:
        # Only plain paths: the value goes to gcc as one argument (never a shell).
        if not _SAFE_INCLUDE.match(inc):
            _err(f"error: unsafe include path: {inc!r}")
            return 3
        flags.append("-I" + inc)
    removed, error = binary.find_removed_wipes(args.file, extra_flags=flags)
    if args.json:
        print(_json.dumps({"path": args.file, "error": error,
                           "removed": [vars(r) for r in removed]}, indent=2))
    else:
        print(binary.format_removed(args.file, removed, error))
    if error:
        return 3
    return 2 if removed else 0


def _check_c(args) -> int:
    """`check-c`: run the libclang-based rules on a real C file.
    Exit code 0 = no findings, 2 = findings (handy in CI), 3 = could not analyze."""
    from . import c_analyzer
    try:
        report = c_analyzer.analyze_c_file(args.file, args.include, args.define,
                                           use_system_headers=not args.no_system_headers)
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except (c_analyzer.CAnalyzerError, OSError) as exc:
        _err(f"error: {exc}")
        return 3
    print(report.to_json() if args.json else c_analyzer.format_report(report, source))
    return 2 if report.findings else 0


def _native_commands(args, result, source: str) -> int:
    """emit-c / native / bench: everything that goes through the C backend."""
    if args.command == "bench":
        _err(f"benchmarking {args.file} (VM first, then native) ...")
        report = benchmark(result, args.file, args.max_steps, args.cc)
        for line in report.vm.lines if report.vm else []:
            print(line)
        _err(format_report(report))
        return 0 if report.same else 1

    c = generate_c(result.ast, args.file)
    for note in c.notes:
        _err(f"note: {note}")
    if args.command == "emit-c":
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(c.code)
            _err(f"wrote {args.output} ({len(c.code.splitlines())} lines of C)")
        else:
            print(c.code, end="")
        return 0

    # ---- native ----
    base = os.path.splitext(args.file)[0]
    exe = args.output or base + (".exe" if os.name == "nt" else "")
    if os.path.abspath(exe) == os.path.abspath(args.file):
        _err("error: the output would overwrite the source file; use -o")
        return 3
    keep_c = base + ".c" if args.keep_c else None
    built = build_native(c.code, exe, args.cc, sanitize=args.sanitize, keep_c_path=keep_c)
    if built.log:
        _err(built.log)
    if not built.ok:
        _err("error: native build failed" + (f" ({os.path.basename(built.compiler)})"
                                             if built.compiler else ""))
        return 3
    _err(f"built {exe} with {os.path.basename(built.compiler)}"
         f"{' (ASan + UBSan)' if args.sanitize else ''}" + (f"; C code in {keep_c}" if keep_c else ""))
    if not args.run:
        return 0
    if not args.quiet:
        banner.show("Program executing ....")
    outcome = run_native(os.path.abspath(exe))
    for line in outcome.lines:
        print(line)
    if outcome.error:
        if not args.quiet:
            banner.show_finished(ok=False)
        _err(_native_error_with_source(outcome.error, source))
        return 2
    if not args.quiet:
        banner.show_finished(ok=True)
    if args.stats:
        _err(f"[stats] native run {outcome.seconds * 1000:.2f}ms")
    return 0



def _native_error_with_source(error: str, source: str) -> str:
    """Show a native runtime error like the VM does: with the source line."""
    diag = native_error_diagnostic(error)
    return diag.format(source) if diag else error
