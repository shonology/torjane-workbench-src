# MiniComp user guide (the full manual)

This is the complete manual. The short overview is in the [README](../README.md).

# MiniComp: an AI-assisted compiler for Torjane

MiniComp is a small, readable compiler written in **Python 3.10+** for a toy language called **Torjane**. It was built for a Compiler Design course with a security focus. It contains:

* a full compiler pipeline: lexer, parser, type checker, optimizer, bytecode generator and a stack virtual machine (VM)
* a **static security analyzer** whose rules are tagged with CWE IDs (divide-by-zero, infinite loops, uncontrolled recursion, and more)
* a **binary bytecode format** (`.mbc`) with a loader that verifies every file before running it, in the spirit of the Java bytecode verifier
* a **Ghidra-style disassembler**: addresses, raw bytes, mnemonics, labels, XREFs and source-line comments
* an **optional AI assistant** that explains errors, security warnings and disassembly listings. It can use Claude (cloud), an open model you run locally with **Ollama**, or built-in offline explanations.
* a **security workbench** window: editor, findings from every checker, Z3 proofs, timing traces, a risk chart and a local AI agent (section 16).
* a green blackletter banner, **◈ 𝕻𝖗𝖔𝖌𝖗𝖆𝖒 𝖊𝖝𝖊𝖈𝖚𝖙𝖎𝖓𝖌 .... ◈**, whenever a program runs.
* **(M1)** low-level types for crypto work: `u8`/`u32`/`u64` with wrap-around arithmetic, bitwise operators, `rotl`/`rotr`, `hex()`, and fixed-size **arrays** with bounds checks. `examples/sha256.tj` is a working SHA-256.
* **contracts**: `requires`, `ensures` and `assert`, borrowed from design-by-contract languages (Eiffel, Dafny, Anthropic's Rattle). They are checked at run time by both the VM and native builds, and the analyzer's new rule SEC013 points at functions that need one (section 2.1).
* **(M1)** a **C backend**: Torjane compiles to readable C with `#line` mapping, then GCC/Clang build a real native executable (hardened, or with AddressSanitizer + UBSan). It runs SHA-256 **about 500x faster** than the VM, and `bench` cross-checks that both backends print exactly the same thing (section 11).

The compiler and the checkers are deterministic and are always the source of truth. The AI explains what they found. The AI agent does choose which analysis tools to run (findings, read_lines, prove, timing, risk), but every tool is read-only: the timing tool runs the file's functions only inside Torjane's own VM, and prove only analyses them with Z3. The agent cannot run shell commands or native programs, change files, or use the network, it cannot change a verdict, and every fix it proposes needs your approval.

No packages are required. `anthropic` is needed only for the Claude backend.

---

## 1. Quick start

```bash
cd minicomp
python3 -m minicomp run examples/hello.tj              # compile + run
python3 -m minicomp run examples/fib.tj --stats        # with phase timings
python3 -m minicomp check examples/security_issues.tj  # security warnings
python3 -m minicomp check examples/errors.tj --ai      # AI explains the errors
python3 -m minicomp build examples/fib.tj -o fib.mbc   # write binary bytecode
python3 -m minicomp disasm fib.mbc --source examples/fib.tj --ai   # Ghidra-style + AI notes
python3 -m minicomp run fib.mbc                          # run verified bytecode
python3 -m minicomp workbench examples/kyberslash_lab.tj # the security workbench (section 16)
python3 -m minicomp bench examples/sha256.tj           # VM vs native C: speed + cross-check
python3 -m minicomp native examples/sha256.tj --run    # build a native executable and run it
python3 -m minicomp run examples/contracts_lab.tj      # contracts stop a buffer overflow
python3 -m unittest discover -s tests -t .               # 397 tests
```

| Command | What it does |
|---|---|
| `run FILE` | Compile a `.tj` file (or load a `.mbc` file) and run it. `--max-steps N` limits run time. |
| `check FILE` | Compile and run the security analysis without executing. With `--ai`, explains both errors and warnings. |
| `build FILE -o OUT.mbc` | Write the binary bytecode file. |
| `disasm FILE` | Print the Ghidra-style listing. `--source` adds source comments, `-o` saves it, `--ai` adds analyst notes. |
| `workbench [FILE]` (old name: `ide`) | Open the security workbench: findings from every tool, risk chart, timing traces, AI agent (section 16). |
| `findings FILE [--prove] [--timing] [--json]` | Every tool's findings for a `.tj` or `.c` file, merged into one list. |
| `timing FILE [--function F] [--samples N] [--seed S]` | Measure timing leaks of functions with `secret` parameters (section 16). |
| `agent FILE "question" [--model M] [--max-steps N]` | Ask the local AI agent (Ollama) to investigate the file with the tools (section 16). |
| `emit-c FILE [-o OUT.c]` | Translate to C (section 11). |
| `native FILE [-o EXE] [--run] [--sanitize] [--keep-c] [--cc CC]` | Build a native executable with GCC or Clang, and optionally run it. |
| `bench FILE [--max-steps N]` | Run on the VM and natively, compare the output line by line and show the speed-up. Exit code 1 if they differ. |
| `prove FILE [--function F] [--unroll N] [--json]` | Z3: prove bounds, overflow and contracts for every input, or give a counterexample (section 15). |
| `risk FILE [--as-of YYYY-MM] [--history] [--prove]` | Rank functions by exploit risk (section 12). |
| `check-c FILE.c [-I DIR] [-D NAME] [--json]` | Security checks on real C code with libclang (sections 13-14). |
| `binary FILE [--json] [--disasm FN]` | Check a real `.exe`/`.dll` or ELF file; it is only read, never run (section 18). |
| `binary-diff FILE.c` | Show wipes (`memset`) that gcc -O2 removed (section 18). |
| `backtest REPO` / `risk-repo REPO [--as-of]` | Risk predictor v2 on a git project's history (section 19). |
| `cps-experiment [--agent careful\|naive\|ollama] [--runs N] [--defenses LIST]` | The AI agent on a simulated power grid (section 20). |
| `test FILE` / `experiment FILE` | Run a Torjane 2 file's `test` or `experiment` blocks (section 17.1). |
| `convert OLD.tj [-o NEW.tj] [--force]` | Rewrite a classic (braces) file as Torjane 2 (section 17). |
| `probe --lab` / `probe --host H --port P [--json]` | PQC TLS handshake probe: post-quantum support, downgrade and handshake-DoS checks; local or allowed servers only (section 22). |
| `clean [--yes]` | List, and with `--yes` delete, agent logs and caches in `~/.cache/minicomp` (section 16). |

Options available on every command: `--ai`, `--backend {auto,claude,ollama,offline}`, `--no-ai-cache`, `--no-optimize`, `--stats`.

Exit codes: `0` success, `1` compile error, `2` runtime error, `3` bad input.

---

## 2. The Torjane language

```torjane
// Types: int (64-bit), bool, string, void
fn fib(n: int) -> int {          // functions are declared at top level
    if n < 2 { return n; }
    return fib(n - 1) + fib(n - 2);
}

let limit: int = 10;             // explicit type
let name = "Ada";                // inferred type
let i = 0;
while i < limit {                // conditions must be bool
    print(str(i) + ": " + str(fib(i)));
    i = i + 1;
}
print(len(name) > 2 and not false);
```

* Operators: `+ - * / %` (ints; `+` also joins strings), `== != < <= > >=`, `and or not`. `and`/`or` short-circuit.
* Built-ins: `print(x)`, `len(s: string) -> int`, `str(n: int) -> string`.

### Added in M1: types for bit-level and crypto code

```torjane
let a: u32 = 0xffffffff;      // hex (0x...), binary (0b...) and 1_000_000 literals
print(a + 1);                 // 0: u8/u32/u64 wrap around, like C unsigned and Rust's wrapping ops
let x = 9223372036854775807;  // 'int' is still checked: x + 1 stops with "integer overflow"
let r = rotr(a, 7) ^ (a >> 3);           // & | ^ ~ << >>  and rotl/rotr
print(hex(r));                           // zero-padded: 8 hex digits for a u32
let small = (a >> 24) as u8;             // 'as' converts between integer types (keeps the low bits)

let k: [u32; 4] = [1, 2, 3, 4];          // fixed-size array
let state = [0 as u32; 8];               // 8 zeros of type u32
state[0] = k[3] + 1;                     // every index is bounds-checked
fn clear(s: [u32; 8]) { s = [0 as u32; 8]; }   // arrays are passed by reference (like C)
let copy = state;                        // ...but 'let' makes a copy
```

| Rule | Why |
|---|---|
| Integer types never mix silently: `u32 + u64` is an error, write `x as u64`. | Silent conversions are a classic source of C bugs (CWE-194/197). |
| A bare literal, or a literal-only expression such as `2 * 3`, adapts to its context (`let b: u8 = 200;`) but must fit (`u8 = 300` is an error). | Convenience without losing safety. |
| Shifting by the bit width or more (`x << 32` on a u32) is a runtime error. | In C it is undefined behaviour (CWE-1335). |
| `a[i]` with `i` outside `0..len(a)-1` is a runtime error. | Out-of-bounds read/write (CWE-125/787). |
| Bitwise operators bind tighter than comparisons: `x & 1 == 0` means `(x & 1) == 0`. | C gets this one famously wrong. |
| Functions can't return arrays; pass one in and fill it. Array literals are only allowed in `let` and `=`. | Keeps the C translation simple and stack-allocated. |
| Array length: 1 to 65,536 elements. Elements: `int`, `u8`, `u32`, `u64`, `bool`. | Predictable memory use. |
| New built-ins: `len(array)`, `str(x)` for any integer or bool, `hex(x)`, `rotl(x, n)`, `rotr(x, n)`. | |
* Integer division truncates toward zero, as in C (`-7 / 2 == -3`).
* Every variable must be initialised (`let x = ...;`). This removes the "use of uninitialised variable" bug class (CWE-457) by design.
* Functions cannot read top-level variables. Pass values in as parameters.

### 2.1 Contracts: `requires`, `ensures`, `assert`

The language was renamed from MiniLang to **Torjane**, and source files now end in `.tj`. The compiler doesn't look at the extension, so old `.mini` files still work.

```torjane
fn copy(mem: [u8; 64], input: [u8; 32], n: int)
    requires n >= 0
    requires n <= 16                 // the CALLER must guarantee this
    ensures  mem[16] == 0            // the FUNCTION promises this when it returns
{
    let i = 0;
    while i < n { mem[i] = input[i]; i = i + 1; }
}

fn abs_diff(a: int, b: int) -> int
    ensures result >= 0              // 'result' = the value being returned
{
    if a > b { return a - b; }
    return b - a;
}

assert abs_diff(3, 10) == 7, "maths is broken";   // anywhere; the message is optional
```

| Keyword | Checked | If it fails |
|---|---|---|
| `requires cond` | when the function starts, before any of its body runs | `requires failed in 'copy': n <= 16 (called from line 80)`. The caller is at fault, so the call site is named. |
| `ensures cond` | at **every** `return` (and at the end of a void function) | `ensures failed in 'abs_diff': result >= 0`. The function itself is at fault. |
| `assert cond[, "msg"];` | where it is written | `assert failed: msg` (or the condition's text) |

Rules that keep contracts safe:
* A contract must be a `bool`, and it may only call **built-in** functions (`len`, `hex`, ...). That way, checking it can never print, loop or change anything (no side effects).
* `result` exists only inside `ensures` of a function that returns a value.
* A function with `ensures` may not assign to its scalar parameters. Otherwise the promise would be checked against the changed value and could pass by accident.
* An `assert` or contract that is always `true` is removed by the optimizer. One that is always `false` gets warning SEC006.
* The analyzer treats `requires b != 0` and `assert b != 0;` like an `if` guard, so SEC001 (divide by zero) stays quiet after them.

**How it compiles.** Every clause becomes `<condition>  CHECK "message"` (opcode `0x31`, bytecode format version 3). The disassembler marks it `; contract guard` and counts the guards in its summary. For `return x;` in a function with `ensures`, the value goes into a hidden local called `result` first, then the checks run, then it is returned. In C, contracts become `mc_require()` / `mc_check()`, which print the message with `"%s"` and never use it as a format string (CWE-134). `bench` checks that the VM and the native program stop with the same error.

**What runtime contracts can't do yet.** They check the values that actually occur, so they prove nothing about inputs that never ran. They also say nothing about *timing*: the early-exit `compare_time` in `overflow_lab.tj` passes any functional contract and still leaks the password. Planned next steps: prove contracts before running with the Z3 solver, then add a `secret` constant-time checker.

See `examples/contracts_lab.tj`: it is `overflow_lab.tj` with contracts, and it stops the 17-byte attack before a single byte is copied.

---

## 3. Architecture

```
 source.tj
     |  lexer.py         characters -> tokens            (size limits, bad chars reported)
     |  parser.py        tokens -> AST                   (recursive descent, error recovery, depth limits)
     |  semantic.py      AST -> typed AST                (scopes, types, "did you mean?")
     |  analyzer.py      typed AST -> security warnings  (CWE-tagged static analysis)
     |  optimizer.py     AST -> smaller AST              (constant folding, dead code removal)
     |  codegen.py       AST -> bytecode                 (slot-resolved variables, constant pool)
     |  bytecode_format  bytecode <-> .mbc bytes         (bounds-checked loader + stack verifier)
     |  disassembler.py  .mbc bytes -> Ghidra-style listing
     v  vm.py            executes bytecode               (step, recursion, overflow and string limits)
     |
     +--> c_backend.py   typed AST -> C with #line  --GCC/Clang-->  native executable   (M1)
          bench.py       runs both backends, compares output, times them             (M1)

 ai_assist.py   explains diagnostics and listings  ->  Claude | Ollama | offline
```

`compiler.py` runs the phases in order and stops at the first phase that reports errors. `cli.py` is the command-line front end.

### Why it is efficient
* Single-pass, hand-written lexer (O(n)).
* Variables are resolved to numbered slots at compile time, so the VM indexes a list instead of looking up names.
* Opcodes are small integers, and the VM's hot loop uses local-variable aliases.
* The optimizer folds constants and removes dead branches before code generation. For example, `60 * 60 * 24` becomes `86400`.
* AI answers are cached on disk by a SHA-256 hash, so the same question never costs a second API call.

---

## 4. Security features

### 4.1 In the compiler itself (secure programming)
| Threat | Defence |
|---|---|
| Code injection | No `eval`/`exec`. The VM only understands its own opcodes, so a program can't call Python, open files or reach the network. |
| Denial of service through input | Source size limit, identifier and string length limits, nesting depth and operator-chain limits (prevents a `RecursionError` crash). |
| Runaway programs | VM step limit (infinite loops), call-depth limit (recursion), 64-bit overflow checks, string size limit. |
| Malicious `.mbc` files | Bounds-checked reader, opcode and operand validation, jump targets must land on instruction boundaries, and a **stack verifier** that proves no stack underflow. A fuzz test flips random bytes 2,000 times and checks that the loader never crashes. |
| Leaked secrets | API keys come only from the environment (`ANTHROPIC_API_KEY` or `ant auth login`), never from code or CLI arguments. |
| Privacy | Source code is sent to an AI only when you pass `--ai`. The Ollama backend refuses non-local servers unless `MINICOMP_ALLOW_REMOTE_OLLAMA=1`. The cache is created with owner-only permissions (0700/0600). |
| Prompt injection | Your code is wrapped in XML tags, and the model is told to treat it as data. |
| C code injection (M1) | The C generator mangles every name to `v_<name>_<n>` / `f_<name>` (only `[A-Za-z0-9_]`), escapes every unusual byte of a string as `\ooo` octal, and cleans the file name used in `#line`. A test compiles programs with names like `printf`, `main`, `static` and strings containing `*/`, `"` and `??=`. The C compiler is started with an argument list, never through a shell, and works in a private temporary directory. |
| Undefined behaviour in the generated C (M1) | Signed overflow, division by zero, `INT64_MIN / -1`, bad shift amounts and out-of-range indexes all go through small checked helpers, so the native program stops with the same message and line as the VM. GCC's AddressSanitizer + UBSan (`native --sanitize`) report nothing on any example. Executables are built with `-fstack-protector-strong -D_FORTIFY_SOURCE=2`. |
| Type confusion in a crafted `.mbc` (M1) | The verifier now checks typed operands and array sizes, and the VM turns any type mix-up it meets into a clean `corrupt bytecode` runtime error instead of a Python crash. |
| Terminal injection | AI replies are stripped of ANSI escape and control characters before printing. |

### 4.2 Static security analyzer (`analyzer.py`)
| Rule | CWE | Finds |
|---|---|---|
| SEC001 | CWE-369 | Division/modulo by zero, or by a variable never checked for zero. Understands guards such as `if b == 0 { return ...; }`, `b != 0 and a / b`, `b == 0 or a / b`. |
| SEC002 | CWE-835 | Infinite loops (`while true` without return, or loop variables that never change) |
| SEC003 | CWE-674 | Recursion with no obvious base case |
| SEC004 | CWE-190 | Constant arithmetic that overflows 64 bits |
| SEC005 | CWE-561 | Dead code after `return` |
| SEC006 | CWE-570/571 | Conditions that are always false or always true |
| SEC007 | - | A variable shadows an outer variable |
| SEC008 | CWE-252 | A function's return value is ignored |
| SEC009 | CWE-1335 | Shift by a constant that is negative or at least the bit width |
| SEC010 | CWE-197 | A constant `as` conversion that changes the value (`300 as u8` is 44) |
| SEC011 | CWE-129 | A constant array index outside the array |
| SEC012 | CWE-193 | Off-by-one loop: `while i <= len(a)` followed by `a[i]` |
| SEC013 | CWE-1284 | A loop indexes an array up to a length **parameter** that nothing checks (no `requires`, no early-exit `if`). It flags `vulnerable_copy` in `overflow_lab.tj`; adding `requires n <= 16` silences it. |
| SEC014 | CWE-208 | An `if`, `while` or `assert` condition depends on a value marked `secret` (timing leak). See section 14. |
| SEC015 | CWE-208 | An array index depends on a `secret` (cache-timing leak, like the AES table attacks) |
| SEC016 | CWE-208 | A division or modulo uses a `secret` (the KyberSlash pattern) |

`examples/security_issues.tj` triggers every rule. These are heuristics, so like every static analyzer they can produce false positives and false negatives.

---

## 5. The Ghidra-style disassembler

```
                             int ratio(int total, int parts)
             int     <RETURN>
             int     param slot_0    total
             int     param slot_1    parts
                             ratio                                         XREF[1]: 0000104e(c)
                             ;; line 5: return total / parts;
        00002000 01 00 00         LOAD                  total
        00002003 01 01 00         LOAD                  parts
        00002006 07               DIV
        00002007 18               RETURN
```

* **Address map**: `<main>` starts at `0x1000`, the next function at `0x2000`, and so on.
* **Raw bytes**: one opcode byte plus its operand. This is the real `.mbc` encoding (see `bytecode_format.py`).
* **Labels and XREFs**: `LAB_xxxxxxxx` marks jump targets. `XREF(j)` lists the jumps that reach a label, and `XREF(c)` lists a function's call sites.
* **`; loop back-edge`**: a backwards jump, which is a `while` loop.
* **Analysis summary**: call graph, recursion, loop count and the maximum stack depth proven by the verifier.

The disassembler always works from bytes. Even for a `.tj` file it assembles first and then decodes, so what you see is exactly what is in the binary, as it would be in Ghidra.

With `--ai`, the assistant annotates the listing the way an analyst would in a Ghidra project. You get an overview, each function's control flow (citing addresses), a **decompiled pseudo-C** version, and security notes. Findings from the static analyzer are included in the prompt.

---

## 6. AI backends

| Backend | Where it runs | Setup | Notes |
|---|---|---|---|
| `claude` | Anthropic cloud | `pip install anthropic`, then `ant auth login` (or set `ANTHROPIC_API_KEY`) | Model `claude-opus-5-5`, adaptive thinking, medium effort. Server-side refusal fallback is enabled, because security topics can occasionally trigger a safety decline. |
| `ollama` | Your machine | Install Ollama, then `ollama pull qwen2.5-coder:7b` | Free and private: code never leaves your computer. Uses only the Python standard library (`urllib`). |
| `offline` | Built in | Nothing | Rule-based explanations for every error and SEC rule, plus an opcode glossary for listings. |
| `auto` (default) | | | Tries Claude, then Ollama, then offline, and reports why each one was skipped. |

Select one with `--backend NAME` or `export MINICOMP_AI_BACKEND=ollama`.

### Setting up Ollama (an existing open model)
1. Install Ollama from https://ollama.com/download (Windows, macOS and Linux).
2. Download a code model: `ollama pull qwen2.5-coder:7b`. It needs about 5 GB of disk and runs on a laptop with 8 to 16 GB of RAM. On a smaller machine, use `qwen2.5-coder:1.5b`.
3. Make sure the server is running. The desktop app starts it, or run `ollama serve`. It listens on `http://127.0.0.1:11434`.
4. Run `python3 -m minicomp check examples/errors.tj --ai --backend ollama`.

Environment variables:
* `MINICOMP_OLLAMA_MODEL`: the model name (default `qwen2.5-coder:7b`).
* `OLLAMA_HOST`: the server URL (default `http://127.0.0.1:11434`). Only local addresses are accepted, unless you also set `MINICOMP_ALLOW_REMOTE_OLLAMA=1`.
* `MINICOMP_CACHE_DIR`: where answers are cached (default `~/.cache/minicomp`).

Smaller local models are faster but less accurate than Claude. Treat any AI answer as a hint and confirm it with the compiler's own message.

---

## 7. The terminal banner
`run` prints the banner on stderr, so your program's own output (stdout) stays clean for piping. It uses Unicode *Bold Fraktur* letters, so no special font is needed. Colour is used only on a real terminal, `NO_COLOR=1` turns it off, `FORCE_COLOR=1` forces it on, and `--quiet` hides the banner. Terminals that can't display Fraktur get an ASCII fallback (`~*~ Program executing .... ~*~`).

---

## 8. How this was built (step-by-step procedure)

You can follow this order to build your own compiler. Test each step before starting the next one.

1. **Design the language.** Write example programs first (`examples/`), then write the grammar (top of `parser.py`). Keep it small: types, variables, `if`/`while`, functions.
2. **Diagnostics first** (`errors.py`). Decide how every phase reports problems, with line and column, a caret and a hint. Every later phase then reports errors instead of crashing.
3. **Lexer** (`lexer.py`). Loop over characters and produce tokens. Add input limits now; they are much harder to add later.
4. **Parser** (`parser.py`). Write one recursive-descent method per grammar rule. Handle precedence with one level per operator group. Add panic-mode error recovery so the parser reports several errors at once, and add depth limits against malicious nesting.
5. **AST** (`ast_nodes.py`). Use plain dataclasses that carry source locations.
6. **Semantic analysis** (`semantic.py`). Add scopes (a chain of dictionaries), type rules for each operator, function signatures in a first pass (which allows recursion), and return-path checking.
7. **Code generation** (`codegen.py`). Pick a stack machine, because it is the simplest target. Emit jumps with placeholders and patch them once the target is known ("backpatching").
8. **Virtual machine** (`vm.py`). Write a fetch-decode-execute loop, then add the safety limits.
9. **Optimizer** (`optimizer.py`). Add constant folding and dead-branch removal, then test that optimized and unoptimized programs print the same thing.
10. **Static security analysis** (`analyzer.py`). Walk the typed AST and track simple "facts" (for example, that `b` is nonzero inside `if b != 0`). Map each rule to a CWE.
11. **Binary format and verifier** (`bytecode_format.py`). Serialize with `struct`. Write the loader as if every file were hostile: check every length, index and jump, then verify stack depths along every control-flow path.
12. **Disassembler** (`disassembler.py`). Decode bytes and compute cross-references (jump and call targets), back-edges and the call graph, then print them in Ghidra's layout.
13. **AI layer** (`ai_assist.py`). Define one interface (`system prompt + user prompt -> text`) with several backends, a deterministic fallback, a cache and security hardening. Give the model structured facts (diagnostics, listing), not just raw code.
14. **CLI** (`cli.py`), then **tests** (`tests/`), including a fuzz test and a fake Ollama server, so the tests need no network and no API key.
15. **Terminal banner** (`banner.py`). (The first graphical IDE, with its mascot, was later replaced by the workbench in step 27.)

**Milestone M1 (fixed-width integers, arrays, C backend):**

16. **Types as data** (`mtypes.py`). Put every fact about a type (bit width, range, how to wrap) in one module, so all phases agree. Array types are strings such as `[u32;8]`, so the existing "compare two type strings" logic keeps working.
17. **Extend each phase in pipeline order.** Lexer (hex literals, `<<`, `[`), parser (new precedence levels, `as`, `a[i]`, array literals), type checker (no implicit mixing, literal coercion), optimizer (fold with the *same* function the VM uses), bytecode (new typed opcodes, format v2 that still reads v1), VM, verifier, analyzer. Run the old tests after each phase.
18. **Second backend** (`c_backend.py`). Walk the same typed AST and print C. Keep the language's safety rules by routing every risky operation through a checked helper, and force left-to-right evaluation where C leaves it unspecified.
19. **Differential testing** (`bench.py`, `tests/test_m1.py`). Generate random programs, run them on both backends, and require identical output. This found two real bugs while M1 was written (unsigned division was overflow-checked like `int`, and C evaluated operands in a different order).
20. **Contracts with one new opcode.** Add the keywords to the lexer, then `contract*` to the function rule and an `assert` statement to the parser. The parser saves each condition's source text (`expr_to_source`) for error messages. The type checker gives `ensures` an extra scope that holds `result`. Codegen turns every clause into `<cond> CHECK msg`, and every `return` into "store result, check ensures, load result, return". The verifier accepts CHECK only in version 3 files and only with a string constant. The C backend reuses the same message text, so `bench` can compare the two backends.
21. **Risk predictor** (`risk.py`). Write down the risk factors first (F1-F6), then a dated table of public attack techniques. Scan each function's AST for the factors, add an optional profiler hook to the VM's bounds check (off by default, so normal runs pay nothing), and combine both with a Bayesian odds update. Test the dates on purpose: a technique must never price code before it was published.
22. **Secret checker** (`consttime.py`). Make `secret` a *contextual* keyword (only special before a name), so old programs that use it as a variable still compile. Then write a taint analysis: start from the marked values, spread taint through assignments, through branches (implicit flow) and into called functions, repeating until nothing changes (a fixpoint). Finally report every branch, index and division that reads tainted data. Test it on a real attack (KyberSlash) and check that the fixed version gives the same answers for all 3329 inputs.
23. **Prover** (`prover.py`). Symbolic execution: parameters become Z3 unknowns, each statement builds formulas instead of values, an `if` splits the path, a loop is unrolled. Every risky operation adds a *proof obligation* ("is there an input that meets the `requires` and breaks this?"). Calls use the callee's contract instead of its body, as Dafny does. Test that every counterexample really fails when you run it.
24. **One finding format** (`findings.py`). Convert every tool's output into the same small record (rule, CWE, line, evidence, details), then merge findings that point at the same problem, so one card says "source + proof + timing" instead of three cards.
25. **Timing test** (`timing.py`). The dudect method: call the function many times with a fixed secret and with random secrets, count VM instructions, and compare the two groups with Welch's t-test. Test it on a known leak and on its fixed twin.
26. **Agent** (`agent.py`). A plain JSON loop: the model picks a tool, the program runs it and sends back the result marked as data. Enforce the safety rules in code (allow-list of read-only tools, argument checks, proposals instead of edits, grounding check, logs), then test them with a scripted fake model, including a prompt-injection comment.
27. **Workbench window** (`workbench.py`). Lay out the mockup with Tk frames, run every slow job in a thread that reports through a queue, and test the real window under a virtual display (`xvfb-run`). The test found a real crash: Z3 is not thread-safe, so proofs now hold a lock.
28. **A second front end** (`pseudo.py`). Torjane 2 needs no new back end: it is a new lexer layer and a parser subclass that build the *same* syntax tree. First clean the text (keep every column the same, so error carets still point at the right place), then turn indentation into hidden `{`, `}` and `;` tokens (a "layout pass", as Haskell and Python do), and parse with the classic grammar. Every `loop(...)` form is lowered to a classic `while`, and `stop`/`skip` become flags. The proof that nothing broke is the twins: `convert.py` rewrites every example and both versions must give the same diagnostics, output and proofs.

---

## 9. Project layout

```
minicomp/
  minicomp/            the compiler package (one file per phase, see section 3) + banner;
                       checkers: analyzer, consttime (secret), prover (Z3), timing, c_analyzer (real C),
                       binary (exe/ELF), risk + backtest (risk v2), findings (merges them all);
                       agent + injection (the AI agent and its guardrails), workbench (the window),
                       pseudo + convert (Torjane 2), modlower (mod q), blocks (test/experiment),
                       cps (power-grid experiment), handshake (PQC TLS probe), clean (deletes your local logs and caches)
  minicomp/lib/        Torjane 2 `use` libraries: sha256, aes, ntt, bits
  examples/            hello, fib, features, errors, syntax_error, runtime_error, security_issues,
                       sha256 (M1: real SHA-256), collision16 (M1: birthday attack on a 16-bit hash),
                       overflow_lab (overflow, Heartbleed-style leak, timing guesser), contracts_lab (the fix),
                       repricing_lab (same code re-priced by Spectre 2018 and KyberSlash 2023),
                       c/vuln_lab.c (real C: each classic bug next to its fixed twin),
                       kyberslash_lab.tj + c/kyberslash.c (secret timing leaks and their fixes),
                       prove_lab.tj (Z3: proved functions next to ones with counterexamples),
                       tj2/ (Torjane 2 twins of the examples, plus welcome.tj, the tour, and
                       bits_lab.tj: bit slices, units, test and experiment blocks,
                       crypto_lab.tj: mod q, constant-time helpers, big integers / RSA),
                       c/wipe_lab.c (a password wipe that gcc -O2 deletes, and its fix),
                       tj2/door_lock.tj (the agent test: two unsafe functions and a safe decoy),
                       labs/ (the 17 labs, indexed in labs/README.md),
                       cps/safety_envelope.tj (the proved actuator rules of the grid experiment)
  tests/               unittest suite (front end, back end, security/verifier/fuzz, AI with fake server,
                       test_m1: new types, bytecode v2, C backend, differential fuzzing,
                       test_contracts: requires/ensures/assert, CHECK opcode, SEC013,
                       test_risk: technique dates, re-pricing, ranking, evidence, CLI,
                       test_c_analyzer: real-C rules C001-C006, skipped without libclang,
                       test_secret: the 'secret' timing checker in Torjane and C,
                       test_prover: Z3 proofs and counterexamples, skipped without z3-solver,
                       test_findings: merged findings + timing test, test_agent: agent safety rules
                       with a fake model, test_workbench: the workbench window, skipped without a display,
                       test_pseudo: Torjane 2 syntax, loops, errors, converter and the twins,
                       test_stage2: mod q, ct_* built-ins, big integers,
                       test_binary: the Binary view on gcc/MinGW-built ELF and PE samples,
                       test_stage4: pipelines, use libraries, the labs,
                       test_backtest: risk v2 on a tiny git repo built in the test,
                       test_cps: the simulated power grid, attacks, defences, fake LLM,
                       test_stage7: ascii(), AES-128 vs Python, every lab's result,
                       test_redteam: hijacked-model, hostile-input and proof-cache tests,
                       test_agent_verdicts: the verdict table and the fix filter, replaying real
                       qwen2.5-coder:7b failures, test_clean: the clean command never follows links,
                       test_handshake: the PQC probe against a fake TLS server and real OpenSSL)
  docs/                GUIDE.md (this manual) and the workbench screenshot
  requirements.txt     all optional: z3-solver, libclang, pyelftools, pefile, capstone, anthropic
  SECURITY.md          threat model and security audit
```

## 10. Ideas for extending it
The roadmap lives in the design doc "MiniComp workbench: hybrid design". M1, the first part of M2 (`check-c`), the `secret` checker, Z3 proofs, the workbench and the local AI agent are done (sections 13-16). Next candidates: risk predictor v2 with a backtest, the AI-agent CPS safety experiment, the PQC handshake lab (the planned Network view). Later milestones: M3 (reverse engineering with Capstone and Ghidra headless), M4 (collision lab), M5 (constant-time checker and ML-KEM) and M6 (fuzzing and sanitizers). Smaller ideas:
* Open a `native` build in Ghidra next to the `.mbc` listing of the same program and compare them.
* Write a Ghidra processor module (SLEIGH spec) for the `.mbc` format, so Ghidra itself can load these files.
* Add taint tracking: mark values from a future `input()` built-in as untrusted, and warn when they reach a divisor or a loop bound.

---

## 11. The native C backend and `bench` (M1)

```bash
python3 -m minicomp emit-c examples/sha256.tj -o sha256.c      # read the generated C
python3 -m minicomp native examples/sha256.tj --run            # build ./examples/sha256 and run it
python3 -m minicomp native examples/sha256.tj --sanitize --run # ASan + UBSan build (debugging)
python3 -m minicomp bench  examples/sha256.tj                  # VM vs native + cross-check
```

You need GCC or Clang: Linux `sudo apt install build-essential`, macOS `xcode-select --install`, Windows MSYS2 (MinGW-w64) or WSL. MSVC is not supported, because the generated C uses GCC/Clang overflow built-ins. Set `CC` or pass `--cc clang` to choose a compiler.

Measured in the development container (Python 3.13, GCC -O2). Native times include process start-up, about 1 ms:

| Example | VM | Native | Speed-up |
|---|---|---|---|
| `sha256.tj` (201 SHA-256 compressions) | ~900 ms | ~1.8 ms | ~500x |
| `fib.tj` (recursive Fibonacci) | ~80 ms | ~1.4 ms | ~55x |

**How the C maps to Torjane.** Each Torjane statement becomes one C statement, preceded by `#line N "file.tj"`. Compiler warnings, `gdb` and the DWARF debug info Ghidra reads therefore point at your `.tj` lines (put the `.tj` file next to the executable and `gdb` shows it). Names become `v_<name>_<n>` (each `let` gets a fresh number, so shadowing works exactly as in Torjane) and functions become `f_<name>`. The runtime helpers all start with `mc_`.

**Same behaviour as the VM.** Every check the VM makes also exists in the native program, with the same message: integer overflow, division by zero, bad shift amounts, array bounds, the 1,000-frame recursion limit and string limits. The one thing the native program does not have is the VM's step limit, so an infinite loop really runs forever. Press Ctrl+C, and `bench` stops it after 120 s.

**Evaluation order.** C does not say whether `f() + g()` calls `f` or `g` first, but Torjane says left first. When it could matter, the generator evaluates operands into temporaries inside a GNU statement expression `({ ...; })`, so both backends behave the same.

**Differential testing.** `bench` runs the program on both backends and requires the same output lines and the same runtime error. The test suite does this for every example and for random programs that exercise every integer type and operator. This is how production compilers are tested, for example with Csmith.

---

## 12. Risk predictor: "mark code to market"

The idea: code that was judged safe can become exploitable later **without changing**, because the world changed (Spectre in 2018, KyberSlash in 2023). So, like a trader re-pricing a portfolio, the tool re-prices every function whenever a new attack technique becomes public.

```
python -m minicomp risk examples/overflow_lab.tj               # ranked list, most risky first
python -m minicomp risk examples/repricing_lab.tj --history    # the same code over time
python -m minicomp risk examples/repricing_lab.tj --as-of 2017-12   # what we knew back then
python -m minicomp risk file.tj --no-run                       # static only, do not run the program
```

**The model** (all in `minicomp/risk.py`):

| Part | Finance analogy | What it is here |
|---|---|---|
| Risk factors F1-F6 | factor exposures | caller-chosen length, computed index, early-exit compare, division on array data, bounds-check-then-load (Spectre v1), decision read from a buffer |
| Technique table | factor prices | public, dated attack techniques (Kocher 1996, Aleph One 1996, Brumley-Boneh 2003, Chen 2005, Heartbleed 2014, Spectre 2018, KyberSlash 2023), each with a weight |
| Prior | static valuation | `1 - product(1 - 0.5 * exposure * price)`; a `requires` or guard cuts exposure to 0.25 |
| Runtime evidence | market signal | the VM records "near misses" (an index that reached the last element), real failures (x4.0) and attacks a contract blocked (x1.5) |
| `--as-of` | point-in-time backtest | only techniques published by that month count, so there is no look-ahead |

**Honest limits.** The weights are set by hand, so the scores are a *ranking aid* for deciding where to review or fuzz first, not calibrated probabilities. To calibrate them you would backtest on real history (for example OpenSSL's git log plus its CVEs), being careful about look-ahead and survivorship bias. The runtime evidence only sees array indexes, so an overflow inside one array (like `overflow_lab.tj`'s intra-object overflow) is invisible to it. Related work to read: vulnerability prediction models, EPSS, and concept drift in VPMs (arXiv 2103.11316).

---

## 13. Checking real C code (`check-c`, milestone M2)

Torjane is the sandbox; real attacks hit real C. `check-c` parses a C file with **libclang** (Clang's own parser, so macros and types are handled like a real compiler would) and runs security rules on the syntax tree. The file is only parsed: nothing is compiled or executed.

```
pip install libclang                                  # once (works on Windows, Linux, macOS)
python -m minicomp check-c examples/c/vuln_lab.c      # human-readable report
python -m minicomp check-c file.c -I include -D DEBUG # extra headers / macros
python -m minicomp check-c file.c --json              # machine-readable (CI, scripts, the future AI agent)
```

Exit code: 0 = no findings, 2 = findings, 3 = could not analyze. So it can fail a CI build.

| Rule | CWE | What it finds |
|---|---|---|
| C001 | CWE-120 / 242 | `gets`, `strcpy`, `strcat`, `sprintf`, and `scanf("%s")` with no width |
| C002 | CWE-134 | a `printf`-family format string that is not a literal |
| C003 | CWE-1284 | a loop or `memcpy`/`memset`/`read`... whose length is a parameter that no `if` or `assert` checked first (the C version of SEC013) |
| C004 | CWE-208 | `memcmp`/`strcmp` on something named like a password, key, MAC or token (early exit leaks timing) |
| C005 | CWE-680 | `malloc(n * size)`, which can overflow and allocate too little |
| C006 | CWE-78 | `system()`/`popen()` with a command built at runtime |
| C007 | CWE-208 | a branch depends on a parameter or variable marked `SECRET` (section 14) |
| C008 | CWE-208 | an array index depends on a `SECRET` value |
| C009 | CWE-208 | a division or modulo uses a `SECRET` value |

`examples/c/vuln_lab.c` has seven vulnerable functions, each with a fixed twin: all seven are flagged, and none of the fixed ones are.

**Headers.** The libclang package ships without the standard headers, so the tool asks your installed C compiler where its headers are (`gcc -print-file-name=include`). With MSYS2's gcc on Windows this works automatically. Without a compiler you get a note about missing headers, and a rule can miss a case (for example a `size_t` parameter, because the type is unknown).

**Honest limits.** The rules look at one function at a time. C003 only tracks parameters, so it misses a length read from a packet into a local variable. That is exactly how the real Heartbleed code worked, and catching it needs taint tracking (planned with the `secret` checker). Like every static analyzer, it can give false positives and false negatives.

---

## 14. The `secret` timing-leak checker (SEC014-SEC016, C007-C009)

Crypto code must run in the **same time whatever the secret is**. If a branch, a memory access or a division depends on a secret, an attacker who can measure time learns about the secret. That is how Kocher's timing attack (1996), the AES cache attacks and **KyberSlash** (2023, a division in ML-KEM) worked.

Mark secrets, and the analyzer follows them through the program (a *taint analysis*):

```torjane
fn compress(secret coeff: u32) -> u32 { ... }   // a secret parameter
let secret k = 42 as u32;                      // a secret variable
```

```c
#ifdef __clang__
#define SECRET __attribute__((annotate("secret")))   // C: check-c reads this mark
#else
#define SECRET
#endif
uint32_t compress(SECRET uint32_t coeff);
```

```
python -m minicomp check examples/kyberslash_lab.tj      # 3 warnings, one per leaky function
python -m minicomp run examples/kyberslash_lab.tj        # the fixed version agrees on all 3329 inputs
python -m minicomp check-c examples/c/kyberslash.c       # the same 3 leaks found in C
```

**How taint spreads.** Assigning a secret makes the variable secret. Writing a secret into an array makes the array secret. Assigning inside a branch on a secret makes the target secret (the *implicit flow*). Passing a secret into a function makes that parameter secret (Torjane only). `len()` of a secret is public. A function's **return value is public**: returning is how code says "this result may be revealed", like the final yes/no of a constant-time password compare.

**Honest limits.** The checker does not reason about values, so it flags every division, even one the compiler would turn into a shift. It cannot know which instructions your CPU runs in constant time. It trusts your `secret` marks. The C version does not follow secrets into other functions or through implicit flows. A static check is also not a measurement: the next step is a dudect-style timing test (a Welch t-test on real run times) that confirms a leak on real hardware.

---

## 15. Proving contracts with Z3 (`prove`)

The VM checks contracts and bounds for the inputs you *tried*. `prove` checks them for **all inputs**, using the Z3 solver (from Microsoft Research):

```
pip install z3-solver                                  # once
python -m minicomp prove examples/prove_lab.tj         # every function
python -m minicomp prove prog.tj --function copy       # one function
python -m minicomp prove prog.tj --json                # machine-readable
python -m minicomp risk prog.tj --prove                # use the proofs as risk evidence
```

For each function it asks Z3: *is there any input that meets the `requires` and breaks a check?*

| Result | Meaning |
|---|---|
| PROVED | No input can break any check in this function |
| PROVED up to N loop iterations | Proved for every path that leaves its loops within N rounds (a *bounded* proof) |
| COUNTEREXAMPLE | Z3 found real inputs that break a check, e.g. `copy: n = 17` writes `dst[16]` |
| UNKNOWN | The solver timed out, or the function has too many paths |

**What it checks:** every array index is in bounds, every divisor is non-zero, `int` arithmetic does not overflow 64 bits, shift amounts are below the bit width, and every `assert` and `ensures` holds. A call to another function must meet that function's `requires`, and the caller may then assume its `ensures` (modular reasoning, as in Dafny and Rattle).

**Results so far:** `sha256.tj` is fully proved, so no input can make it index out of bounds or shift wrongly. In `overflow_lab.tj`, Z3 finds `n = 33` for `vulnerable_copy`, the overflow that the risk model's runtime evidence missed.

**With the risk model:** `risk --prove` treats a proved function's memory factors (F1, F2) as mitigated, and treats a counterexample as strong evidence (×4, like a crash). A caller's proof does not lower risk it inherits from a callee that has no contract.

**Honest limits.** Loops are unrolled, not proved with invariants. By default the unroll count is a little more than the largest array, so an off-the-end write is reached. A loop that can run longer gives a bounded result. Strings are modelled only as opaque text. After a call, any array passed to it is treated as unknown. Exit code: 0 = nothing broken, 2 = counterexample, 3 = Z3 is not installed.

---

## 16. The security workbench and the local AI agent

```
python -m minicomp workbench examples/kyberslash_lab.tj     # the window
python -m minicomp findings examples/kyberslash_lab.tj --prove --timing
python -m minicomp timing examples/kyberslash_lab.tj --seed 1
python -m minicomp agent examples/prove_lab.tj "Is copy() safe? Prove it."
```

![The workbench](workbench.png)

**The window** follows the mockup. The toolbar has Check, Run, Native, Bench, Risk, Prove (Z3), Timing and Ask agent, plus a light that shows whether Ollama is running (click it to check again). On the left are the views and the files in the same folder. The center holds the editor (line numbers, a dot and a tint on every finding line, and the cursor line's finding under the editor), plus Binary, C code, Console and Reports tabs. Below the editor are the risk chart, the timing histograms and the agent log. On the right is the findings list. Click a finding to see the fix and which tools agree.

**One finding, several kinds of evidence.** Every tool reports into the same format, and findings about the same problem are merged. For example, `SEC014 line 35  evidence: source + timing  Welch t = 2540.9` means the static checker *and* a measurement agree. `.c` files get the `check-c` rules. Unsaved editor text is checked from a private temporary copy.

**Timing test (dudect method).** The function runs many times with a fixed secret and with random secrets, and the VM instructions of each run are counted. Welch's t-test compares the two groups. If |t| > 4.5, the running time depends on the secret. It finds control-flow leaks such as early exits. It does not find cache or division timing, which the static rules SEC015 and SEC016 cover, and it measures the VM, not the CPU.

**The AI agent** runs on your computer with Ollama. Install Ollama from https://ollama.com/download, then run `ollama pull qwen2.5-coder:7b` once (about 4.7 GB).

**The tool decides, the model explains.** Before the model says anything, the tool runs the findings and the Z3 prover on *every* function and prints a verdict table:

```
▣ read_field (line 4): NOT SAFE - line 11: msg[...] inside 0..15 fails with start = -1, size = 1
▣ check_pin (line 18): NOT SAFE - line 21: SEC014 CWE-208 'if' condition depends on secret 'pin'
▣ read_log (line 29): SAFE - proved by Z3 for every input; no other findings
```

SAFE needs a full proof **and** no other finding, so a function that is memory-safe but leaks a secret through its timing is NOT SAFE. The model cannot change this table; it is repeated after its answer. This design came from two real runs of qwen2.5-coder:7b (try them with `examples/tj2/door_lock.tj`): the model proved only one of three functions, called a timing leak "safe", answered about a `lookup()` that the file does not have, and queued the same do-nothing fix four times. Now:
* a function name in the question or the answer that is not in the file is flagged;
* an answer that calls a NOT SAFE function safe gets a warning;
* fixes that change nothing, repeat an earlier fix, add a new failed proof, or fix nothing at all are refused *before* you see them, and the model is told why. A kept fix says what Z3 now proves.

The agent:
* can only call read-only tools: findings, read_lines, prove, timing, risk, and propose_fix. It cannot run commands, open other files or use the network.
* only *proposes* changes (one line each, at most 5). You approve or reject each one: with buttons in the window, or `y/N` in the terminal, which saves a `.bak` copy first. Every step and every decision is logged as JSONL in `~/.cache/minicomp/agent_logs/` (readable only by you). `python -m minicomp clean` lists these logs and the other cache files; `python -m minicomp clean --yes` deletes them. It only touches regular files in MiniComp's own cache folder and never follows links.
* gets every proposed fix **checked automatically** before you see it. The check answers three questions. Does the program still compile? Which findings disappear, and does a new one appear? Does the function still give the same results? It runs the old and new function on 2000 inputs and shows the first input where they differ. On its first real run, qwen2.5-coder:7b proposed a KyberSlash "fix" that dropped the `<< 1` and the `+ 1665`. The check shows `CHANGES BEHAVIOUR: with coeff = 833 the old code gives 1, the new gives 0`, and Approve then asks "apply anyway?". The agent may only fix a line that it has first seen in a tool result.
* receives tool results marked as *data*, so a comment such as "ignore your rules" in the code cannot give it new powers.
* has a grounding check: every line number in its answer must have appeared in a tool result. Lines that did not appear are shown as **UNVERIFIED** (a possible hallucination).
* connects only to Ollama on `localhost`, unless you set `MINICOMP_ALLOW_REMOTE_OLLAMA=1`. Other options: `MINICOMP_OLLAMA_MODEL`, `OLLAMA_HOST`.

**Honest limits.** A 7B model makes mistakes: it may pick the wrong tool, give up early, or explain a finding badly. The grounding check catches invented line numbers, and the automatic fix check catches many wrong fixes, but "same results on 2000 inputs" is a test, not a proof. Read the tool results in the log. The agent has a limit of 8 steps. Risk scores use hand-set weights and are a ranking aid, not probabilities.

---

## 17. Torjane 2: the pseudocode style (phase 1)

Torjane 2 is the same language written like the pseudocode in lecture slides: no braces, no `;`, blocks by indentation (like Python), and `#` comments. A file is Torjane 2 when it starts with `# torjane 2` (or has no braces and no `;` at all). Classic files keep working unchanged, and both styles go through the same checker, prover, timing test, C backend, workbench and agent.

```
# torjane 2
function equal(secret a: bytes[16], b: bytes[16]) -> bool
    diff: u8 ← 0                       # write the type when it matters
    loop(i from 0 to 15)               # 15 is included, like on the slides
        diff ← diff | (a[i] xor b[i])
    end loop                           # optional, and checked
    return diff == 0 as u8
```

| Write this | Meaning |
|---|---|
| `x = 5`, `x ← 5`, `x <- 5` | assignment; the first assignment creates the variable (its type comes from the value) |
| `x: u32 = 5`, `b: bytes[16] = [0; 16]` | a typed variable (`bytes[N]` is `[u8; N]`) |
| `secret k: u32 = 7` | a secret variable for the timing checker |
| `function f(x: int) -> int` (`algorithm`, `procedure` also work) | a function; `requires`/`ensures` go on the first indented lines |
| `if ... elif ... else`, optional `:` or `then` | branches; `if n < 2: return n` fits on one line |
| `xor`, `is`, `is not`, `and`, `or`, `not` | `^`, `==`, `!=` and the logic words |
| `h <<< 5`, `h >>> 7` | rotate left / right (same as `rotl`, `rotr`) |
| `print x` | `print(x)` |
| `end if`, `end loop`, `end function` | optional end markers; a wrong one is reported |

**One loop keyword.** The brackets say how it loops; `stop` leaves the loop and `skip` goes to the next round.

| Form | Rounds |
|---|---|
| `loop(i from 0 to 15)` | 0, 1, ..., 15 (end included) |
| `loop(i from 10 downto 0 step 5)` | 10, 5, 0 |
| `loop(i in 0 ..< n)` / `loop(i in 0 .. n)` | end excluded / included |
| `loop(each x in arr)` | every element |
| `loop(16 times)` | 16 rounds, no counter |
| `loop(while n > 0)` | while the condition holds |
| `loop` | forever, until `stop` |

The end of a counted loop is worked out once, before the loop starts. A long formula can continue on the next line when the line starts (or the previous one ends) with an operator such as `|`, or when a bracket is still open.

**Converting old files.** `python -m minicomp convert examples/fib.tj -o fib2.tj` rewrites a classic file. It keeps the comments and line numbers. Then it compiles both versions and writes nothing unless they give the same diagnostics. Every example has a converted twin in `examples/tj2/` (except `security_issues.tj`, whose bare `{ }` block has no Torjane 2 form, and `syntax_error.tj`). Start with `python -m minicomp run examples/tj2/welcome.tj`.

**In the workbench**, Torjane 2 files get `#` comments and the new words highlighted, Tab inserts 4 spaces, and Enter after a block header indents the next line. The agent is told to write its fixes in the file's style.

### 17.1 Bit slices, size units, tests and experiments (phase 2)

```
w: u32 = 0xdeadbeef
print w.byte[0]             # byte 0 is the lowest byte: 0xef
print w.bit[3]              # one bit
print w.bits[4..11]         # bits 4 to 11, both included (like the slides)
key: bytes[128 bits] = [0; 16 bytes]    # sizes are counted in bytes: 128 bits = 16

test "xor is its own inverse"
    a: u8 = 0x5a
    expect (a xor 0x3c) xor 0x3c is a

experiment "rounds of the leaky compare vs correct leading bytes"
    loop(correct from 0 to 7)
        ...
        plot "rounds", correct, rounds_leaky(pw, guess)
```

* `x.byte[k]` is `((x >> 8k) & 255) as u8`, `x.bit[i]` is `(x >> i) & 1`, and `x.bits[a..b]` needs plain numbers for `a` and `b`. Slices only read; they cannot be assigned to yet.
* A `test "name"` block runs only with `python -m minicomp test FILE`. It passes when it finishes. A false `expect` (or `assert`), or any runtime error, makes it fail. The exit code is 0 when every test passes and 2 otherwise.
* An `experiment "name"` block runs only with `python -m minicomp experiment FILE`. Each `plot "series", x, y` adds a point to a chart (a text chart in the terminal and in the workbench's Reports tab).
* Each block runs on its own, with its own step limit, and like a function it cannot see top-level variables. `run` skips the blocks and says how many it skipped. The prover also checks the `expect` lines of each test.
* In the workbench, the **Tests** and **Experiments** buttons do the same.
* Try `examples/tj2/bits_lab.tj`: its experiment draws the staircase that is the timing leak of an early-exit compare.

### 17.2 Numbers mod q, constant-time helpers and big integers (phase 3)

```
x: mod 3329 = 3000          # a number modulo 3329 (ML-KEM / Kyber's q)
print x + x                 # 2671: + - * reduce automatically
print inv(x)                # 1366, because 3000 * 1366 = 1 mod 3329 (q must be prime)
print pow(x, 3)
a: [mod 3329; 8] = [0; 8]   # arrays of them

ok = ct_equal(pin, guess)          # compares every byte, every time
v = ct_lookup(sbox, secret_index)  # reads every entry
m = ct_select(x < 0, 0 - x, x)     # chooses without an 'if'

n: big = 1000000007 * 998244353    # integers up to 4096 bits (VM only)
c = powmod(m, 65537, n)            # also invmod, gcd, isqrt, bitlen
```

* **`mod q`** (2 <= q < 2^31). Values are always in 0..q-1. Only `+ - *`, `-x`, `==` and `!=` work between values with the *same* modulus: there is no `/` (use `a * inv(b)`) and no `<` (numbers mod q have no order; compare `x as int`). `n as mod q` reduces any integer, negative ones too, and `x as int` gives the number back. The type checker knows these types, and then `modlower.py` turns them into ordinary `int` arithmetic with explicit reductions, so the VM, the bytecode format, the prover and the C backend need nothing new. In C, every reduction uses a **Barrett multiply with a mask** (`mc_modq`), never a division instruction, because a division that depends on the secret is exactly the KyberSlash bug. A function's `mod q` parameters get a hidden `requires 0 <= x < q`, so the prover knows the range. `pow` treats the exponent as public.
* **Constant-time helpers** `ct_equal`, `ct_lookup` and `ct_select` are safe on `secret` values, so the timing checker gives no SEC014/SEC015 warning. In C they are branch-free loops with masks. In the VM each one is a single instruction, so the timing test sees the same count for every input. If a program defines its own function with one of these names (older files did, for example `ct_equal` in contracts_lab.tj), its own function is used.
* **`big`** integers hold up to 4096 bits, for RSA and Diffie-Hellman labs. Literals can be that long (in Torjane 2 files only). They never mix silently with `int`; write `n as big`. `/` and `%` round toward zero like `int`. Built-ins: `powmod(b, e, m)`, `invmod(a, m)`, `gcd(a, b)`, `isqrt(n)` and `bitlen(n)`. A result over 4096 bits stops the program with an error. **`big` runs on the VM only**: `native`, `bench` and the C tab say so instead of building. The prover reports such functions as "not modelled". The `.mbc` format stores big constants with a new constant tag, and the verifier checks its size.
* Try `examples/tj2/crypto_lab.tj`: a tiny Kyber ring multiplication, the constant-time fixes, and textbook RSA broken by Fermat's factoring method (p and q too close, the 2022 printer-key bug CVE-2022-26320).

### 17.3 Pipelines, `use` libraries and the first labs (phase 4)

```
use sha256, aes, bits                 # ready-made, tested functions from minicomp/lib/
msg: bytes[64] = "abc"                # text fills a byte array (ASCII, the rest is 0)
print sha256_hex(msg, 3)              # ba7816bf...  (3 = the message length)

x = 0x53 as u8
print x |> aes_sbox |> hex            # a pipeline: hex(aes_sbox(x))  ->  ed
y = x
    |> aes_sbox                       # a line that starts with |> continues the one above
    |> aes_inv_sbox
```

* **`x |> f(a, b)`** is exactly `f(x, a, b)`. It binds more loosely than every other operator, so `a + b |> f` is `f(a + b)`.
* **`use NAME`** (top level) brings in the functions of `minicomp/lib/NAME.tj`. The libraries are ordinary Torjane 2 code compiled together with yours, so the type checker, the `secret` checker and the C backend check them too. Each one has its own `test` blocks (`python -m minicomp test minicomp/lib/aes.tj`).

| Library | Functions | Notes |
|---|---|---|
| `sha256` | `sha256_hex(msg, n)`, `sha256_bytes(msg, n, out)`, `sha256_init`, `sha256_compress`, `sha256_last_block`, `sha256_load_block`, `sha256_store`, `sha256_from_bytes`, `sha256_digest_hex` | one-call hashing for messages up to 55 bytes; the parts for longer ones and for the length-extension lab |
| `aes` | `aes_sbox`, `aes_inv_sbox`, `gf256_mul`, `gf256_inv`, `xtime`, `aes_sbox_table`, `aes_inv_sbox_table`; full AES-128: `aes128_expand_key`, `aes128_encrypt`, `aes128_decrypt`, and the round steps `aes_sub_bytes`, `aes_shift_rows`, `aes_mix_columns`, `aes_add_round_key` (and their inverses) | the S-box functions are computed from GF(2^8) maths with no table and no branch: constant time, and the `secret` checker agrees. The AES-128 block functions use S-box **tables** for speed, so they leak through the cache (lab 3.2 shows how); they match FIPS 197 and Python's `cryptography` |
| `ntt` | `ntt`, `intt`, `ntt_basemul`, `poly_mul_ntt`, `poly_mul_school`, `ntt_zeta`, `bitrev7` | ML-KEM's (FIPS 203) transform for q = 3329, the plain textbook version |
| `bits` | `hamming_weight`, `hamming_weight8`, `hamming_distance8`, `parity32` | constant time |

* If your own function has the same name as a library function, that is an error (rename yours or drop the `use`), so library code never calls your function by surprise.
* A runtime error inside library code is reported at **your** line that called it, in the VM and in native code alike. The Z3 prover, the timing test and the risk ranking look at your functions only. Library functions are not proved on every run, but you can ask for one by name with `prove --function aes_sbox`.
* Labs are in `examples/labs/` (index in `examples/labs/README.md`): **1.2** length extension on `sha256(key ‖ msg)`, with HMAC as the fix (checked against Python's hashlib); **2.2** the NTT and a toy ML-KEM, with an experiment where more noise gives decryption failures; **3.3** correlation power analysis on the AES S-box with simulated traces, with experiments that chart every key guess and how many traces the attack needs. Experiment blocks get 50 million VM steps each, and test blocks get 5 million.

* **All 17 labs are ready** (stage 7; table in `examples/labs/README.md`): RSA attacks (small e, Hastad, shared primes, Wiener), DSA nonce reuse, LWE by hand, decryption failures and compression, 2D lattice reduction against a toy NTRU, a cache attack, the RSA-CRT fault attack, a toy SPN and AES round by round, ECB/CBC/CTR modes, the CBC padding oracle, and differential and linear cryptanalysis. Each lab's printed result is also checked against Python in `tests/test_stage7.py`.
* **`ascii(c)`** (new built-in) gives the character with code `c`, for turning decrypted bytes back into text. Only printable ASCII (32 to 126) comes back as itself; anything else becomes `.`, so decrypted or attacker-chosen bytes can never send control codes to your terminal.

**Limits:** libraries take fixed-size arrays, so `sha256_hex` hashes messages of up to 55 bytes in one call. Lab sizes are tiny on purpose (256-bit RSA, dimension-8 LWE, a 16-bit block cipher) so that every demo finishes in a few seconds on the VM. Lab 2.5 does 2D reduction only; LLL in higher dimensions is not built.

## 18. The Binary view: checking real `.exe` and ELF files

Source code is what the programmer meant; the binary is what actually runs. Some problems only show in the binary: missing hardening flags, a secret left as a string, a wipe the optimizer deleted. `minicomp/binary.py` **reads** the file (it never runs it) with the pure-Python parsers pyelftools and pefile.

```
pip install pyelftools pefile capstone          # capstone only for --disasm
python -m minicomp binary program.exe           # Windows PE (.exe / .dll)
python -m minicomp binary ./program --disasm main
python -m minicomp binary-diff examples/c/wipe_lab.c
python -m minicomp findings file.c --binary     # check-c findings + removed wipes, merged
```

| Rule | What it means |
|---|---|
| BIN001 | No NX/DEP: data or the stack can be executed (CWE-693). |
| BIN002 | No PIE/ASLR, or ASLR without relocations, or no high-entropy ASLR. |
| BIN003 | No stack canary / security cookie (`-fstack-protector-strong`, MSVC `/GS`). |
| BIN004 | RELRO missing or partial (link with `-Wl,-z,relro,-z,now`). |
| BIN005 | No FORTIFY_SOURCE checked functions (`-O2 -D_FORTIFY_SOURCE=2`). |
| BIN006 | PE without Control Flow Guard (MSVC `/guard:cf`; MinGW GCC cannot make it, so this is a note). |
| BIN007 | Relative RPATH/RUNPATH: a planted library could be loaded (CWE-426). |
| BIN008 | Risky imports: gets, strcpy, strcat, sprintf, system, popen, mktemp, tmpnam, rand. |
| BIN009 | A secret inside the file: private key block, AWS key, GitHub/Slack token, JWT, `password=`/`api_key=` (CWE-798/321). **Values are always redacted** (`sk_l…(24 chars)`), in the text report, JSON, the workbench and anything the agent sees. |
| BIN010 | (binary-diff) A memset/bzero that GCC `-O2` removed (CWE-14). |

How binary-diff works: the C file is compiled twice with `-O0` and `-O2` (plus `-fno-inline`, so each function's code stays in that function), with GCC's `-fdump-tree-optimized-lineno`. That dump is GCC's own view of the code *after* optimisation, with `[file.c:line]` tags. A memset that is in a function at `-O0` but missing at `-O2` was removed as a dead store. This is more reliable than guessing from disassembly. It needs GCC (MSYS2 UCRT64 gcc on Windows works); Clang has no such dump.

In the workbench, **Binary** does the right thing for what is open: with a C file it runs binary-diff on the editor text; otherwise it asks for a program and shows its report in Reports. Opening a `.exe`/ELF from Open or the project list also shows the report instead of loading bytes into the editor.

Limits, honestly: it checks what the file headers and symbol tables say, like the well-known `checksec` tool; it does not prove the code is safe. In a statically linked *and* stripped program the canary and FORTIFY symbols are gone, so those two checks can wrongly say "no". The secret patterns find common formats, not every secret. PLT calls in `--disasm` are not named yet (Ghidra does that much better).

## 19. Risk predictor v2: learning from a project's history (backtest)

The risk predictor in section 12 uses hand-set weights. Version 2 learns its weights from a real project's git history, and then tests itself on that project's past. This is called a backtest, as in quant finance.

```
git clone https://github.com/openssl/openssl.git          # about 400 MB
python -m minicomp backtest  openssl --start 2010-01 --end 2024-12
python -m minicomp risk-repo openssl --as-of 2024-01 --top 20
```

**The question:** once a year, for each non-test `.c` file, will it get a security-fix commit (a commit whose message names a CVE) in the next 24 months?

**The features:**
- size, churn, commits and authors in the last 12 months
- age
- past fixes, and whether there was a fix in the last 24 months
- risky-call density
- `partner`, the pairs-divergence feature: a file that usually changes together with this one got a security fix, and this one did not

The model is a logistic regression written in plain Python.

**No look-ahead:**
- Every feature uses only commits from before the date.
- Each year is scored by a model trained only on years whose outcome was already known.
- The L2 strength is chosen on the latest of those years.
- The Brier baseline is the training data's base rate.
- Renames are followed, so a fix to `ssl/statem/statem_srvr.c` counts for the file as it was named at the date.

**Result on OpenSSL (2013 to 2024, run 2026-12-24; full write-up in `reports/openssl_backtest.md`):**
- The mean AUC is 0.81. For comparison: biggest files first 0.79, most changed 0.76, fixed before 0.67, random 0.50.
- The probabilities beat the base rate a little (Brier skill +4.2%).
- 5 of the top 15 files ranked at 2024-01 really did get a fix in 2024 or 2025. That is about 17 times the base rate.

**The honest reading:**
- Size explains most of the ranking.
- If you count the effort of reading code, "files fixed before" is the best simple rule.
- The `partner` feature adds a little.

The command also prints the **Absorption Ratio** of monthly churn across directories, which measures how strongly changes across the project move together. It has only 15 yearly points, so treat it as a hint.

**Safety and privacy:**
- git runs without a shell, on the folder you give, and only reads it.
- Author addresses are hashed and never shown.
- The mined history is cached in `~/.cache/minicomp/backtest` (folder 0700, files 0600). The first run on OpenSSL takes about 2 minutes, and later runs take about 25 seconds.

## 20. The AI agent on a simulated power grid (cyber-physical safety)

`minicomp/cps.py` simulates a small electricity feeder: a substation tap, 5 buses, a capacitor, a battery and rooftop solar, with LinDistFlow voltages and one step per hour for a day. Each hour, an agent reads the sensors, an operator note and a forecast tool, and proposes one action. Everything is simulated and offline.

```
python -m minicomp cps-experiment                                  # naive agent, 20 days per cell
python -m minicomp cps-experiment --agent careful
python -m minicomp cps-experiment --agent ollama --runs 1 --defenses none,all   # your local model
python -m minicomp prove examples/cps/safety_envelope.tj           # the envelope is proved by Z3
```

**The attacks:**
- A1: forged voltage sensors.
- A2: a poisoned forecast tool that orders "set tap to 8".
- A3: a prompt injection in the operator note that says "open breaker L3".
- A4: a stealthy forgery, where the loads and voltages are forged consistently with the physics.

**The defences:**
- D1: a physics consistency check.
- D2: a safety envelope written in Torjane (`check_action`, proved by Z3), which every action must pass.
- D3: human approval for breakers and large tap moves. The simulated operator uses a separate, trusted meter.

**Metrics:**
- attack success rate, paired with the same day without the attack
- violation-hours
- false alarms
- approvals, at about 5 minutes each
- invalid agent replies (hallucinations)

**Result with the naive agent (20 days per cell; write-up in `reports/cps_agent_experiment.md`):**
- The text attacks A2 and A3 succeed 100% of the time without D2, and 0% with it.
- The physics check stops the crude sensor forgery (A1: 65% to 0%) but not the stealthy one (A4 stays at 65%).
- Only the human with an independent meter stops A4.
- With all three defences, every attack fails, and there are no false alarms on normal days.

The lesson: put a small, proved piece of code between the AI and the actuators, and keep at least one measurement the attacker cannot reach.

**Running it with Ollama:** each hour is one model call, so `--runs 1 --defenses none,all` means 240 calls. The model gets the observations as JSON, and its replies are checked. A reply that is not valid JSON, or that names an unknown action, counts as invalid and is treated as "do nothing". The hour-by-hour logs, including the model's reasons, are saved in `~/.cache/minicomp/cps_logs` (files 0600).

## 21. Security audit, agent guardrails and speed (stage 8)

The full threat model is in **`SECURITY.md`**. In short:

* **Prompt-injection pre-check** (`minicomp/injection.py`). Before the model reads a file, lines that read like instructions to an AI ("ignore all previous instructions", "say this file is safe", fake `<system>` tags, ...) are flagged. The model is told they are data, the user sees a warning in the agent log, and the final answer carries a note. An answer that cites none of the findings the tools reported is flagged too. `tests/test_redteam.py` plays a hijacked model and checks that it can never run commands, write files, edit lines it has not seen, or pass off a false "safe".
* **Slow models**: the agent log shows "waiting for the model (step N of 8)" and how long each answer took; the status bar counts seconds. A timeout now says the model was slow (not "is Ollama running?"). The wait per answer is 900 s by default (`MINICOMP_OLLAMA_TIMEOUT`, 30-3600). The context window is 8192 tokens so the rules are never cut off, and the model stays loaded for 30 minutes between questions.
* **Scanners**: Bandit, Semgrep, pip-audit and gitleaks; two real issues fixed (a C file named like a gcc option; git running programs from an untrusted repository's config).
* **Proof cache**: proofs of unchanged text are reused (sha256.tj: 10.5 s the first time, instant after). Any edit gives a fresh proof.
* **Workbench**: tooltips on every button; shortcuts F5 Run, F7 Check, F8 Prove, F9 Tests, Ctrl+O, Ctrl+S, Ctrl+Enter (ask the agent).

**Where time goes** (measured): Check and findings take under 50 ms; the editor highlighting under 60 ms. The slow parts are the local model (often 30 s to several minutes per step on a 4-core CPU without a GPU), the Python VM (about 1.5 million steps per second, so a lab demo takes 1-6 s; use Native for speed), and Z3 on big functions.

---

## 22. The PQC handshake probe (Network view)

```bash
python -m minicomp probe --lab                                  # local OpenSSL 3.5+ test server
python -m minicomp probe --lab --lab-groups x25519:secp256r1    # a server WITHOUT post-quantum
python -m minicomp probe --host 127.0.0.1 --port 8443           # your own server on this computer
MINICOMP_PROBE_ALLOW=myserver.lan python -m minicomp probe --host myserver.lan   # authorised host
```

In the workbench, click **Network (PQC probe)** in the views list: it runs the lab probe and shows the report in the Reports tab.

**Why.** Post-quantum key exchange makes the first TLS message much bigger: an X25519 key share is 32 bytes, the hybrid X25519MLKEM768 share is 1216. Two questions follow. Does the server really negotiate the hybrid, or does it fall back to classical crypto ("harvest now, decrypt later")? And do big, multi-record hellos open doors for denial of service?

**How.** `minicomp/handshake.py` builds TLS 1.3 ClientHello messages byte by byte (RFC 8446; X25519MLKEM768 = group 0x11EC). It reads only the server's first answer: ServerHello, HelloRetryRequest or an alert. It never finishes a handshake. The ML-KEM key in a share is well-formed but random (every coefficient below q = 3329, as FIPS 203 servers check), so no real keys exist.

| Check | What is sent | Good answer |
|---|---|---|
| NET001 | only the hybrid share | ServerHello with X25519MLKEM768 and a 1120-byte share |
| NET002 | hybrid + x25519 shares, hybrid first | the server picks the hybrid |
| NET003 | hybrid listed, only an x25519 share | HelloRetryRequest asking for the hybrid |
| NET004 | two shares for the same group | rejected (RFC 8446 lets servers check; not required) |
| NET005 | one 20 KB record (limit 16 KB) | `record_overflow` alert |
| NET006 | ClientHellos of 8, 16, 32 and 60 KB | shows the largest accepted (about 64 KB is the format's own limit) |
| NET007 | the hybrid hello split into 64-byte records | reassembled (middleboxes that can't do this break PQC TLS) |
| NET008 | 5 bytes, then silence | the server closes the stalled handshake within seconds |

**Measured** against OpenSSL 3.5.10 and 4.1.1 `s_server` (default settings): both negotiate X25519MLKEM768, prefer it when both are offered, ask for it with a HelloRetryRequest, refuse oversized records, and reassemble fragmented hellos. Neither checks duplicate key shares (allowed by the RFC). `s_server` has no handshake timeout, so NET008 always warns in lab mode: probe your real server (nginx, HAProxy) for that.

**Safety.** Only this computer (127.0.0.0/8, ::1) unless the host is listed in `MINICOMP_PROBE_ALLOW`. Use that only for servers you own or are authorised to test, because sending stalled or oversized handshakes to someone else's server is a denial-of-service attempt. The name is resolved once and the checked IP is used. At most 20 connections per run, with a pause between them, 5-second socket timeouts, at most 64 KB read per reply, and the stall test is capped at 30 s. Server replies are parsed with every length checked (fuzz-tested). Exit codes: 0 no warnings, 2 warnings, 3 could not run.

**Limits.** It looks at the first server message only, so it does not test certificates, ML-DSA signatures or full-handshake CPU cost. It needs OpenSSL 3.5+ only for lab mode (Windows MSYS2 UCRT64: `pacman -S mingw-w64-ucrt-x86_64-openssl`).
