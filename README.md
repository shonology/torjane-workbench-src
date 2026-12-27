# Torjane security workbench (MiniComp)

A small language for learning cryptanalysis and secure coding, with a compiler and a workbench that check every program for security bugs. A Z3 prover finds the exact input that breaks a function, and a timing test measures secret-dependent leaks. A local AI agent explains the results, but it cannot change them. Written in Python for a Compiler Design course with a security focus.

![The workbench on door_lock.tj: two unsafe functions, one safe, a fix waiting for approval](docs/workbench.png)

## Try it (three commands)

```bash
pip install -r requirements.txt                                   # optional extras, see below
python -m minicomp findings examples/tj2/door_lock.tj --prove     # 1. every bug, with the input that breaks it
python -m minicomp workbench examples/tj2/door_lock.tj            # 2. the window shown above
python -m minicomp test examples/labs/4_3_padding_oracle.tj       # 3. one of the 17 attack labs
```

Command 1 prints, for example, `line 11 PROOF CWE-125/787 msg[...] inside 0..15 can fail in read_field, Z3 counterexample: start = -1, size = 1`.

## What it does

| Part | What you get |
|---|---|
| **Torjane language** | Pseudocode-style syntax (indentation, `loop(...)`, `x \|> f`), `u8`..`u64`, `bytes[16]`, `mod q` numbers, big integers, `secret` values, `requires`/`ensures` contracts, `test` and `experiment` blocks, libraries (`use sha256`, `use aes`, `use ntt`). |
| **Compiler** | Lexer, parser, type checker, optimizer, verified bytecode and a VM, plus a C backend for native speed. |
| **Checkers** | CWE-tagged static rules, a taint checker for timing leaks (KyberSlash-style), Z3 proofs of bounds/overflow/contracts, a dudect-style timing test, and libclang checks on real C code. |
| **Binary view** | Hardening flags, risky imports and secret strings in real `.exe`/ELF files; finds wipes (`memset`) that the optimizer deleted. |
| **Network probe** | Checks a TLS server's post-quantum (ML-KEM hybrid) support and handshake limits with hand-built hellos; starts its own local OpenSSL test server, and only probes servers you are allowed to test. |
| **Risk predictor** | Ranks a C project's files by the chance of a future CVE; backtested on OpenSSL 2013-2024 (AUC 0.81). |
| **AI agent** | Local Ollama model. The tool computes the verdict for every function first; the model explains it and proposes fixes, which are checked and need your approval. |
| **Labs** | 17 labs: hash collisions, RSA attacks, nonce reuse, LWE, toy Kyber, KyberSlash, cache and power analysis, fault attacks, padding oracle, differential and linear cryptanalysis. See [examples/labs](examples/labs/README.md). |

## Safety

The compiler and the checkers are the source of truth. The AI agent chooses which analysis tools to run (findings, read_lines, prove, timing, risk), but every tool is read-only. The timing tool runs the file's functions only inside Torjane's own VM, and prove only analyses them with Z3. The agent cannot run shell commands or native programs, change files, or use the network. It cannot change a verdict, and every fix it proposes needs your approval. It talks only to Ollama on `localhost`. Threat model and audit results: [SECURITY.md](SECURITY.md).

Agent runs are logged in `~/.cache/minicomp/agent_logs/` (only you can read them). To see and delete them:

```bash
python -m minicomp clean          # list what is stored
python -m minicomp clean --yes    # delete it
```

## Install

* Python 3.10 or newer. The compiler, VM, workbench and agent need only the standard library (Tkinter included).
* `pip install -r requirements.txt` adds the optional parts: Z3 (`prove`), libclang (`check-c`), pyelftools/pefile/capstone (`binary`).
* GCC or Clang for native builds (on Windows: MSYS2 UCRT64).
* For the network probe's lab mode: OpenSSL 3.5 or newer.
* For the agent: [Ollama](https://ollama.com/download), then `ollama pull qwen2.5-coder:7b`.

Run the tests with `python -m unittest discover -s tests -t .` (GUI tests are skipped without a display).

## Learn more

* [docs/GUIDE.md](docs/GUIDE.md) is the full manual: every command, the language, how each checker works, and their limits.
* [examples/labs/README.md](examples/labs/README.md) lists the labs.
* [SECURITY.md](SECURITY.md) covers the threat model and the security audit.

Honest limits: a 7B local model still makes mistakes in its explanations, and the tool's verdict table is what to trust. "Same results on 2000 inputs" in a fix check is a test, not a proof. Risk scores are a ranking aid, not probabilities.
