# Security of the Torjane workbench (minicomp)

This file says what the tool protects against, what it does not, and how it
was checked.  Last audit: 26 December 2026 (stage 8).

## What kind of program this is

A **desktop tool** that runs on your own computer: a compiler, analysers, a
Tk window and an optional AI agent that talks to Ollama on `localhost`.
It has **no web server, no network API (the only network feature is the
`probe` client, which connects out to servers you choose and refuses others), no user accounts and no database**.
So the classic web-app problems (misconfigured CORS, unauthenticated
endpoints, authentication bypass, mass assignment, session or token theft)
have nothing to attach to.  If a web or server front end is ever added, they
must be designed in from the start.

## What we treat as untrusted

| Input | Where it enters | Protection |
|---|---|---|
| Torjane source files | editor, CLI | 1 MB limit; compiled to a VM with no file, network or process access; step and call-depth limits |
| `.mbc` bytecode | `run file.mbc` | 16 MB limit; every byte, jump and stack depth verified before running; fuzz-tested |
| C files | `check-c`, `binary-diff` | size limit; parsed by libclang (not run); `-I`/`-D` values validated; gcc gets an absolute path, so a file named like an option (`-fplugin=...`) cannot inject options |
| `.exe` / `.dll` / ELF files | `binary` | 200 MB limit; only parsed (pyelftools, pefile), never run; found secrets always shown redacted |
| Git repositories | `backtest`, `risk-repo` | git runs without a shell, with a time limit, and with `core.fsmonitor`, hooks, external diff and textconv switched off, so a hostile repository's own config cannot run programs |
| TLS servers' replies | `probe` | targets limited to this computer or hosts in `MINICOMP_PROBE_ALLOW` (resolved once, checked IP used); 20 connections per run, timeouts, 64 KB read cap; every length checked (fuzz-tested); the lab server binds 127.0.0.1 only and its throwaway certificate is deleted |
| Text in any analysed file | AI agent | see "AI agent" below |
| Replies from the AI model | AI agent | strict JSON; tool names and argument names/types allow-listed; size caps; output stripped of terminal control codes |

## AI agent

* **The tool decides, the model explains.** Before the model starts, the findings and the Z3 prover run on every function and produce a verdict table (SAFE needs a full proof and no other finding). The model cannot change it; it is shown again after the answer. Answers that call a NOT SAFE function safe, or name a function the file does not have, get a warning.
* **No write or run tools.** It can read findings and lines, and run `prove` (Z3 analysis), `timing` (runs functions inside Torjane's own VM only) and `risk`. It cannot run shell commands or native programs. Unknown tools are refused.
* **Changes are proposals only**: one line each, at most 5 per run, only on lines it has seen in a tool result. A human approves every one. Each proposal is checked first (compiles? findings removed/added? same results on 2,000 inputs? does Z3 find a new failure?). Fixes that change nothing, repeat an earlier one, or fix nothing are refused before a human sees them.
* **Prompt injection**: tool results are labelled as data; the system prompt forbids following instructions inside files; a pre-check (`minicomp/injection.py`, CWE-1427) flags lines that read like instructions to an AI and warns both the model and the user; an answer that ignores the findings gets a warning. This *reduces* the risk; no filter can stop every phrasing, which is why the agent has no power to act on its own.
* **Grounding**: lines the answer cites but no tool showed are marked UNVERIFIED.
* **Local only**: Ollama must be on `localhost` unless `MINICOMP_ALLOW_REMOTE_OLLAMA=1`. The Claude backend reads its key from `ANTHROPIC_API_KEY` only; keys are never stored in files or logs.
* **Logs**: every step and decision, in `~/.cache/minicomp/agent_logs`, files 0600 (owner only). `python -m minicomp clean` lists them and `clean --yes` deletes them (only regular files in MiniComp's own cache folder; links are never followed). Logs are never part of the project folder or the zip.
* **Red-team tests**: `tests/test_redteam.py` plays a hijacked model (unknown tools, edits on unseen lines, multi-line edits, too many edits, escape codes, a fake "safe" verdict).

## Privileges

Needs no administrator rights and never asks for them. Its logs and caches
are owner-only on Linux/macOS (`.bak` copies get the same rights as the file
they copy). On Windows, file
modes are weaker: the cache sits in your user profile, which other normal
users cannot read by default.

## Labs

The labs contain attacks on purpose (weak keys, nonce reuse, padding oracles).
Everything is simulated and offline: no lab touches a network or real hardware.
Test keys in the repository are fake.

## How it was checked

* Bandit 1.9.4 and Semgrep 1.190 (community Python rules): no high-severity
  findings; the medium ones (URL opens) are limited to http(s) and localhost.
* pip-audit 2.10: no known vulnerabilities in the dependencies.
* gitleaks 8.21: no secrets (one deliberate fake test key is marked).
* Manual review of every place that runs a program, opens a file or talks to
  the network; two real issues fixed (gcc argument injection by file name;
  git running programs from an untrusted repository's config).
* 397 automated tests, including the red-team tests.

## Known limits

* The prompt-injection pre-check is pattern-based (heuristic).
* Native builds (`native`, `bench`) compile and run **your own** program as a
  normal process, with your rights - like running any program you wrote.
* No fuzzing yet of the ELF/PE parsers beyond what the libraries do.

## Reporting a problem

Until the project is public, tell the author directly. Once it is on GitHub,
use a private security advisory, not a public issue.
