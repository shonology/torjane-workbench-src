"""
backtest.py - risk predictor v2: learn from a project's git history, and test
the prediction honestly on its past ("backtesting", as quants do).

    python -m minicomp backtest  path/to/openssl  [--start 2012 --end 2024]
    python -m minicomp risk-repo path/to/openssl  --as-of 2020-01   [--top 20]

The question
------------
"Which C files of this project will get a security fix in the next two
years?"  If a model can answer that better than simple rules, it tells a
reviewer or fuzzer where to spend effort first.

How it avoids fooling itself
----------------------------
* Point-in-time features.  At a date T, every feature uses ONLY commits made
  before T (the code as it was at T, its churn, its past fixes).  Nothing
  from after T may leak in: that "look-ahead bias" makes many published
  results look better than they are.
* Walk-forward testing.  The model that scores date T is trained only on
  earlier dates whose 2-year outcome was already known at T
  (T_train + horizon <= T).
* Baselines.  The model is compared with: random order, "biggest files
  first", "most changed first" and "files fixed before".  A model is only
  interesting if it beats them.
* Survivorship.  Files that are deleted or renamed later stay in the data:
  renames are followed, so a fix to ssl/statem/statem_srvr.c counts for the
  file that was ssl/s3_srvr.c at date T.

The labels
----------
A "security fix" is a commit whose message names a CVE (CVE-YYYY-NNNN) and
that changes a non-test .c file.  This is a proxy: some fixes never name
their CVE, and some commits only mention one.  The report says so.

Features (per file, at date T)
------------------------------
  size        log of the file size in bytes
  churn       log of lines added + deleted in the 12 months before T
  commits     log of commits in the 12 months before T
  authors     log of distinct authors in the 12 months before T (counted
              by a hash, never stored or printed)
  age         years since the file appeared (renames followed)
  past_fixes  log of security-fix commits that touched it before T
  recent_fix  1 if one of them is from the 24 months before T
  risky_calls memcpy / strcpy / sprintf / n2s-style length macros per KB
  partner     "pairs divergence": a file that usually changes together with
              this one got a security fix in the last 24 months, but this
              one did not (an incomplete fix often leaves a twin behind)

The model is a logistic regression (with L2 regularisation) written in plain
Python, so the probabilities can be checked for calibration (Brier score).

Also reported: the Absorption Ratio (Kritzman et al., 2011) of monthly churn
across the project's directories.  High values mean that change is driven by
one shared factor ("everything moves together"), a quant's systemic-risk
signal; the report shows whether it lined up with fix activity.

Safety: git runs as a subprocess with a fixed argument list (never a shell),
on a repository path the user gives; nothing is written into the repository.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import re
import subprocess
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
SOURCE_RE = re.compile(r"\.c$")
EXCLUDE_RE = re.compile(r"(^|/)(test|tests|fuzz|demos|external|doc|util)/")
RISKY_RE = r"memcpy|memmove|strcpy|strcat|sprintf|alloca|n2s|n2l|c2l|s2n|l2n"
FEATURES = ["size", "churn", "commits", "authors", "age", "past_fixes", "recent_fix",
            "risky_calls", "partner"]
YEAR = 365.25 * 86400
GIT_TIMEOUT = 900
MAX_FILES_PER_COMMIT_FOR_PAIRS = 20


class BacktestError(Exception):
    pass


# ====================================================================== git
def _git(repo: str, *args: str, timeout: int = GIT_TIMEOUT) -> str:
    """Run git with fixed arguments (no shell).  Raises BacktestError."""
    # The repository may come from anyone, and its own .git/config can name
    # programs for git to run (core.fsmonitor, hooks, external diff and
    # textconv drivers).  Switch all of those off for every command.
    cmd = ["git", "-C", repo,
           "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
           "-c", "diff.external=", "-c", "diff.renameLimit=30000", *args]
    if args and args[0] == "log":
        cmd[len(cmd) - len(args) + 1:len(cmd) - len(args) + 1] = ["--no-ext-diff", "--no-textconv"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise BacktestError("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise BacktestError(f"git {args[0]} took longer than {timeout} s") from None
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise BacktestError(f"git {args[0]} failed: {err[0] if err else 'unknown error'}")
    return proc.stdout.decode("utf-8", "replace")


def check_repo(repo: str, branch: Optional[str] = None) -> str:
    """Make sure repo is a git repository; return the branch to analyse."""
    if not os.path.isdir(repo):
        raise BacktestError(f"no such folder: {repo}")
    _git(repo, "rev-parse", "--git-dir", timeout=30)
    if branch:
        if not re.fullmatch(r"[\w./-]{1,100}", branch) or branch.startswith("-"):
            raise BacktestError(f"unsafe branch name: {branch!r}")
        _git(repo, "rev-parse", "--verify", branch, timeout=30)
        return branch
    for name in ("master", "main", "HEAD"):
        try:
            _git(repo, "rev-parse", "--verify", name, timeout=30)
            return name
        except BacktestError:
            continue
    raise BacktestError("no master or main branch")


# ====================================================================== history
@dataclass
class Event:
    """One commit touching one file (the file's stable identity)."""
    time: int
    lines: int
    author: str            # short hash of the author's address
    fix: bool              # the commit is a security fix
    commit: int            # index of the commit


@dataclass
class History:
    branch: str
    commits: List[Tuple[str, int, bool]] = field(default_factory=list)  # (sha, time, fix)
    events: Dict[int, List[Event]] = field(default_factory=lambda: defaultdict(list))
    born: Dict[int, int] = field(default_factory=dict)          # identity -> first time
    commit_files: List[List[int]] = field(default_factory=list)  # identities per commit
    # Every rename, in history order: (time, old path, new path).
    renames: List[Tuple[int, str, str]] = field(default_factory=list)
    # path -> identity, re-played in time order (see path_map_at)
    path_log: List[Tuple[int, str, Optional[int]]] = field(default_factory=list)
    fix_ids: Dict[int, Set[str]] = field(default_factory=dict)  # commit -> CVE ids


def _split_rename(path: str) -> Tuple[Optional[str], str]:
    """numstat path -> (old, new).  'a/{x => y}/f.c' -> ('a/x/f.c', 'a/y/f.c')."""
    if " => " not in path:
        return None, path
    m = re.match(r"^(.*)\{(.*) => (.*)\}(.*)$", path)
    if m:
        pre, old, new, post = m.groups()
        join = lambda mid: re.sub(r"/+", "/", (pre + mid + post)).lstrip("/")
        return join(old), join(new)
    old, new = path.split(" => ", 1)
    return old, new


def _author_hash(address: str) -> str:
    return hashlib.sha256(address.strip().lower().encode()).hexdigest()[:12]


def mine(repo: str, branch: Optional[str] = None, cache: bool = True) -> History:
    """Read the whole history of the branch once: who changed which file
    when, renames, and which commits are security fixes.  Cached under
    ~/.cache/minicomp/backtest (private, 0700) by the branch's commit id."""
    branch = check_repo(repo, branch)
    head = _git(repo, "rev-parse", branch, timeout=30).strip()
    path = _cache_path(head)
    if cache and path and os.path.isfile(path):
        try:
            return _load_history(path)
        except (OSError, ValueError, KeyError):
            pass
    fixes = _fix_commits(repo, branch)
    text = _git(repo, "log", branch, "--no-merges", "--reverse", "-M", "--numstat",
                "--summary", "--format=@@\t%H\t%ct\t%ae")
    hist = History(branch)
    current: Dict[str, int] = {}          # path -> identity, as history is replayed
    next_id = 0
    idx = -1
    t = 0
    is_fix = False
    for line in text.splitlines():
        if line.startswith("@@\t"):
            _, sha, ts, author = (line.split("\t") + ["", "", ""])[:4]
            t = int(ts or 0)
            is_fix = sha in fixes
            hist.commits.append((sha, t, is_fix))
            if is_fix:
                hist.fix_ids[len(hist.commits) - 1] = fixes[sha]
            hist.commit_files.append([])
            idx = len(hist.commits) - 1
            author_h = _author_hash(author)
            continue
        if idx < 0 or not line.strip():
            continue
        if line.startswith(" delete mode "):
            bits = line.split(" ", 4)       # ['', 'delete', 'mode', '100644', path]
            gone = bits[4] if len(bits) == 5 else ""
            if gone in current:
                del current[gone]
                hist.path_log.append((t, gone, None))
            continue
        if line.startswith(" "):
            continue                       # create mode / rename / mode change lines
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, deleted, raw = parts
        old, new = _split_rename(raw)
        if old is not None and old != new:
            ident = current.pop(old, None)
            if ident is None:
                ident, next_id = next_id, next_id + 1
                hist.born[ident] = t
            current[new] = ident
            hist.renames.append((t, old, new))
            hist.path_log.append((t, old, None))
            hist.path_log.append((t, new, ident))
        else:
            ident = current.get(new)
            if ident is None:
                ident, next_id = next_id, next_id + 1
                current[new] = ident
                hist.born[ident] = t
                hist.path_log.append((t, new, ident))
        lines = (int(added) if added.isdigit() else 0) + (int(deleted) if deleted.isdigit() else 0)
        hist.events[ident].append(Event(t, lines, author_h, is_fix, idx))
        hist.commit_files[idx].append(ident)
    if cache and path:
        _save_history(hist, path)
    return hist


def _fix_commits(repo: str, branch: str) -> Dict[str, Set[str]]:
    """sha -> CVE ids named in the message."""
    text = _git(repo, "log", branch, "--no-merges", "-i", "-E",
                "--grep=CVE-[0-9]{4}-[0-9]+", "--format=%H%x00%B%x01")
    out: Dict[str, Set[str]] = {}
    for record in text.split("\x01"):
        if "\x00" not in record:
            continue
        sha, body = record.strip().split("\x00", 1)
        ids = {c.upper() for c in CVE_RE.findall(body)}
        if ids:
            out[sha] = ids
    return out


def path_map_at(hist: History, when: int) -> Dict[str, int]:
    """path -> identity of every file that existed just before `when`."""
    current: Dict[str, int] = {}
    for t, path, ident in hist.path_log:
        if t >= when:
            continue                  # (commit times are not always in order)
        if ident is None:
            current.pop(path, None)
        else:
            current[path] = ident
    return current


# ---------------------------------------------------------------- cache
def _cache_path(head: str) -> Optional[str]:
    from .ai_assist import CACHE_DIR      # one cache folder for every tool
    base = os.path.join(str(CACHE_DIR), "backtest")
    try:
        os.makedirs(base, mode=0o700, exist_ok=True)
    except OSError:
        return None
    return os.path.join(base, f"history-{head[:16]}.json")


def _save_history(hist: History, path: str) -> None:
    data = {"branch": hist.branch, "commits": hist.commits,
            "events": {str(k): [[e.time, e.lines, e.author, e.fix, e.commit] for e in v]
                       for k, v in hist.events.items()},
            "born": {str(k): v for k, v in hist.born.items()},
            "commit_files": hist.commit_files, "renames": hist.renames,
            "path_log": hist.path_log,
            "fix_ids": {str(k): sorted(v) for k, v in hist.fix_ids.items()}}
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def _load_history(path: str) -> History:
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    h = History(d["branch"])
    h.commits = [tuple(c) for c in d["commits"]]
    for k, v in d["events"].items():
        h.events[int(k)] = [Event(*e) for e in v]
    h.born = {int(k): v for k, v in d["born"].items()}
    h.commit_files = d["commit_files"]
    h.renames = [tuple(r) for r in d["renames"]]
    h.path_log = [tuple(p) for p in d["path_log"]]
    h.fix_ids = {int(k): set(v) for k, v in d["fix_ids"].items()}
    return h


# ====================================================================== snapshots
@dataclass
class Row:
    path: str
    ident: int
    when: int
    x: Dict[str, float]
    label: Optional[int] = None     # None = outcome not known yet


def _date(text: str) -> int:
    try:
        dt = datetime.strptime(text, "%Y-%m-%d") if len(text) == 10 else \
            datetime.strptime(text, "%Y-%m")
    except ValueError:
        raise BacktestError(f"bad date {text!r}: use YYYY-MM or YYYY-MM-DD") from None
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def _yearly(t_start: int, t_end: int) -> List[int]:
    """The same calendar day every year from t_start to t_end."""
    first = datetime.fromtimestamp(t_start, tz=timezone.utc)
    out, year = [], first.year
    while True:
        try:
            t = int(first.replace(year=year).timestamp())
        except ValueError:                 # 29 February
            t = int(first.replace(year=year, day=28).timestamp())
        if t > t_end:
            return out
        out.append(t)
        year += 1


def _day(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _tree_at(repo: str, branch: str, when: int) -> Tuple[str, Dict[str, int], Dict[str, int]]:
    """The commit at `when`, file sizes and risky-call counts of its .c files."""
    sha = _git(repo, "rev-list", "-1", f"--before={when}", branch, timeout=60).strip()
    if not sha:
        raise BacktestError(f"the branch has no commit before {_day(when)}")
    sizes: Dict[str, int] = {}
    for line in _git(repo, "ls-tree", "-r", "-l", sha, timeout=120).splitlines():
        meta, _, path = line.partition("\t")
        bits = meta.split()
        if len(bits) == 4 and SOURCE_RE.search(path) and not EXCLUDE_RE.search(path):
            sizes[path] = int(bits[3]) if bits[3].isdigit() else 0
    risky: Dict[str, int] = {}
    try:
        out = _git(repo, "grep", "-c", "-E", RISKY_RE, sha, "--", "*.c", timeout=300)
    except BacktestError:
        out = ""                           # git grep exits 1 when nothing matches
    for line in out.splitlines():
        # sha:path:count
        _, _, rest = line.partition(":")
        path, _, count = rest.rpartition(":")
        if path in sizes and count.isdigit():
            risky[path] = int(count)
    return sha, sizes, risky


def snapshot(repo: str, hist: History, when: int, horizon_months: int = 24,
             now: Optional[int] = None) -> List[Row]:
    """Features of every non-test .c file at `when`, and (if the horizon has
    passed) whether it got a security fix within horizon_months after."""
    _sha, sizes, risky = _tree_at(repo, hist.branch, when)
    paths = path_map_at(hist, when)
    horizon = int(horizon_months / 12 * YEAR)
    now = now if now is not None else (hist.commits[-1][1] if hist.commits else when)
    known = when + horizon <= now
    partners = _partners(hist, when)
    fixed_recently = {i for i, evs in hist.events.items()
                      if any(e.fix and when - 2 * YEAR <= e.time < when for e in evs)}
    rows: List[Row] = []
    for path, size in sizes.items():
        ident = paths.get(path)
        evs = hist.events.get(ident, []) if ident is not None else []
        before = [e for e in evs if e.time < when]
        last12 = [e for e in before if e.time >= when - YEAR]
        fixes_before = sum(e.fix for e in before)
        x = {
            "size": math.log1p(size),
            "churn": math.log1p(sum(e.lines for e in last12)),
            "commits": math.log1p(len(last12)),
            "authors": math.log1p(len({e.author for e in last12})),
            "age": min(20.0, (when - hist.born.get(ident, when)) / YEAR) if ident is not None else 0.0,
            "past_fixes": math.log1p(fixes_before),
            "recent_fix": 1.0 if ident in fixed_recently else 0.0,
            "risky_calls": 1000.0 * risky.get(path, 0) / max(size, 1),
            "partner": 1.0 if (ident is not None and ident not in fixed_recently and
                               any(p in fixed_recently for p in partners.get(ident, ()))) else 0.0,
        }
        label = None
        if known and ident is not None:
            label = int(any(e.fix and when <= e.time < when + horizon for e in evs))
        elif known:
            label = 0
        rows.append(Row(path, -1 if ident is None else ident, when, x, label))
    return rows


def _partners(hist: History, when: int) -> Dict[int, Set[int]]:
    """Co-change twins before `when`: files changed together in at least 5
    commits, and in >= 30% of the commits of the less active one."""
    together: Dict[Tuple[int, int], int] = defaultdict(int)
    alone: Dict[int, int] = defaultdict(int)
    for idx, (_sha, t, _fix) in enumerate(hist.commits):
        if t >= when:
            break
        files = sorted(set(hist.commit_files[idx]))
        for f in files:
            alone[f] += 1
        if 1 < len(files) <= MAX_FILES_PER_COMMIT_FOR_PAIRS:
            for i, a in enumerate(files):
                for b in files[i + 1:]:
                    together[(a, b)] += 1
    out: Dict[int, Set[int]] = defaultdict(set)
    for (a, b), n in together.items():
        if n >= 5 and n >= 0.3 * min(alone[a], alone[b]):
            out[a].add(b)
            out[b].add(a)
    return out


# ====================================================================== model
@dataclass
class Model:
    weights: List[float]
    bias: float
    mean: List[float]
    std: List[float]
    features: List[str] = field(default_factory=lambda: list(FEATURES))

    def score(self, x: Dict[str, float]) -> float:
        z = self.bias
        for w, f, m, s in zip(self.weights, self.features, self.mean, self.std):
            z += w * (x[f] - m) / s
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def train(rows: Sequence[Row], l2: float = 1.0, iterations: int = 25,
          features: Sequence[str] = FEATURES) -> Model:
    """Logistic regression by Newton's method with an L2 penalty (ridge).
    Inputs are standardised with the TRAINING rows' mean and spread only."""
    data = [r for r in rows if r.label is not None]
    if not data or len({r.label for r in data}) < 2:
        raise BacktestError("training data needs both fixed and not-fixed files")
    k = len(features)
    mean = [sum(r.x[f] for r in data) / len(data) for f in features]
    std = [math.sqrt(sum((r.x[f] - m) ** 2 for r in data) / len(data)) or 1.0
           for f, m in zip(features, mean)]
    X = [[1.0] + [(r.x[f] - m) / s for f, m, s in zip(features, mean, std)] for r in data]
    y = [float(r.label) for r in data]
    w = [0.0] * (k + 1)
    for _ in range(iterations):
        grad = [0.0] * (k + 1)
        hess = [[0.0] * (k + 1) for _ in range(k + 1)]
        for xi, yi in zip(X, y):
            z = sum(a * b for a, b in zip(w, xi))
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
            d = p - yi
            v = p * (1 - p)
            for a in range(k + 1):
                grad[a] += d * xi[a]
                row = hess[a]
                va = v * xi[a]
                for b in range(a, k + 1):
                    row[b] += va * xi[b]
        for a in range(1, k + 1):          # the bias is not penalised
            grad[a] += l2 * w[a]
            hess[a][a] += l2
        for a in range(k + 1):
            for b in range(a):
                hess[a][b] = hess[b][a]
        step = _solve(hess, grad)
        w = [wi - si for wi, si in zip(w, step)]
        if max(abs(s) for s in step) < 1e-8:
            break
    return Model(w[1:], w[0], mean, std, list(features))


def _solve(a: List[List[float]], b: List[float]) -> List[float]:
    """Gaussian elimination with partial pivoting (small systems only)."""
    n = len(b)
    m = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(m[r][col]))
        if abs(m[piv][col]) < 1e-12:
            continue
        m[col], m[piv] = m[piv], m[col]
        for r in range(n):
            if r != col:
                f = m[r][col] / m[col][col]
                if f:
                    for c in range(col, n + 1):
                        m[r][c] -= f * m[col][c]
    return [m[i][n] / m[i][i] if abs(m[i][i]) > 1e-12 else 0.0 for i in range(n)]


# ====================================================================== metrics
def auc(scores: Sequence[float], labels: Sequence[int]) -> float:
    """Area under the ROC curve: the chance that a random fixed file is
    ranked above a random unfixed one (0.5 = guessing).  Ties count half."""
    pairs = sorted(zip(scores, labels))
    pos = sum(labels)
    neg = len(labels) - pos
    if pos == 0 or neg == 0:
        return float("nan")
    rank_sum, i = 0.0, 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + j + 1) / 2          # 1-based average rank of the tie group
        rank_sum += avg_rank * sum(l for _, l in pairs[i:j])
        i = j
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg)


def recall_at(scores: Sequence[float], labels: Sequence[int], fraction: float) -> float:
    """Share of the fixed files found in the top `fraction` of the ranking."""
    pos = sum(labels)
    if pos == 0:
        return float("nan")
    k = max(1, int(round(len(scores) * fraction)))
    order = sorted(range(len(scores)), key=lambda i: -scores[i])[:k]
    return sum(labels[i] for i in order) / pos


def effort_recall(scores: Sequence[float], labels: Sequence[int], sizes: Sequence[float],
                  fraction: float = 0.2) -> float:
    """Effort-aware recall: read files in ranking order until `fraction` of
    all the CODE (bytes) is read; what share of the fixed files was found?
    A ranking that only lists big files scores badly here, because reading
    big files costs more."""
    pos = sum(labels)
    total = sum(sizes)
    if pos == 0 or total <= 0:
        return float("nan")
    budget, used, found = fraction * total, 0.0, 0
    for i in sorted(range(len(scores)), key=lambda i: -scores[i]):
        if used + sizes[i] > budget:
            continue                      # too big for what is left: try smaller ones
        used += sizes[i]
        found += labels[i]
    return found / pos


def brier(probs: Sequence[float], labels: Sequence[int]) -> float:
    return sum((p - y) ** 2 for p, y in zip(probs, labels)) / max(1, len(labels))


# ====================================================================== Absorption Ratio
def jacobi_eigenvalues(a: List[List[float]], sweeps: int = 60) -> List[float]:
    """Eigenvalues of a symmetric matrix (cyclic Jacobi rotations), largest first."""
    n = len(a)
    m = [row[:] for row in a]
    for _ in range(sweeps):
        off = sum(m[i][j] ** 2 for i in range(n) for j in range(n) if i != j)
        if off < 1e-18:
            break
        for p in range(n):
            for q in range(p + 1, n):
                if abs(m[p][q]) < 1e-15:
                    continue
                theta = (m[q][q] - m[p][p]) / (2 * m[p][q])
                t = (1 if theta >= 0 else -1) / (abs(theta) + math.sqrt(theta * theta + 1))
                c = 1 / math.sqrt(t * t + 1)
                s = t * c
                for k in range(n):
                    mkp, mkq = m[k][p], m[k][q]
                    m[k][p], m[k][q] = c * mkp - s * mkq, s * mkp + c * mkq
                for k in range(n):
                    mpk, mqk = m[p][k], m[q][k]
                    m[p][k], m[q][k] = c * mpk - s * mqk, s * mpk + c * mqk
    return sorted((m[i][i] for i in range(n)), reverse=True)


def absorption_ratio(series: List[List[float]], top_fraction: float = 0.2) -> float:
    """Kritzman's AR: share of total variance explained by the top 20% of
    principal components of the (standardised) series.  series[i] is one
    directory's monthly values."""
    n = len(series)
    if n < 3:
        return float("nan")
    z = []
    for s in series:
        m = sum(s) / len(s)
        sd = math.sqrt(sum((v - m) ** 2 for v in s) / len(s))
        if sd > 0:
            z.append([(v - m) / sd for v in s])
    n = len(z)
    if n < 3:
        return float("nan")
    t = len(z[0])
    corr = [[sum(z[i][k] * z[j][k] for k in range(t)) / t for j in range(n)] for i in range(n)]
    eig = jacobi_eigenvalues(corr)
    k = max(1, int(math.ceil(n * top_fraction)))
    total = sum(max(0.0, e) for e in eig)
    return sum(max(0.0, e) for e in eig[:k]) / total if total else float("nan")


def _directory(path: str) -> str:
    parts = path.split("/")
    if len(parts) >= 3 and parts[0] in ("crypto", "providers", "ssl"):
        return "/".join(parts[:2])
    return parts[0] if len(parts) > 1 else "(top)"


def ar_series(hist: History, start: int, end: int, window_months: int = 24,
              path_at=None) -> List[Tuple[str, float, int]]:
    """(date, AR over the previous window, fix commits in the next 12 months),
    once a year.  Directories: crypto/<x>, ssl/<x>, providers/<x>, apps ..."""
    paths_now = path_map_at(hist, end + 1)
    dir_of = {ident: _directory(p) for p, ident in paths_now.items()
              if SOURCE_RE.search(p) and not EXCLUDE_RE.search(p)}
    month = 30.44 * 86400
    out = []
    for t in _yearly(start, end):
        lo = t - window_months * month
        buckets: Dict[str, List[float]] = defaultdict(lambda: [0.0] * window_months)
        for ident, evs in hist.events.items():
            d = dir_of.get(ident)
            if d is None:
                continue
            for e in evs:
                if lo <= e.time < t:
                    buckets[d][min(window_months - 1, int((e.time - lo) // month))] += e.lines
        active = [v for v in buckets.values() if sum(1 for x in v if x) >= 6]
        ar = absorption_ratio([[math.log1p(x) for x in v] for v in active])
        fixes = sum(1 for _sha, ct, fix in hist.commits if fix and t <= ct < t + YEAR)
        out.append((_day(t), ar, fixes))
    return out


def spearman(a: Sequence[float], b: Sequence[float]) -> float:
    def ranks(v):
        order = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v)
        i = 0
        while i < len(order):
            j = i
            while j < len(order) and v[order[j]] == v[order[i]]:
                j += 1
            for k in range(i, j):
                r[order[k]] = (i + j - 1) / 2
            i = j
        return r
    pts = [(x, y) for x, y in zip(a, b) if not (math.isnan(x) or math.isnan(y))]
    if len(pts) < 3:
        return float("nan")
    ra, rb = ranks([p[0] for p in pts]), ranks([p[1] for p in pts])
    ma, mb = sum(ra) / len(ra), sum(rb) / len(rb)
    cov = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    va = math.sqrt(sum((x - ma) ** 2 for x in ra))
    vb = math.sqrt(sum((y - mb) ** 2 for y in rb))
    return cov / (va * vb) if va and vb else float("nan")


# ====================================================================== backtest
BASELINES = {
    "model per KB": "density",       # the model's chance divided by the file size
    "random": None,
    "biggest files": "size",
    "most changed": "churn",
    "fixed before": "past_fixes",
}


@dataclass
class PeriodResult:
    date: str
    files: int
    fixed: int
    metrics: Dict[str, Dict[str, float]] = field(default_factory=dict)  # method -> metric


@dataclass
class BacktestReport:
    repo: str
    horizon_months: int
    periods: List[PeriodResult] = field(default_factory=list)
    pooled: Dict[str, Dict[str, float]] = field(default_factory=dict)
    weights: Dict[str, float] = field(default_factory=dict)       # last model
    ar: List[Tuple[str, float, int]] = field(default_factory=list)
    ar_spearman: float = float("nan")
    fix_commits: int = 0
    cves: int = 0
    chosen_l2: List[float] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    seconds: float = 0.0

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)


def _scores(method: str, rows: List[Row], model: Optional[Model], rnd: random.Random):
    if method == "model":
        return [model.score(r.x) for r in rows]
    feature = BASELINES[method]
    if feature == "density":
        return [model.score(r.x) / max(1.0, math.expm1(r.x["size"]) / 1024) for r in rows]
    if feature is None:
        return [rnd.random() for _ in rows]
    # Tiny random tie-break so equal values (e.g. no past fixes) are not ordered by path.
    return [r.x[feature] + 1e-9 * rnd.random() for r in rows]


def run_backtest(repo: str, start: str = "2012-01", end: str = "2024-01",
                 horizon_months: int = 24, branch: Optional[str] = None,
                 min_train_periods: int = 2, progress=None, seed: int = 7,
                 train_window: int = 0) -> BacktestReport:
    t0 = time.time()
    hist = mine(repo, branch)
    report = BacktestReport(repo, horizon_months)
    report.fix_commits = sum(1 for c in hist.commits if c[2])
    report.cves = len(set().union(*hist.fix_ids.values())) if hist.fix_ids else 0
    t_start, t_end = _date(start), _date(end)
    if t_end <= t_start:
        raise BacktestError("--end must be after --start")
    if not 1 <= horizon_months <= 120:
        raise BacktestError("--horizon must be 1..120 months")
    dates = _yearly(t_start, t_end)
    horizon = int(horizon_months / 12 * YEAR)
    snaps: Dict[int, List[Row]] = {}
    for d in dates:
        if progress:
            progress(f"features at {_day(d)}")
        snaps[d] = snapshot(repo, hist, d, horizon_months)
    rnd = random.Random(seed)
    pooled: Dict[str, Tuple[List[float], List[int]]] = defaultdict(lambda: ([], []))
    naive: List[float] = []      # the training base rate: an honest "know nothing" forecast
    model = None
    for d in dates:
        # Train ONLY on dates whose outcome was known at d.
        train_dates = [x for x in dates if x + horizon <= d]
        if train_window:
            train_dates = train_dates[-train_window:]      # only the most recent years
        rows = [r for r in snaps[d] if r.label is not None]
        if len(train_dates) < min_train_periods or not rows:
            continue
        train_rows = [r for x in train_dates for r in snaps[x]]
        try:
            l2 = choose_l2(train_dates, snaps)
            model = train(train_rows, l2=l2)
        except BacktestError:
            continue
        report.chosen_l2.append(l2)
        labels = [r.label for r in rows]
        sizes = [math.expm1(r.x["size"]) for r in rows]
        known = [r.label for r in train_rows if r.label is not None]
        naive += [sum(known) / len(known)] * len(rows)
        period = PeriodResult(_day(d), len(rows), sum(labels))
        for method in ["model", *BASELINES]:
            s = _scores(method, rows, model, rnd)
            m = {"auc": auc(s, labels), "recall@10%": recall_at(s, labels, 0.10),
                 "recall@20%": recall_at(s, labels, 0.20),
                 "recall@20%code": effort_recall(s, labels, sizes, 0.20)}
            if method == "model":
                m["brier"] = brier(s, labels)
                m["mean_prob"] = sum(s) / len(s)
            period.metrics[method] = m
            pooled[method][0].extend(s)
            pooled[method][1].extend(labels)
        report.periods.append(period)
    for method, (s, labels) in pooled.items():
        # Pooled AUC across periods mixes base rates; also give the mean per period.
        per = [p.metrics[method]["auc"] for p in report.periods
               if not math.isnan(p.metrics[method]["auc"])]
        report.pooled[method] = {
            "mean_auc": sum(per) / len(per) if per else float("nan"),
            "recall@10%": recall_at(s, labels, 0.10) if labels else float("nan"),
            "recall@20%": recall_at(s, labels, 0.20) if labels else float("nan"),
            "mean_recall@20%code": _mean([p.metrics[method]["recall@20%code"]
                                          for p in report.periods])}
        if method == "model" and labels:
            report.pooled[method]["brier"] = brier(s, labels)
            # Baseline: forecast the base rate seen in the TRAINING data (known
            # at the time).  Using the test period's own rate would be look-ahead.
            report.pooled[method]["brier_baseline"] = brier(naive, labels)
    if model:
        report.weights = dict(zip(model.features, model.weights))
    report.ar = ar_series(hist, t_start, t_end)
    report.ar_spearman = spearman([a for _, a, _ in report.ar], [f for _, _, f in report.ar])
    report.notes = [
        "Labels: commits whose message names a CVE and that change non-test .c files. "
        "Fixes that never name their CVE are missed, so the true rate is higher.",
        "Point-in-time: features use only commits before each date; each model is "
        "trained only on dates whose outcome was already known, and its L2 strength is "
        f"chosen on the latest of those dates (chosen: {sorted(set(report.chosen_l2))}).",
        f"{len(dates)} yearly dates, {len(report.periods)} could be scored "
        f"(the first {min_train_periods} + horizon are needed for training).",
    ]
    report.seconds = time.time() - t0
    return report


L2_CHOICES = (1.0, 10.0, 100.0, 1000.0)


def choose_l2(train_dates: List[int], snaps: Dict[int, List[Row]]) -> float:
    """Pick the regularisation strength WITHOUT looking at the test period:
    fit on all training dates but the latest, score the latest by Brier."""
    if len(train_dates) < 2:
        return 100.0
    fit = [r for x in train_dates[:-1] for r in snaps[x]]
    check = [r for r in snaps[train_dates[-1]] if r.label is not None]
    best, best_score = 100.0, float("inf")
    for l2 in L2_CHOICES:
        try:
            m = train(fit, l2=l2)
        except BacktestError:
            continue
        score = brier([m.score(r.x) for r in check], [r.label for r in check])
        if score < best_score:
            best, best_score = l2, score
    return best


def _mean(values) -> float:
    vals = [v for v in values if not math.isnan(v)]
    return sum(vals) / len(vals) if vals else float("nan")


def rank_files(repo: str, as_of: str, horizon_months: int = 24, branch: Optional[str] = None,
               top: int = 20) -> Tuple[List[Tuple[str, float, Dict[str, float]]], Model]:
    """risk-repo: rank the files at `as_of` with a model trained only on
    yearly dates whose outcome was known at as_of."""
    hist = mine(repo, branch)
    when = _date(as_of)
    horizon = int(horizon_months / 12 * YEAR)
    first = hist.commits[0][1] if hist.commits else when
    train_rows: List[Row] = []
    t = when - horizon
    while t > first + YEAR and len(train_rows) < 20000:
        train_rows += snapshot(repo, hist, t, horizon_months, now=when)
        t -= int(YEAR)
    if not train_rows:
        raise BacktestError("not enough history before that date to train on")
    model = train(train_rows, l2=100.0)
    rows = snapshot(repo, hist, when, horizon_months, now=when)
    ranked = sorted(((r.path, model.score(r.x), r.x) for r in rows), key=lambda t: -t[1])
    return ranked[:top], model


# ====================================================================== text
def _fmt(v: float) -> str:
    return "  -  " if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.2f}"


def format_backtest(r: BacktestReport) -> str:
    lines = [f"Backtest of {r.repo}: will a .c file get a security fix in the next "
             f"{r.horizon_months} months?",
             f"history: {r.fix_commits} security-fix commits naming {r.cves} CVEs "
             f"({r.seconds:.0f} s)", ""]
    methods = ["model", *BASELINES]
    lines.append("date         files fixed   " + "".join(f"{m[:13]:>15}" for m in methods))
    lines.append("                            " + "".join(f"{'AUC':>15}" for _ in methods))
    for p in r.periods:
        lines.append(f"{p.date}  {p.files:>6} {p.fixed:>5}   " +
                     "".join(f"{_fmt(p.metrics[m]['auc']):>15}" for m in methods))
    lines.append("")
    lines.append("over all periods" + " " * 12 + "".join(f"{m[:13]:>15}" for m in methods))
    for metric in ("mean_auc", "recall@10%", "recall@20%", "mean_recall@20%code"):
        lines.append(f"  {metric:<26}" + "".join(f"{_fmt(r.pooled.get(m, {}).get(metric, float('nan'))):>15}"
                                               for m in methods))
    pm = r.pooled.get("model", {})
    if "brier" in pm:
        skill = 1 - pm["brier"] / pm["brier_baseline"] if pm["brier_baseline"] else float("nan")
        lines.append(f"  Brier score of the model's probabilities: {pm['brier']:.5f} "
                     f"(always guessing the training base rate: {pm['brier_baseline']:.5f}; "
                     f"skill {100 * skill:+.1f}%)")
    if r.weights:
        lines.append("")
        lines.append("last model's weights (per standard deviation; + = more risk):")
        for f, w in sorted(r.weights.items(), key=lambda kv: -abs(kv[1])):
            lines.append(f"  {f:<12} {w:+.2f}")
    if r.ar:
        lines.append("")
        lines.append("Absorption Ratio of monthly churn across directories (2-year window):")
        for d, ar, fixes in r.ar:
            bar = "#" * int(round((0 if math.isnan(ar) else ar) * 40))
            lines.append(f"  {d}  AR {_fmt(ar)}  {bar:<40} fix commits next 12 months: {fixes}")
        lines.append(f"  Spearman correlation of AR with next-year fixes: {_fmt(r.ar_spearman)} "
                     f"(only {len(r.ar)} points: treat as a hint, not a result)")
    lines.append("")
    lines.extend("note: " + n for n in r.notes)
    return "\n".join(lines)


def format_ranking(ranked, model: Model, as_of: str) -> str:
    lines = [f"Files most likely to get a security fix in the 24 months after {as_of}",
             "(model trained only on history known at that date)", "",
             "   #  chance  file                                    why"]
    for i, (path, p, x) in enumerate(ranked, 1):
        contrib = sorted(((w * (x[f] - m) / s, f) for w, f, m, s in
                          zip(model.weights, model.features, model.mean, model.std)),
                         reverse=True)[:2]
        why = ", ".join(f for c, f in contrib if c > 0) or "-"
        lines.append(f"  {i:>2}  {100 * p:5.1f}%  {path:<40} {why}")
    return "\n".join(lines)
