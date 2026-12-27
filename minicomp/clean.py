"""clean.py - delete the files MiniComp keeps on YOUR computer.

What MiniComp writes outside the project folder (all under one cache folder,
~/.cache/minicomp, or $MINICOMP_CACHE_DIR if set):

    agent_logs/*.jsonl   every agent run: question, steps, proposals, decisions
    cps_logs/*           hour-by-hour logs of the power-grid experiment
    backtest/*.json      cached git history of repositories you backtested
    *.json               cached AI explanations (they contain your source code)

`python -m minicomp clean` only LISTS these files.  `--yes` deletes them.

Safety rules (this command deletes files, so it is deliberately strict):
  * Only the four places above, and only regular files directly inside them.
    Sub-folders are never entered, so nothing else can be reached.
  * Symbolic links are skipped, never followed: a link planted in the cache
    folder cannot make us delete a file somewhere else.
  * Every path is resolved and must still be inside the cache folder.
  * Only expected file types (.jsonl / .json / .csv / .txt / .log) are deleted.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Tuple

from .ai_assist import CACHE_DIR

# (sub-folder, allowed suffixes).  "" = the cache folder itself.
PLACES = (("agent_logs", (".jsonl",)),
          ("cps_logs", (".jsonl", ".json", ".csv", ".txt", ".log")),
          ("backtest", (".json",)),
          ("", (".json",)))


def find_files(cache_dir: Path = CACHE_DIR) -> List[Tuple[str, Path]]:
    """Return (place, path) for every file `clean` would delete."""
    out: List[Tuple[str, Path]] = []
    try:
        root = cache_dir.resolve(strict=True)
    except OSError:
        return out                                   # no cache folder: nothing to do
    for sub, suffixes in PLACES:
        folder = cache_dir / sub if sub else cache_dir
        if folder.is_symlink() or not folder.is_dir():
            continue
        for entry in os.scandir(folder):
            path = Path(entry.path)
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            if path.suffix.lower() not in suffixes:
                continue
            real = path.resolve()
            if root not in real.parents:             # must stay inside the cache
                continue
            out.append((sub or "ai answers", path))
    return out


def clean(yes: bool = False, cache_dir: Path = CACHE_DIR) -> int:
    """List (and with yes=True delete) the cache files.  Returns how many."""
    files = find_files(cache_dir)
    if not files:
        print(f"Nothing to clean in {cache_dir}.")
        return 0
    counts = {}
    for place, _ in files:
        counts[place] = counts.get(place, 0) + 1
    print(f"MiniComp files in {cache_dir}:")
    for place, n in sorted(counts.items()):
        print(f"  {place:12} {n} file(s)")
    if not yes:
        print("\nNothing deleted.  Run again with --yes to delete these files.")
        return len(files)
    deleted = 0
    for _, path in files:
        try:
            path.unlink()
            deleted += 1
        except OSError as exc:                       # e.g. file open in another program
            print(f"  could not delete {path.name}: {exc.strerror}")
    print(f"Deleted {deleted} file(s).")
    return deleted
