"""
banner.py - The green "ancient text" banner shown when a program starts.

    ◈ 𝕻𝖗𝖔𝖌𝖗𝖆𝖒 𝖊𝖝𝖊𝖈𝖚𝖙𝖎𝖓𝖌 .... ◈

The "ancient" look comes from Unicode *Mathematical Bold Fraktur* letters
(the blackletter style of old manuscripts).  No special font is needed:
they are ordinary Unicode characters that most modern terminals can show.

Being a good terminal citizen:
  * colour is only used when output goes to a real terminal (isatty),
  * the NO_COLOR environment variable (https://no-color.org) turns colour off,
    and FORCE_COLOR turns it on even when output is piped,
  * if the terminal's encoding can't show Fraktur (e.g. an old Windows code
    page), we fall back to plain ASCII instead of crashing,
  * on Windows we switch on ANSI colour support through the official
    console API (ctypes), not by running a shell command.
"""

import os
import sys

GREEN = "\x1b[1;32m"     # bold bright green
DIM_GREEN = "\x1b[32m"
RESET = "\x1b[0m"

# Code points of the first letter of each Bold Fraktur alphabet.
_FRAKTUR_UPPER_A = 0x1D56C
_FRAKTUR_LOWER_A = 0x1D586


def to_fraktur(text: str) -> str:
    """Convert A-Z / a-z to Bold Fraktur; leave everything else unchanged."""
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr(_FRAKTUR_UPPER_A + ord(ch) - ord("A")))
        elif "a" <= ch <= "z":
            out.append(chr(_FRAKTUR_LOWER_A + ord(ch) - ord("a")))
        else:
            out.append(ch)
    return "".join(out)


def _enable_windows_ansi(stream) -> bool:
    """Turn on ANSI escape handling in a Windows console. Returns success."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-12 if stream is sys.stderr else -11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    except (AttributeError, OSError):
        return False


def use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty() and _enable_windows_ansi(stream)


def _can_encode(stream, text: str) -> bool:
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        text.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def render(message: str, stream=None, color=None) -> str:
    """Build the banner text for `stream` (without printing it)."""
    stream = stream or sys.stderr
    fancy = f"◈ {to_fraktur(message)} ◈"
    text = fancy if _can_encode(stream, fancy) else f"~*~ {message} ~*~"
    if color is None:
        color = use_color(stream)
    return f"{GREEN}{text}{RESET}" if color else text


def show(message: str = "Program executing ....", stream=None) -> None:
    stream = stream or sys.stderr
    print(render(message, stream), file=stream, flush=True)


def show_finished(ok: bool, stream=None) -> None:
    stream = stream or sys.stderr
    text = "Program finished" if ok else "Program halted with an error"
    print(render(text, stream), file=stream, flush=True)
