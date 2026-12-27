"""
convert.py - rewrite classic Torjane (braces and ';') as Torjane 2 (pseudocode style).

    python -m minicomp convert old.tj -o new.tj

It works line by line on well-formatted code (one statement per line, '{' at
the end of a line, '}' on its own line), which is how all the examples are
written.  It keeps every comment and keeps the line numbers the same (a
removed '}' line becomes an empty line), so findings point at the same lines
in both versions.

After converting, the tool compiles BOTH versions and refuses to write a
result that does not give the same diagnostics - so a conversion is never
silently wrong.  Code it cannot convert is reported, not guessed at.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

HEADER = "# torjane 2"
_U8_ARRAY = re.compile(r"\[\s*u8\s*;\s*(\d+)\s*\]")


class ConvertError(Exception):
    pass


def _split_comment(line: str) -> Tuple[str, str]:
    """('code', '// comment') - the '//' must be outside a string."""
    in_str, i = False, 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif line.startswith("//", i):
            return line[:i], line[i:]
        i += 1
    return line, ""


def _split_top_level(code: str) -> List[str]:
    """Split at ';' that is outside strings, () and [] (so [u8; 16] stays whole)."""
    parts, current, depth, in_str, i = [], "", 0, False, 0
    while i < len(code):
        ch = code[i]
        if in_str:
            current += ch
            if ch == "\\" and i + 1 < len(code):
                current += code[i + 1]
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            current += ch
        elif ch in "([":
            depth += 1
            current += ch
        elif ch in ")]":
            depth -= 1
            current += ch
        elif ch == ";" and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
        i += 1
    parts.append(current)
    return parts


def _outside_strings(code: str, pattern: re.Pattern, repl) -> str:
    """Apply a regex replacement only outside string literals."""
    parts = re.split(r'("(?:\\.|[^"\\])*")', code)
    return "".join(p if p.startswith('"') else pattern.sub(repl, p) for p in parts)


def _convert_statement(code: str) -> str:
    """One classic statement (no braces) -> Torjane 2."""
    code = code.rstrip()
    if code.endswith(";"):
        code = code[:-1].rstrip()
    stripped = code.lstrip()
    indent = code[:len(code) - len(stripped)]
    if stripped.startswith("let secret "):
        stripped = "secret " + stripped[len("let secret "):]
    elif stripped.startswith("let "):
        stripped = stripped[len("let "):]
    elif stripped.startswith("fn "):
        stripped = "function " + stripped[3:]
    elif stripped.startswith("while "):
        stripped = f"loop(while {stripped[6:].strip()})"
    elif stripped == "else":
        pass
    stripped = _outside_strings(stripped, _U8_ARRAY, lambda m: f"bytes[{m.group(1)}]")
    return indent + stripped


def convert(source: str) -> str:
    """Classic Torjane -> Torjane 2 text.  Raises ConvertError on lines it cannot handle."""
    out: List[str] = []
    lines = source.splitlines()
    # The header takes line 1, so a leading comment line is merged into it to
    # keep every later line number the same.
    first_used = False
    if lines and lines[0].lstrip().startswith("//"):
        out = [HEADER + ":" + lines[0].lstrip()[2:]]
        first_used = True
    for number, line in enumerate(lines, 1):
        if number == 1 and first_used:
            continue
        code, comment = _split_comment(line)
        if comment:
            comment = "#" + comment[2:]
        text = code.rstrip()
        stripped = text.strip()
        indent = text[:len(text) - len(stripped)]
        if not stripped:
            out.append((indent if comment else "") + comment)
            continue
        if stripped == "{":
            raise ConvertError(f"line {number}: a bare '{{ ... }}' block has no Torjane 2 "
                               f"form; move its code into a function or an 'if'")
        if stripped == "}":
            out.append((" " * len(indent) + comment) if comment else "")
            continue
        if stripped.startswith("}"):
            stripped = stripped[1:].strip()              # '} else {'  ->  'else {'
        one_line = re.fullmatch(r"(.*?)\s*\{\s*(.*?)\s*\}", stripped)
        if one_line and "{" not in one_line.group(2) and "}" not in one_line.group(2):
            # 'if n < 2 { return false; }'  ->  'if n < 2: return false'
            head = _convert_statement(indent + one_line.group(1))
            inner = [_convert_statement(x).strip()
                     for x in _split_top_level(one_line.group(2)) if x.strip()]
            new = head + ": " + "; ".join(inner)
        elif stripped.count("{") or stripped.count("}"):
            if not stripped.endswith("{") or stripped.count("{") != 1 or "}" in stripped:
                raise ConvertError(f"line {number}: put each block on its own lines "
                                   f"to convert it: {line.strip()!r}")
            new = _convert_statement(indent + stripped[:-1].rstrip())
        else:
            # Several statements on one line keep their ';' separators.
            pieces = [p for p in _split_top_level(stripped) if p.strip()]
            new = indent + "; ".join(_convert_statement(p.strip()) for p in pieces)
        new = new.rstrip()
        if comment:
            # Keep the comment in its old column when the code got shorter.
            new = new.ljust(len(code)) if len(new) < len(code) else new + "   "
        out.append((new + comment).rstrip() if comment else new)
    # Without a leading comment there is no header line: Torjane 2 is then
    # recognised because no braces and no ';' are left.
    return "\n".join(out) + "\n"


def check_same(classic: str, converted: str) -> Optional[str]:
    """None if both versions give the same diagnostics; else what differs."""
    from .compiler import compile_source
    a, b = compile_source(classic), compile_source(converted)

    def key(result):
        return [(d.severity, d.phase, d.location.line if d.location else 0, d.message)
                for d in result.diagnostics]
    if key(a) != key(b):
        only_a = [x for x in key(a) if x not in key(b)]
        only_b = [x for x in key(b) if x not in key(a)]
        return f"diagnostics differ: classic only {only_a[:3]}, Torjane 2 only {only_b[:3]}"
    return None
