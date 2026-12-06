"""A small C/C++ source scrubber.

It blanks out comments and string/char literals (keeping newlines so line numbers
stay valid) and returns the string literals separately. It is not a compiler; it
is good enough to find includes, call sites and preprocessor structure.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class StringLit:
    line: int
    value: str


def scrub(src: str) -> tuple[str, list[StringLit]]:
    out: list[str] = []
    strings: list[StringLit] = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            chunk = src[i:j]
            out.append(re.sub(r"[^\n]", " ", chunk))
            line += chunk.count("\n")
            i = j
        elif c == "R" and nxt == '"' and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'R"([^(\s]{0,16})\(', src[i:])
            if m:
                end = ")" + m.group(1) + '"'
                j = src.find(end, i + m.end())
                j = n if j < 0 else j + len(end)
                chunk = src[i:j]
                strings.append(StringLit(line, chunk[m.end():-len(end)] if j <= n else ""))
                out.append(re.sub(r"[^\n]", " ", chunk))
                line += chunk.count("\n")
                i = j
            else:
                out.append(c)
                i += 1
        elif c == '"' or (c == "'" and not (i > 0 and (src[i - 1].isalnum()))):
            # string or char literal (a ' right after a digit/letter is a C++14 digit separator)
            q = c
            j = i + 1
            buf = []
            while j < n and src[j] != q:
                if src[j] == "\\" and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if src[j] == "\n":  # unterminated; stop at end of line
                    break
                buf.append(src[j])
                j += 1
            j = min(j + 1, n)
            if q == '"':
                strings.append(StringLit(line, "".join(buf)))
            chunk = src[i:j]
            out.append(q + re.sub(r"[^\n]", " ", chunk[1:-1]) + (q if chunk.endswith(q) and len(chunk) > 1 else ""))
            line += chunk.count("\n")
            i = j
        else:
            if c == "\n":
                line += 1
            out.append(c)
            i += 1
    return "".join(out), strings


def join_continuations(code: str) -> str:
    """Join backslash-continued lines but keep the line count (pads with newlines)."""
    lines = code.split("\n")
    result: list[str] = []
    pending = ""
    pad = 0
    for ln in lines:
        if ln.endswith("\\"):
            pending += ln[:-1] + " "
            pad += 1
            continue
        result.append(pending + ln)
        result.extend([""] * pad)
        pending, pad = "", 0
    if pending:
        result.append(pending)
        result.extend([""] * (pad - 1))
    return "\n".join(result)
