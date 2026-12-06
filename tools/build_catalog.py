#!/usr/bin/env python3
"""Build landfall/data/qnx80_libc_catalog.json from the public QNX SDP 8.0 C Library Reference.

The catalog stores facts only (API names, headers, link library, classification,
doc URL). It does not copy any descriptive text from the documentation.

Usage:
    python tools/build_catalog.py --cache .cache/libref [--offline]

Pages are cached so a rebuild does not hit the documentation site again.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import time
import urllib.request
from datetime import date
from pathlib import Path

BASE = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/"
UA = "Mozilla/5.0 (landfall catalog builder)"
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def fetch(url: str, dest: Path, offline: bool) -> str:
    if dest.exists():
        return dest.read_text(encoding="utf-8", errors="replace")
    if offline:
        raise FileNotFoundError(dest)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read().decode("utf-8", errors="replace")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(data, encoding="utf-8")
    time.sleep(0.25)  # be polite to the docs server
    return data


def main_text(page: str) -> str:
    i, j = page.find("<main"), page.find("</main>")
    body = page[i:j] if i >= 0 else page
    body = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", body, flags=re.S)
    body = re.sub(r"<(dt|dd|li|tr|p|pre|h[1-6]|div|br)[^>]*>", "\n", body)
    text = html.unescape(re.sub(r"<[^>]+>", "", body))
    text = re.sub(r"[ \t\xa0]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n", text)


NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def split_title(title: str) -> list[str]:
    """'erf(), erff(), erfl()' -> ['erf', 'erff', 'erfl']"""
    out = []
    for part in title.split(","):
        m = NAME_RE.search(part.replace("()", ""))
        if m:
            out.append(m.group(0))
    return out


def parse_function_page(text: str) -> dict:
    info: dict = {}
    syn = re.search(r"Synopsis:\n(.*?)(?:\nArguments:|\nLibrary:|\nDescription:)", text, re.S)
    if syn:
        info["headers"] = sorted(set(re.findall(r"#include\s*<([^>]+)>", syn.group(1))))
    lib = re.search(r"Library:\n\s*(\S+)", text)
    if lib:
        info["library"] = lib.group(1).strip()
    lflag = re.search(r"Use the -l\s*(\S+) option", text)
    if lflag:
        info["link_flag"] = "-l" + lflag.group(1)
    cls = re.search(r"Classification:\n\s*([^\n]+)", text)
    if cls:
        info["classification"] = cls.group(1).strip()
    return info


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=".cache/libref")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "landfall" / "data" / "qnx80_libc_catalog.json"))
    ap.add_argument("--offline", action="store_true", help="use cached pages only")
    args = ap.parse_args()
    cache = Path(args.cache)

    apis: dict[str, dict] = {}
    for letter in LETTERS:
        idx = fetch(BASE + f"lib-{letter}.html", cache / f"lib-{letter}.html", args.offline)
        # 1) entries with their own reference page (from the table of contents)
        pat = re.compile(
            r'<a[^>]*href="\.\./\.\./com\.qnx\.doc\.neutrino\.lib_ref/topic/' + letter
            + r'/([^"#]+)"[^>]*>(.*?)</a>', re.S)
        seen = {}
        for m in pat.finditer(idx):
            title = html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
            seen.setdefault(m.group(1), title)
        for page_name, title in sorted(seen.items()):
            url = BASE + f"{letter}/{page_name}"
            try:
                page = fetch(url, cache / letter / page_name, args.offline)
            except Exception as exc:  # keep going; record the gap
                print(f"warn: {url}: {exc}", file=sys.stderr)
                page = ""
            info = parse_function_page(main_text(page)) if page else {}
            for name in split_title(title):
                entry = {"url": url, "source": "qnx-libref"}
                entry.update(info)
                apis.setdefault(name, entry)
        # 2) entries "described elsewhere": a two-column table (name | where to look).
        #    Either another QNX entry (FD_SET -> select()) or the FreeBSD-derived io-sock networking APIs.
        i = idx.find("described elsewhere")
        if i >= 0:
            table = idx[i: idx.find("</table>", i)]
            for row in re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S):
                cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
                if len(cells) != 2:
                    continue
                left = html.unescape(re.sub(r"<[^>]+>", "", cells[0])).strip()
                right_html = cells[1]
                right = html.unescape(re.sub(r"<[^>]+>", "", right_html))
                if "FreeBSD" in right or "io-sock" in right:
                    entry = {"url": BASE + f"lib-{letter}.html",
                             "source": "io-sock (FreeBSD-derived, see Networking APIs)"}
                else:
                    href = re.search(r'href="([^"#]+)"', right_html)
                    target = href.group(1) if href else ""
                    entry = {"url": BASE + target if target and not target.startswith("http") else BASE + f"lib-{letter}.html",
                             "source": "qnx-libref (described under another entry)"}
                    tname = split_title(right)
                    if tname:
                        entry["see"] = tname[0]
                for name in split_title(left):
                    apis.setdefault(name, dict(entry))
    # entries described under another one inherit its headers/library
    for name, e in apis.items():
        ref = apis.get(e.get("see", ""))
        if ref:
            for k in ("headers", "library", "link_flag", "classification"):
                if k in ref and k not in e:
                    e[k] = ref[k]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from landfall.rules import CONSTANT_CHECKS  # noqa: E402

    constants: dict[str, dict] = {}
    for page_rel, names in CONSTANT_CHECKS.items():
        try:
            text = main_text(fetch(BASE + page_rel, cache / page_rel, args.offline))
        except Exception as exc:
            print(f"warn: constants page {page_rel}: {exc}", file=sys.stderr)
            continue
        for name in names:
            constants[name] = {"url": BASE + page_rel,
                               "mentioned": re.search(r"\b" + name + r"\b", text) is not None}
    headers = sorted({h for e in apis.values() for h in e.get("headers", [])})
    out = {
        "generated": date.today().isoformat(),
        "source": BASE + "about.html",
        "note": "Facts extracted from the public QNX SDP 8.0 C Library Reference. "
                "Absence from this list means 'not documented there', not 'impossible on QNX'.",
        "count": len(apis),
        "apis": dict(sorted(apis.items())),
        "headers": headers,
        "constants": constants,
    }
    Path(args.out).write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {args.out}: {len(apis)} APIs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
