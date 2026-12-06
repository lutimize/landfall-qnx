#!/usr/bin/env python3
"""Snapshot the list of ports in github.com/qnx-ports/build-files (ports/ directory names).

Usage: python tools/snapshot_ports.py [--from-json saved_api_response.json]
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from datetime import date
from pathlib import Path

API = "https://api.github.com/repos/qnx-ports/build-files/contents/ports"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-json", help="use a saved response of the GitHub contents API")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "landfall" / "data" / "qnx_ports_snapshot.json"))
    a = ap.parse_args()
    if a.from_json:
        items = json.loads(Path(a.from_json).read_text(encoding="utf-8"))
    else:
        req = urllib.request.Request(API, headers={"User-Agent": "landfall", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            items = json.load(r)
    ports = sorted((i["name"] for i in items if i.get("type") == "dir"), key=str.lower)
    Path(a.out).write_text(json.dumps({"generated": date.today().isoformat(), "source": API, "ports": ports},
                                      indent=1), encoding="utf-8")
    print(f"wrote {a.out}: {len(ports)} ports")


if __name__ == "__main__":
    main()
