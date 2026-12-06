"""Access to the QNX SDP 8.0 C Library Reference catalog and the qnx-ports snapshot."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"


@lru_cache(maxsize=None)
def load_catalog(path: str | None = None) -> dict:
    p = Path(path) if path else DATA / "qnx80_libc_catalog.json"
    return json.loads(p.read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def load_ports(path: str | None = None) -> dict:
    p = Path(path) if path else DATA / "qnx_ports_snapshot.json"
    if not p.exists():
        return {"generated": None, "ports": []}
    return json.loads(p.read_text(encoding="utf-8"))


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.apis: dict[str, dict] = data["apis"]
        self.headers: set[str] = set(data.get("headers", []))
        self.constants: dict[str, dict] = data.get("constants", {})

    @classmethod
    def default(cls) -> "Catalog":
        return cls(load_catalog())

    def has(self, name: str) -> bool:
        return name in self.apis

    def get(self, name: str) -> dict | None:
        return self.apis.get(name)

    def link_flag(self, name: str) -> str | None:
        e = self.apis.get(name) or {}
        flag = e.get("link_flag")
        if flag and flag not in ("-lc",):
            return flag
        if e.get("source", "").startswith("io-sock"):
            return "-lsocket"
        return None

    def documents_header(self, header: str) -> bool:
        return header in self.headers
