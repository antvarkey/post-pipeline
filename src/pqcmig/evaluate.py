"""Score discovery against the seeded answer key."""
from __future__ import annotations

from math import sqrt
from pathlib import Path

from . import lab
from .discover import scan


def wilson(hits: int, total: int, z: float = 1.96) -> list[float]:
    if not total:
        return [0.0, 1.0]
    p, d = hits / total, 1 + z * z / total
    mid, half = (p + z * z / (2 * total)) / d, z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return [round(max(0, mid - half), 3), round(min(1, mid + half), 3)]


def rate(hits: int, total: int) -> dict:
    return {"value": round(hits / total, 3) if total else None, "hits": hits, "total": total, "ci95": wilson(hits, total)}


def expected(root: Path, truth: Path) -> set[tuple]:
    """Resolve the answer key to (file, line, family). Ambiguous entries are an error."""
    keys = set()
    for file, needle, family in lab.load_yaml(truth):
        lines = [n for n, text in enumerate((root / file).read_text(encoding="utf-8").splitlines(), 1)
                 if needle in text and not text.lstrip().startswith(("//", "/*"))]
        if len(lines) != 1:
            raise ValueError(f"{truth.name}: {needle!r} matches {len(lines)} lines in {file}")
        keys.add((file, lines[0], family))
    return keys


def expected_pem(root: Path) -> set[tuple]:
    if not (root / "certs").is_dir():
        return set()
    return {(f"certs/{c['name']}.{ext}", 1, {"RSA": "RSA", "EC-": "ECDSA"}[c["alg"][:3]])
            for c in lab.pki(root) for ext in ("crt", "key")}


def score(root: Path, truth: Path) -> dict:
    found = {(f.file, f.line, f.family) for f in scan(root)[0] if f.needs_migration}
    want, pem = expected(root, truth), expected_pem(root)
    text_found = {k for k in found if not k[0].startswith("certs/")}
    pem_found = found - text_found
    return {"text": (len(text_found & want), len(want), len(text_found)),
            "pem": (len(pem_found & pem), len(pem), len(pem_found)),
            "missed": sorted((want | pem) - found), "false_positives": sorted(found - want - pem)}


def summarise(results: dict[str, dict]) -> dict:
    out = {"pipelines": {}, "totals": {}}
    for name, r in results.items():
        hit, want, got = r["text"]
        out["pipelines"][name] = {"recall": rate(hit, want), "precision": rate(hit, got),
                                  "missed": r["missed"], "false_positives": r["false_positives"]}
    for kind in ("text", "pem"):
        hit, want, got = (sum(r[kind][i] for r in results.values()) for i in range(3))
        out["totals"][kind] = {"recall": rate(hit, want), "precision": rate(hit, got)}
    return out
