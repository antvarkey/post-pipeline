"""Download the papers listed in docs/research/papers.tsv and extract their text, for searching.

Source: Google's public copy of arXiv, always the newest version it holds. Files go to out/papers, which git ignores;
the papers keep their authors' licences, so they are not committed. Needs curl and pdftotext.

    python scripts/fetch_papers.py            # all
    python scripts/fetch_papers.py 2609.07849 # some
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out/papers"
LIST = "https://storage.googleapis.com/storage/v1/b/arxiv-dataset/o?fields=items(name)&prefix=arxiv/arxiv/pdf/"
FILES = "https://storage.googleapis.com/arxiv-dataset/"


def curl(url: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["curl", "-sSf", "-m", "180", "--retry", "3", *args, url], capture_output=True)


def version(name: str) -> int:
    return int(re.search(r"v(\d+)\.pdf$", name)[1])


def fetch(paper: str) -> tuple[str, str]:
    listing = curl(f"{LIST}{paper[:4]}/{paper}v")
    if listing.returncode:
        return paper, "listing failed: " + listing.stderr.decode().strip()
    names = [item["name"] for item in json.loads(listing.stdout).get("items", [])]
    if not names:
        return paper, "not in the mirror"
    newest, pdf = max(names, key=version), OUT / f"{paper}.pdf"
    if curl(FILES + newest, "-o", str(pdf)).returncode:
        return paper, "download failed"
    if subprocess.run(["pdftotext", "-nopgbrk", str(pdf), str(pdf.with_suffix(".txt"))], capture_output=True).returncode:
        return paper, "text extraction failed"
    return paper, f"ok v{version(newest)}"


def main() -> int:
    with open(ROOT / "docs/research/papers.tsv", encoding="utf-8", newline="") as file:
        known = [row["id"] for row in csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE)]
    wanted = sys.argv[1:] or [paper for paper in known if re.fullmatch(r"\d{4}\.\d{5}", paper)]
    OUT.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(fetch, wanted))
    bad = [r for r in results if not r[1].startswith("ok")]
    print(f"{len(results) - len(bad)} of {len(results)} fetched to {OUT}", *(f"{p}: {why}" for p, why in bad), sep="\n")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
