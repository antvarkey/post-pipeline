"""Score the scanner on pinned open-source files (lab/external-N.yaml). Downloads them to out/external once.

`--record FILE` writes the result. Run that once per held-out set: after tuning on it, it is a regression set.
"""
import argparse
import hashlib
import json
import sys
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from pqcmig import evaluate, lab  # noqa: E402
from pqcmig.discover import scan  # noqa: E402

CACHE = REPO / "out/external"


def fetch(number, entry, cache):
    folder = cache / f"{number:02d}"   # short paths: some upstream ones exceed the Windows limit
    file = folder / Path(entry["path"]).name
    if not file.exists():
        url = f"https://raw.githubusercontent.com/{entry['repo']}/{entry['commit']}/{entry['path']}"
        data = urllib.request.urlopen(url, timeout=30).read()
        folder.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
    if hashlib.sha256(file.read_bytes()).hexdigest() != entry["sha256"]:
        raise SystemExit(f"{file}: content does not match the pinned hash")
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("set", choices=["1", "2", "3", "4", "5"])
    parser.add_argument("--record", type=Path)
    parser.add_argument("--min-recall", type=float, default=0.0)
    parser.add_argument("--min-precision", type=float, default=0.0)
    args = parser.parse_args()
    entries = lab.load_yaml(REPO / f"lab/external-{args.set}.yaml")
    with ThreadPoolExecutor(8) as pool:
        folders = list(pool.map(fetch, range(len(entries)), entries, [CACHE / args.set] * len(entries)))
    files, languages = {}, defaultdict(lambda: [0, 0, 0])
    for entry, folder in zip(entries, folders):
        want = {(line, family) for family, lines in entry["labels"].items() for line in lines}
        found = {(f.line, f.family) for f in scan(folder)[0] if f.needs_migration}
        counts = len(want & found), len(want), len(found)
        suffix = Path(entry["path"]).suffix.replace("hpp", "cpp")
        languages[suffix] = [a + b for a, b in zip(languages[suffix], counts)]
        files[f"{entry['repo']}/{entry['path']}"] = {"hits": counts[0], "labelled": counts[1], "reported": counts[2],
                                                     "missed": sorted(want - found), "false_positives": sorted(found - want)}
    hits, labelled, reported = (sum(v[i] for v in languages.values()) for i in range(3))
    with_labels = [f for f in files.values() if f["labelled"]]
    sources = [(REPO / "src/pqcmig" / n).read_text(encoding="utf-8") for n in ("discover.py", "languages.py", "names.py")]
    report = {"scanner_sha256": hashlib.sha256("".join(sources).encode()).hexdigest(),
              "recall": evaluate.rate(hits, labelled), "precision": evaluate.rate(hits, reported),
              "mean_recall_per_file": round(sum(f["hits"] / f["labelled"] for f in with_labels) / len(with_labels), 3),
              "languages": {s: {"recall": evaluate.rate(h, w), "precision": evaluate.rate(h, r)}
                            for s, (h, w, r) in sorted(languages.items())}, "files": files}
    if args.record:
        args.record.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"recall {hits}/{labelled}  precision {hits}/{reported}  mean recall per file {report['mean_recall_per_file']}")
    for suffix, (h, w, r) in sorted(languages.items()):
        print(f"  {suffix:7} recall {h}/{w}  precision {h}/{r}")
    if hits < args.min_recall * labelled or hits < args.min_precision * reported:
        raise SystemExit("below the required floor")


main()
