"""Score the scanner on pinned open-source files (lab/external-N.yaml). Downloads them to out/external once.

`--record FILE` writes the result. Run that once per held-out set: after tuning on it, it is a regression set.
"""
import argparse
import hashlib
import json
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from pqcmig import evaluate, lab  # noqa: E402
from pqcmig.discover import scan  # noqa: E402

CACHE = REPO / "out/external"
SEALED, SEALED_LOG = "6", REPO / "lab/sealed-runs.json"
SCANNER = ("discover.py", "languages.py", "names.py", "syntax.py", "resolve.py", "data/crypto_apis.yaml")


def download(url, timeout, attempts=5):
    for attempt in range(attempts):
        try:
            return urllib.request.urlopen(url, timeout=timeout).read()
        except urllib.error.HTTPError as error:   # registries limit bursts; wait as long as they ask
            if error.code != 429 or attempt == attempts - 1:
                raise
            asked = error.headers.get("Retry-After", "")
            time.sleep(min(int(asked) if asked.isdigit() else 10 * 2 ** attempt, 120))


LOCKS = defaultdict(threading.Lock)


def member(entry, cache):
    """One file out of a release archive, which is downloaded once."""
    url, digest = entry["archive"], entry["archive_sha256"]
    saved = cache / "archives" / digest[:16]
    with LOCKS[digest]:
        if not saved.exists():
            data = download(url, 120)
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes(data)
    if hashlib.sha256(saved.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"{url}: content does not match the pinned hash")
    if zipfile.is_zipfile(saved):
        with zipfile.ZipFile(saved) as archive:
            return archive.read(entry["path"])
    with tarfile.open(saved) as archive:   # a gem is a tar that holds data.tar.gz
        if "data.tar.gz" in archive.getnames():
            with tarfile.open(fileobj=archive.extractfile("data.tar.gz")) as inner:
                return inner.extractfile(entry["path"]).read()
        return archive.extractfile(entry["path"]).read()


def fetch(number, entry, cache):
    folder = cache / f"{number:02d}"   # short paths: some upstream ones exceed the Windows limit
    file = folder / Path(entry["path"]).name
    if not file.exists():
        if "archive" in entry:
            data = member(entry, cache)
        else:
            url = f"https://raw.githubusercontent.com/{entry['repo']}/{entry['commit']}/{entry['path']}"
            data = download(url, 30)
        folder.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
    if hashlib.sha256(file.read_bytes()).hexdigest() != entry["sha256"]:
        raise SystemExit(f"{file}: content does not match the pinned hash")
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("set", choices=["1", "2", "3", "4", "5", "6"])
    parser.add_argument("--scanner", choices=["auto", "parser", "patterns"], default="auto")
    parser.add_argument("--unseal", metavar="REASON", help="run the sealed set; the run and its result are logged in lab/sealed-runs.json")
    parser.add_argument("--record", type=Path)
    parser.add_argument("--fetch-only", action="store_true")
    parser.add_argument("--min-recall", type=float, default=0.0)
    parser.add_argument("--min-precision", type=float, default=0.0)
    args = parser.parse_args()
    entries = lab.load_yaml(REPO / f"lab/external-{args.set}.yaml")
    if not args.fetch_only:
        if any(e.get("todo") for e in entries):
            raise SystemExit(f"set {args.set} is not fully labelled; see lab/labelling/README.md")
        if args.set == SEALED and not (args.unseal and args.record):
            raise SystemExit("set 6 is sealed: pass --unseal REASON and --record FILE. Use sets 1-5 for tuning.")
    with ThreadPoolExecutor(8) as pool:
        folders = list(pool.map(fetch, range(len(entries)), entries, [CACHE / args.set] * len(entries)))
    files, languages = {}, defaultdict(lambda: [0, 0, 0])
    if args.fetch_only:
        return
    for entry, folder in zip(entries, folders):
        want = {(line, family) for family, lines in entry["labels"].items() for line in lines}
        found = {(f.line, f.family) for f in scan(folder, parser={"auto": None, "parser": True, "patterns": False}[args.scanner])[0] if f.needs_migration}
        counts = len(want & found), len(want), len(found)
        suffix = Path(entry["path"]).suffix.replace("hpp", "cpp")
        languages[suffix] = [a + b for a, b in zip(languages[suffix], counts)]
        files[f"{entry.get('repo') or entry['archive'].rsplit('/', 1)[1]}/{entry['path']}"] = {"hits": counts[0], "labelled": counts[1], "reported": counts[2],
                                                     "missed": sorted(want - found), "false_positives": sorted(found - want)}
    hits, labelled, reported = (sum(v[i] for v in languages.values()) for i in range(3))
    with_labels = [f for f in files.values() if f["labelled"]]
    sources = [(REPO / "src/pqcmig" / n).read_text(encoding="utf-8") for n in SCANNER]
    report = {"scanner_sha256": hashlib.sha256("".join(sources).encode()).hexdigest(),
              "recall": evaluate.rate(hits, labelled), "precision": evaluate.rate(hits, reported),
              "mean_recall_per_file": round(sum(f["hits"] / f["labelled"] for f in with_labels) / len(with_labels), 3),
              "languages": {s: {"recall": evaluate.rate(h, w), "precision": evaluate.rate(h, r)}
                            for s, (h, w, r) in sorted(languages.items())}, "files": files}
    if args.record:
        args.record.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.set == SEALED:
        log = json.loads(SEALED_LOG.read_text(encoding="utf-8")) if SEALED_LOG.exists() else []
        log.append({"when": time.strftime("%Y-%m-%d", time.gmtime()), "reason": args.unseal, "scanner": args.scanner,
                    **{k: report[k] for k in ("scanner_sha256", "recall", "precision")}})
        SEALED_LOG.write_text(json.dumps(log, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"sealed set has now been run {len(log)} time(s); it stops being unseen once anyone tunes on it")
    print(f"recall {hits}/{labelled}  precision {hits}/{reported}  mean recall per file {report['mean_recall_per_file']}")
    for suffix, (h, w, r) in sorted(languages.items()):
        print(f"  {suffix:7} recall {h}/{w}  precision {h}/{r}")
    if hits < args.min_recall * labelled or hits < args.min_precision * reported:
        raise SystemExit("below the required floor")


if __name__ == "__main__":
    main()
