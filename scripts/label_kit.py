"""Hand a test set to a person for labelling, and read the labels back.

`label_kit.py export lab/external-6.yaml out/label-kit` writes numbered files, empty sheets and the instructions, plus a zip.
`label_kit.py import out/label-kit lab/external-6.yaml` checks the sheets and writes the labels into the set.
"""
import argparse
import csv
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).parent))
from external_eval import CACHE, fetch  # noqa: E402
from pqcmig.model import QUANTUM_VULNERABLE, WEAK  # noqa: E402


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def sources(path, entries):
    number = re.search(r"\d+", path.stem)[0]
    with ThreadPoolExecutor(6) as pool:
        folders = pool.map(fetch, range(len(entries)), entries, [CACHE / number] * len(entries))
        return [next(p for p in folder.iterdir()) for folder in folders]


def lines(path):
    return path.read_text(encoding="utf-8", errors="replace").split("\n")


def export(set_file, out):
    if out.exists():
        raise SystemExit(f"{out} exists; someone may be filling it in")
    entries = load(set_file)
    (out / "files").mkdir(parents=True)
    with (out / "reviewed.csv").open("w", newline="", encoding="utf-8") as handle:
        sheet = csv.writer(handle)
        sheet.writerow(["file", "name", "reviewed"])
        for number, path in enumerate(sources(set_file, entries)):
            text = "\n".join(f"{n:5}  {line.rstrip()}" for n, line in enumerate(lines(path), 1))
            (out / "files" / f"{number:02d}-{path.name}.txt").write_text(text + "\n", encoding="utf-8", newline="\n")
            sheet.writerow([number, path.name, ""])
    (out / "labels.csv").write_text("file,line,family\n", encoding="utf-8")
    shutil.copy(REPO / "lab/labelling/README.md", out / "README.md")
    print(f"wrote {out} and {shutil.make_archive(str(out), 'zip', out)}")


def rows(path):
    with path.open(newline="", encoding="utf-8-sig") as handle:   # spreadsheets add a byte order mark
        return [{(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if not isinstance(v, list)}
                for row in csv.DictReader(handle)]


def read_back(kit, set_file):
    entries, problems = load(set_file), []
    if not any(e.get("todo") for e in entries):
        raise SystemExit(f"{set_file} is already labelled")
    files = sources(set_file, entries)
    done = {r["file"] for r in rows(kit / "reviewed.csv") if r.get("reviewed", "").lower() in {"yes", "y", "x", "1", "true"}}
    problems += [f"file {n} is not marked as reviewed" for n in range(len(entries)) if str(n) not in done and f"{n:02d}" not in done]
    labels = [{} for _ in entries]
    for at, row in enumerate(rows(kit / "labels.csv"), 2):
        if not any(row.values()):
            continue
        try:
            number, line, family = int(row["file"]), int(row["line"]), row["family"].upper()
            text = lines(files[number])[line - 1] if number >= 0 and line > 0 else ""
        except (ValueError, KeyError, IndexError):
            problems.append(f"labels.csv row {at}: no such file or line: {row}")
            continue
        if family not in QUANTUM_VULNERABLE | WEAK:
            problems.append(f"labels.csv row {at}: unknown family {family}")
        elif not text.strip():
            problems.append(f"labels.csv row {at}: file {number} line {line} is blank")
        else:
            labels[number].setdefault(family, set()).add(line)
    if problems:
        raise SystemExit("\n".join(problems))
    for entry, found in zip(entries, labels):
        entry.pop("todo", None)
        entry["labels"] = {family: sorted(numbers) for family, numbers in sorted(found.items())}
    set_file.write_text(yaml.safe_dump(entries, sort_keys=False, width=1000, default_flow_style=None), encoding="utf-8", newline="\n")
    print(f"{sum(len(n) for found in labels for n in found.values())} labels in {len(entries)} files. Commit {set_file} before running any scanner on it.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["export", "import"])
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    (export if args.action == "export" else read_back)(args.first, args.second)
