"""The sealed set cannot be run by accident, and a labeller's sheet is checked before it is used."""
import subprocess
import sys

import pytest
import yaml
from conftest import REPO

sys.path.insert(0, str(REPO / "scripts"))
import external_eval  # noqa: E402
import label_kit  # noqa: E402


def run(*args):
    return subprocess.run([sys.executable, str(REPO / "scripts/external_eval.py"), *args], capture_output=True, text=True)


def test_sealed_set_refuses_an_ordinary_run():
    got = run("6")
    assert got.returncode and ("not fully labelled" in got.stderr or "sealed" in got.stderr)


@pytest.fixture
def kit(tmp_path, monkeypatch):
    source = tmp_path / "a.py"
    source.write_text("import hashlib\nhashlib.md5(b'')\n\n")
    monkeypatch.setattr(label_kit, "sources", lambda path, entries: [source])
    set_file = tmp_path / "external-9.yaml"
    set_file.write_text(yaml.safe_dump([{"path": "a.py", "todo": True, "labels": {}}]))
    label_kit.export(set_file, tmp_path / "kit")
    return tmp_path / "kit", set_file


def fill(kit, labels, reviewed="yes"):
    (kit / "labels.csv").write_text("file,line,family\n" + labels, encoding="utf-8-sig")
    (kit / "reviewed.csv").write_text(f"file,name,reviewed\n0,a.py,{reviewed}\n")


def test_labels_are_read_back(kit):
    fill(kit[0], "00,2,md5\n,,\n")
    label_kit.read_back(*kit)
    assert yaml.safe_load(kit[1].read_text()) == [{"path": "a.py", "labels": {"MD5": [2]}}]


@pytest.mark.parametrize("labels,reviewed,words", [("0,2,MD5\n", "", "not marked as reviewed"), ("0,99,MD5\n", "yes", "no such"),
                                                   ("0,2,AES\n", "yes", "unknown family"), ("0,3,MD5\n", "yes", "blank"), ("7,2,MD5\n", "yes", "no such")])
def test_mistakes_in_the_sheet_are_refused(kit, labels, reviewed, words):
    fill(kit[0], labels, reviewed)
    with pytest.raises(SystemExit, match=words):
        label_kit.read_back(*kit)
    assert yaml.safe_load(kit[1].read_text())[0]["todo"]


def test_sealed_files_are_in_no_other_set():
    def load(n):
        return yaml.safe_load((REPO / f"lab/external-{n}.yaml").read_text(encoding="utf-8"))
    assert external_eval.SEALED == "6"
    assert not {e["sha256"] for e in load(6)} & {e["sha256"] for n in range(1, 6) for e in load(n)}
