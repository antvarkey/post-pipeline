"""The commands a person runs, in order."""
import json

from conftest import REPO, needs_pqc

from pqcmig import execute
from pqcmig.cli import main

P4 = str(REPO / "lab/pipelines/P4-artifact-signing")


@needs_pqc
def test_full_workflow(tmp_path, capsys):
    root, plan = tmp_path / "p4", tmp_path / "plan.json"
    assert main(["lab", P4, str(root)]) == 0
    before = execute._tree(root)
    assert main(["scan", str(root), "--out", str(tmp_path / "reports")]) == 0
    assert {p.name for p in (tmp_path / "reports").iterdir()} == {"cbom.json", "findings.json", "posture.json"}
    assert main(["plan", str(root), "--out", str(plan)]) == 0
    assert main(["migrate", str(root), str(plan)]) == 2 and "not approved" in capsys.readouterr().err
    assert execute._tree(root) == before
    assert main(["approve", str(plan), "--by", "tester"]) == 0
    assert main(["migrate", str(root), str(plan)]) == 0
    output = capsys.readouterr().out
    assert "migrated" in output and "FAIL" not in output and execute._tree(root) != before
    run = next(line.removeprefix("run: ") for line in output.splitlines() if line.startswith("run: "))
    assert main(["rollback", str(root), run]) == 0
    assert execute._tree(root) == before


def test_scan_names_uncovered_files(tmp_path, capsys):
    (tmp_path / "a.lua").write_text("x")
    assert main(["scan", str(tmp_path)]) == 0
    assert "NOT COVERED, so check by hand:\n  a.lua\n" in capsys.readouterr().out


def test_scanning_a_path_that_does_not_exist_is_an_error(tmp_path, capsys):
    """It used to print "0 vulnerable"."""
    assert main(["scan", str(tmp_path / "typo")]) == 2 and "not a directory" in capsys.readouterr().err


def test_evaluate_and_errors(tmp_path, capsys):
    out = tmp_path / "e.json"
    assert main(["evaluate", str(REPO / "lab/regression"), "--truth", str(REPO / "lab/truth"), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["totals"]["text"]["recall"]["hits"] == 45
    assert main(["lab", P4, str(tmp_path)]) == 2 and "already exists" in capsys.readouterr().err
