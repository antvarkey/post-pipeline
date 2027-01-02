"""Executor: apply an approved plan phase by phase, validate, and roll back on failure."""
from __future__ import annotations

import itertools
import json
import shutil
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import brokers, lab, validate
from . import plan as planning
from .discover import scan

STATE = ".pqcmig"


class ExecutionError(RuntimeError):
    pass


class Audit:
    def __init__(self, path: Path):
        self.path = path

    def write(self, event: str, **fields):
        record = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event, **fields}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")


def _tree(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): planning.sha256(p) for p in sorted(root.rglob("*"))
            if p.is_file() and STATE not in p.relative_to(root).parts}


def _stored(root: Path, checksum: str) -> Path:
    return root / STATE / "objects" / checksum[:16]


def snapshot(root: Path, manifest: Path) -> dict[str, str]:
    """Store files by content hash and return the hashes. The flat layout keeps paths under the Windows length limit."""
    tree = _tree(root)
    (root / STATE / "objects").mkdir(parents=True, exist_ok=True)
    for rel, checksum in tree.items():
        if not _stored(root, checksum).exists():
            shutil.copy2(root / rel, _stored(root, checksum))
    manifest.write_text(json.dumps(tree, indent=1), encoding="utf-8")
    return tree


def restore(root: Path, manifest: Path) -> None:
    """Put back every file in the snapshot and remove files created since."""
    wanted, current = json.loads(manifest.read_text(encoding="utf-8")), _tree(root)
    for rel in current.keys() - wanted.keys():
        (root / rel).unlink()
    for rel, checksum in wanted.items():
        if current.get(rel) != checksum:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(_stored(root, checksum), root / rel)
    if _tree(root) != wanted:
        raise ExecutionError("restored files do not match the snapshot")


def _replace_line(path: Path, old: str, new: str, line: int) -> None:
    """Replace a setting. `old` can span several lines; the match nearest to `line` is used."""
    lines, wanted = path.read_text(encoding="utf-8").split("\n"), old.split("\n")
    matches = [i for i in range(len(lines)) if lines[i:i + len(wanted)] == wanted]
    if not matches:
        raise ExecutionError(f"{path.name}: expected line not found")
    start = min(matches, key=lambda i: abs(i + 1 - line))
    lines[start:start + len(wanted)] = new.split("\n")
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def apply(root: Path, action: dict) -> set[str]:
    """Carry out one action. Returns the files it is allowed to have changed."""
    if action["kind"] == "set_line":
        _replace_line(root / action["file"], action["old"], action["new"], action["line"])
        return {action["file"]}
    if action["kind"] == "issue_cert":
        spec = next(c for c in lab.pki(root) if c["name"] == action["name"])
        return {p.relative_to(root).as_posix() for p in lab.issue(root / "certs", spec, action["target"], ".pq")}
    if action["kind"] == "serve_cert":
        path, name = root / action["file"], action["name"]
        if action["server"] == "nats":
            new = brokers.serve_certificate(path.read_text(encoding="utf-8"), name, action["mode"])
            path.write_text(new, encoding="utf-8", newline="\n")
            return {action["file"]}
        lines = path.read_text(encoding="utf-8").split("\n")
        out = []
        for text in lines:
            is_cert = text.split()[:1] in (["ssl_certificate"], ["ssl_certificate_key"]) and f"/{name}." in text
            if not is_cert or action["mode"] == "hybrid":
                out.append(text)
            if is_cert:
                out.append(text.replace(f"/{name}.", f"/{name}.pq."))
        path.write_text("\n".join(out), encoding="utf-8", newline="\n")
        return {action["file"]}
    if action["kind"] == "dual_sign":
        path = root / action["file"]
        config = lab.load_yaml(path)
        added = {"alg": action["target"], "name": f"{action['name']}.pq"}
        keep = config["signers"] if action["mode"] == "hybrid" else \
            [s for s in config["signers"] if s["name"] != action["name"]]
        config["signers"] = keep + [added]
        path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8", newline="\n")
        return {action["file"]}
    raise ExecutionError(f"unknown action kind {action['kind']}")


def _new_run(root: Path) -> Path:
    base = root / STATE / datetime.now(timezone.utc).strftime("%y%m%d-%H%M%S")
    for number in itertools.count(1):   # two runs can start within one second
        path = base if number == 1 else base.with_name(f"{base.name}-{number}")
        try:
            path.mkdir(parents=True)
            return path
        except FileExistsError:
            continue


def migrate(root: Path, plan: dict, approval: dict | None, policy: dict,
            fault: Callable[[Path, int], None] | None = None) -> dict:
    """Run an approved plan. `fault(root, phase)` lets tests break things between apply and validate."""
    root = lab.require_lab(root)
    if not approval or approval.get("plan_digest") != planning.digest(plan) or not approval.get("approver"):
        raise ExecutionError("plan is not approved, or it changed after approval")
    vulnerable = {f.id for f in scan(root, plan["pipeline"])[0] if f.needs_migration}
    problems = planning.check(plan, root, policy, vulnerable)
    problems += [f"{f} changed since planning" for f, checksum in plan["preconditions"].items()
                 if not (root / f).is_file() or planning.sha256(root / f) != checksum]
    if problems:
        raise ExecutionError("; ".join(problems))

    if not plan["actions"]:
        return {"status": "nothing_to_do", "completed_phase": 0, "checks": [], "run": None}

    run_dir = _new_run(root)
    audit = Audit(run_dir / "audit.jsonl")
    audit.write("start", plan=approval["plan_digest"], approver=approval["approver"], mode=plan["mode"])
    baseline = validate.pipeline(root, plan, policy, 0)
    if not all(c["ok"] for c in baseline):
        audit.write("abort", reason="baseline checks failed", checks=baseline)
        return {"status": "aborted", "reason": "baseline checks failed", "checks": baseline, "run": str(run_dir)}

    checks, completed = baseline, 0
    for phase in sorted({a["phase"] for a in plan["actions"]}):
        saved = run_dir / f"phase-{phase}.json"
        before, allowed, error, checks = snapshot(root, saved), set(), "", []
        try:
            for action in (a for a in plan["actions"] if a["phase"] == phase):
                allowed |= apply(root, action)
                audit.write("applied", action=action["id"], target=action["target"])
            if fault:
                fault(root, phase)
            checks = validate.pipeline(root, plan, policy, phase)
        except Exception as exc:   # any failure here must lead to a rollback, not a half-applied phase
            error = f"{type(exc).__name__}: {exc}"
        except BaseException as exc:   # Ctrl-C: put the files back first, then stop
            restore(root, saved)
            audit.write("interrupted", phase=phase, error=type(exc).__name__)
            raise
        after = _tree(root)
        stray = {f for f in before.keys() | after.keys() if before.get(f) != after.get(f)} - allowed
        checks.append({"check": "no files changed outside the plan", "ok": not stray, "detail": sorted(stray)})
        failed = [c for c in checks if not c["ok"]]
        if error or failed:
            started = time.perf_counter()
            audit.write("phase_failed", phase=phase, error=error, failed=failed)
            restore(root, saved)
            recovered = all(c["ok"] for c in validate.pipeline(root, plan, policy, completed))
            seconds = round(time.perf_counter() - started, 2)
            audit.write("rolled_back", phase=phase, seconds=seconds, service_ok=recovered)
            return {"status": "rolled_back", "failed_phase": phase, "completed_phase": completed, "error": error,
                    "failed": failed, "rollback_seconds": seconds, "service_restored": recovered, "run": str(run_dir)}
        audit.write("phase_ok", phase=phase, name=planning.PHASES[phase], checks=len(checks))
        completed = phase
    audit.write("complete")
    return {"status": "migrated", "completed_phase": completed, "checks": checks, "run": str(run_dir)}


def rollback(root: Path, run_dir: Path) -> None:
    """Undo a whole run by restoring the state before its first phase."""
    root, run_dir = lab.require_lab(root), Path(run_dir).resolve()
    if run_dir.parent != root / STATE:
        raise ExecutionError("run directory does not belong to this pipeline")
    first = min(run_dir.glob("phase-*.json"), key=lambda p: int(p.stem.split("-")[1]), default=None)
    if not first:
        raise ExecutionError("nothing to roll back")
    restore(root, first)
    Audit(run_dir / "audit.jsonl").write("manual_rollback", to=first.name)
