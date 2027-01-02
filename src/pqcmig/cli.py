"""Command line: pqcmig lab | scan | plan | approve | migrate | rollback | evidence | evaluate."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import assess, cbom, evaluate, evidence, execute, lab, openssl, target
from . import plan as planning
from .discover import scan
from .model import PASSIVE


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path}")


def _assessed(root: Path, policy: dict, scorecard=None):
    findings, uncovered = scan(root)
    assess.classify(findings, lab.context(root), _read(scorecard) if scorecard else None)
    return assess.prioritise(findings, policy), uncovered


def cmd_lab(args, policy):
    lab.build(args.source, args.dest)
    print(f"built {args.dest}")


def cmd_scan(args, policy):
    findings, uncovered = _assessed(args.root, policy, args.scorecard)
    vulnerable = [f for f in findings if f.needs_migration]
    for f in vulnerable[:args.top]:
        print(f"{f.score:5.1f}  {f.family:<10} {f.primitive:<9} {f.file}:{f.line}  {f.role} {f.params}")
    passive = sum(f.role in PASSIVE for f in findings)
    print(f"{len(vulnerable)} vulnerable, {len(findings) - len(vulnerable) - passive} already PQ, {passive} only named or compared")
    if uncovered:
        print(f"NOT COVERED by any rule: {', '.join(uncovered)}")
    if args.out:
        _write(args.out / "cbom.json", cbom.build(findings))
        _write(args.out / "findings.json", {"findings": [f.to_dict() for f in findings], "uncovered": uncovered})
        _write(args.out / "posture.json", assess.posture(findings))


def cmd_evidence(args, policy):
    """Connects only to the addresses given on the command line."""
    findings, _ = scan(args.root)
    packages, unread = evidence.dependencies(args.root)
    observed = [evidence.observe_ssh(*evidence.address(a, 22)) for a in args.ssh]
    observed += [evidence.observe_tls(*evidence.address(a, 443)) for a in args.tls]
    questions = evidence.gaps(args.root, findings, packages, observed, target.declared(args.root))
    for p in packages:
        print(f"declares  {p['package']} {p['version']} ({p['used_for']})  {p['file']}:{p['line']}")
    for o in observed:
        print(f"observed  {o['address']}  {o.get('banner') or o['protocol']}  {', '.join(o['families'])}")
    for g in questions:
        print(f"CHECK     {g['kind']}: {g['where']}  {g['detail']}")
    print(f"{len(packages)} crypto dependencies, {len(observed)} servers observed, {len(questions)} places to check")
    if unread:
        print(f"NOT READ: {', '.join(unread)}")
    if args.out:
        _write(args.out, {"dependencies": packages, "unread": unread, "observed": observed, "gaps": questions})


def cmd_plan(args, policy):
    if args.evidence:
        conflicts = [g["detail"] for g in _read(args.evidence)["gaps"] if g["kind"] == "version differs"]
        if conflicts:
            raise ValueError("; ".join(conflicts))
    findings, _ = _assessed(args.root, policy, args.scorecard)
    plan = planning.create(args.root, findings, policy, args.profile, args.mode)
    for a in plan["actions"]:
        print(f"phase {a['phase']}  {a['id']}  ->  {a['target']}")
    counts = {}
    for item in plan["items"]:
        counts[item["disposition"]] = counts.get(item["disposition"], 0) + 1
    print(", ".join(f"{v} {k}" for k, v in sorted(counts.items())))
    print(f"target: {plan['target'] or 'no versions declared'}; needs at least {plan['requires'] or 'nothing specific'}")
    _write(args.out, plan)


def cmd_approve(args, policy):
    plan = _read(args.plan)
    _write(args.plan.with_suffix(".approval.json"), planning.approve(plan, args.by))


def cmd_migrate(args, policy):
    plan, approval = _read(args.plan), args.plan.with_suffix(".approval.json")
    before, _ = _assessed(args.root, policy)
    result = execute.migrate(args.root, plan, _read(approval) if approval.exists() else None, policy)
    print(f"{result['status']} (last completed phase: {result.get('completed_phase', 0)})")
    for c in result.get("failed") or result.get("checks", []):
        print(f"  {'ok  ' if c['ok'] else 'FAIL'} {c['check']}")
    phases = {a["id"]: a["phase"] for a in plan["actions"]}
    summary = assess.posture(before, plan["items"], result.get("completed_phase", 0), phases)
    print(f"posture: PQ available {summary['pq_available']}/100, PQ only {summary['pq_only']}/100, "
          f"{len(summary['residual'])} residual")
    if result["run"]:
        print(f"run: {result['run']}")
        _write(Path(result["run"]) / "posture.json", summary)
    return 0 if result["status"] in {"migrated", "nothing_to_do"} else 1


def cmd_rollback(args, policy):
    execute.rollback(args.root, args.run)
    print("restored")


def cmd_evaluate(args, policy):
    results = {}
    for root in sorted(p for p in args.pipelines.iterdir() if p.is_dir()):
        results[root.name] = evaluate.score(root, args.truth / f"{root.name}.yaml")
    summary = evaluate.summarise(results)
    for name, r in summary["pipelines"].items():
        print(f"{name:<22} recall {r['recall']['hits']}/{r['recall']['total']}  "
              f"precision {r['precision']['hits']}/{r['precision']['total']}")
    print("text totals:", json.dumps(summary["totals"]["text"]))
    if args.out:
        _write(args.out, summary)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pqcmig", description="PQC migration for lab pipelines")
    parser.add_argument("--policy", type=Path, help="policy file (default: built in)")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func)
        return p

    p = command("lab", cmd_lab, "build a lab copy of a pipeline with throwaway PKI")
    p.add_argument("source", type=Path)
    p.add_argument("dest", type=Path)
    p = command("scan", cmd_scan, "find cryptography and write a CBOM (read-only)")
    p.add_argument("root", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--scorecard", type=Path, help="Part 1 scorecard JSON")
    p = command("evidence", cmd_evidence, "compare the scan with dependency lists and with running servers")
    p.add_argument("root", type=Path)
    p.add_argument("--ssh", action="append", default=[], metavar="HOST[:PORT]", help="read this SSH server's algorithm lists (no login)")
    p.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="make TLS connections to this server")
    p.add_argument("--out", type=Path)
    p = command("plan", cmd_plan, "write a migration plan for review")
    p.add_argument("root", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--profile", default="default", choices=["default", "cnsa2"])
    p.add_argument("--evidence", type=Path, help="output of `evidence`; refuse to plan if a running server's version differs")
    p.add_argument("--mode", default="hybrid", choices=planning.MODES)
    p.add_argument("--scorecard", type=Path)
    p = command("approve", cmd_approve, "record a person's approval of a plan")
    p.add_argument("plan", type=Path)
    p.add_argument("--by", required=True)
    p = command("migrate", cmd_migrate, "run an approved plan on a lab pipeline")
    p.add_argument("root", type=Path)
    p.add_argument("plan", type=Path)
    p = command("rollback", cmd_rollback, "undo a run")
    p.add_argument("root", type=Path)
    p.add_argument("run", type=Path)
    p = command("evaluate", cmd_evaluate, "score discovery against the answer key")
    p.add_argument("pipelines", type=Path)
    p.add_argument("--truth", type=Path, default=Path("lab/truth"))
    p.add_argument("--out", type=Path)

    args = parser.parse_args(argv)
    try:
        return args.func(args, assess.load_policy(args.policy)) or 0
    except (lab.LabError, execute.ExecutionError, openssl.OpenSSLError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
