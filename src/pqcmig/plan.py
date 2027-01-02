"""Planner: turn findings into an ordered, machine-readable migration plan.

Every vulnerable finding gets exactly one disposition:
  auto      an action in this plan migrates it
  residual  kept on purpose (classical fallback); listed so it is not forgotten
  manual    needs a person; the reason says why
  blocked   the ecosystem does not support a PQ option yet
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from . import lab, target
from .adapters import ADAPTERS
from .adapters.base import Context
from .assess import capability
from .discover import component
from .model import Finding

MODES = ("hybrid", "pq-only")
PHASES = {1: "key exchange", 2: "certificate authorities", 3: "leaf certificates",
          4: "serve PQ certificates and accept PQ SSH keys", 5: "artifact signing"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(plan: dict) -> str:
    return hashlib.sha384(json.dumps(plan, sort_keys=True).encode()).hexdigest()


class Planner:
    """Collects actions and one disposition per finding. Adapters call `add` and `dispose`."""

    def __init__(self, ctx: Context):
        self.ctx, self.actions, self.items = ctx, {}, []

    def dispose(self, finding, status, reason="", action=None, fallback=False):
        # fallback: a PQ path exists, but classical peers are still accepted in hybrid mode
        self.items.append({"finding": finding.id, "file": finding.file, "line": finding.line, "family": finding.family,
                           "score": finding.score, "disposition": status, "reason": reason, "action": action,
                           "classical_fallback": fallback and self.ctx.mode == "hybrid"})

    def add(self, action_id, phase, kind, score, system, needs=(), **fields) -> str:
        action = self.actions.setdefault(action_id, {"id": action_id, "phase": phase, "kind": kind, "system": system, "score": 0.0,
                                                     "needs": sorted(needs), **fields})
        action["score"] = max(action["score"], score)
        return action_id

    def by_policy(self, finding):
        """No adapter has a template for this one."""
        cap = capability(finding, self.ctx.policy)
        if cap["status"] == "auto":
            self.dispose(finding, "blocked" if finding.component == "openssh" else "manual", "No template for this setting in the selected profile")
        else:
            self.dispose(finding, cap["status"], cap.get("reason", "No migration template for this component"))


def requirements(ctx: Context, actions: list[dict]) -> dict[str, str]:
    """Lowest version of each product that the whole plan needs."""
    needed: dict[str, str] = {}
    for a in actions:
        for product, minimum in ctx.requires(a, ADAPTERS[a["system"]].PRODUCTS).items():
            if product not in needed or target.parse(minimum) > target.parse(needed[product]):
                needed[product] = minimum
    return dict(sorted(needed.items()))


def create(root: Path, findings: list[Finding], policy: dict, profile_name: str = "default", mode: str = "hybrid") -> dict:
    root = Path(root).resolve()
    vulnerable = [f for f in findings if f.needs_migration]
    planner = Planner(Context.load(root, policy, profile_name, mode, vulnerable))
    for finding in vulnerable:
        adapter = ADAPTERS.get(finding.component)
        if not (adapter and adapter.propose(planner, finding)):
            planner.by_policy(finding)

    ordered = _order(planner.actions)
    files = sorted({a["file"] for a in ordered if "file" in a})
    plan = {
        "schema": 2, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pipeline": root.name, "type": lab.context(root).get("type", "unknown"), "profile": profile_name, "mode": mode,
        "policy_version": policy["version"], "target": planner.ctx.versions, "requires": requirements(planner.ctx, ordered),
        "actions": ordered, "items": planner.items, "preconditions": {f: sha256(root / f) for f in files},
    }
    problems = check(plan, root, policy, {f.id for f in vulnerable})
    if problems:
        raise ValueError("planner produced an invalid plan: " + "; ".join(problems))
    return plan


def _order(actions: dict[str, dict]) -> list[dict]:
    sorter = TopologicalSorter({a["id"]: a["needs"] for a in actions.values()})
    sorter.prepare()
    ordered = []
    while sorter.is_active():
        ready = sorter.get_ready()
        ordered += [actions[i] for i in ready]
        sorter.done(*ready)
    depth = {a["id"]: n for n, a in enumerate(ordered)}
    # The dependency depth is only a tie-break: phases already put issuers before leaves.
    return sorted(ordered, key=lambda a: (a["phase"], _rank(a, actions), -a["score"], depth[a["id"]]))


def _rank(action, actions) -> int:
    return 1 + max((_rank(actions[n], actions) for n in action["needs"]), default=0)


def check(plan: dict, root: Path, policy: dict, vulnerable: set[str]) -> list[str]:
    """Independent plan checks. Used by the planner and again right before execution."""
    root, problems, seen = Path(root).resolve(), [], set()
    if plan.get("schema") != 2:
        return ["plan was made by another version of this tool"]
    if plan["profile"] not in policy["profiles"] or plan["mode"] not in MODES:
        return ["unknown profile or mode"]
    if plan["policy_version"] != policy["version"]:
        problems.append("plan was made with a different policy version")
    ctx = Context.load(root, policy, plan["profile"], plan["mode"])
    if plan["target"] != ctx.versions:
        problems.append(f"plan is for target {plan['target']}, but pipeline.yaml now declares {ctx.versions}")
    ids = [a["id"] for a in plan["actions"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate action ids")
    try:
        list(TopologicalSorter({a["id"]: a["needs"] for a in plan["actions"]}).static_order())
    except CycleError:
        problems.append("dependency cycle")
    phase = 0
    for a in plan["actions"]:
        if set(a["needs"]) - seen:
            problems.append(f"{a['id']} runs before something it depends on")
        seen.add(a["id"])
        if a["phase"] < phase:
            problems.append(f"{a['id']} is out of phase order")
        phase = a["phase"]
        adapter = ADAPTERS.get(a.get("system"))
        if not adapter or a["kind"] not in adapter.KINDS:
            problems.append(f"{a['id']} has unknown kind {a['kind']}")
            continue
        if "file" in a and not (root / a["file"]).resolve().is_relative_to(root):
            problems.append(f"{a['id']} points outside the pipeline")
        elif "file" in a and component(Path(a["file"])) != a["system"]:
            problems.append(f"{a['id']} changes a file that is not {a['system']}'s")
        elif not adapter.allowed(ctx, a):
            problems.append(f"{a['id']} uses a value or algorithm the policy does not allow")
        for product, minimum in ctx.requires(a, adapter.PRODUCTS).items():
            have = ctx.versions.get(product)
            if not have or not target.at_least(have, minimum):
                problems.append(f"{a['id']} needs {product} {minimum}; the target has {have or 'no declared version'}")
            if product not in plan["requires"] or not target.at_least(plan["requires"][product], minimum):
                problems.append(f"{a['id']} needs {product} {minimum}, which the plan does not record")
    covered = [i["finding"] for i in plan["items"]]
    if len(covered) != len(set(covered)) or set(covered) != vulnerable:
        problems.append("items do not match the vulnerable findings one to one")
    for i in plan["items"]:
        if (i["disposition"] == "auto") != (i["action"] in ids):
            problems.append(f"finding {i['finding']} has no matching action")
    return problems


def approve(plan: dict, approver: str) -> dict:
    """Record a human decision. This is an audit record, not cryptographic authentication."""
    if not approver.strip():
        raise ValueError("approver name is required")
    return {"plan_digest": digest(plan), "approver": approver.strip(),
            "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
