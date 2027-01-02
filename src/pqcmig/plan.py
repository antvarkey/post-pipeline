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
import re
from datetime import datetime, timezone
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from . import lab, sshlab
from .assess import capability
from .model import Finding

MODES = ("hybrid", "pq-only")
PHASES = {1: "key exchange", 2: "certificate authorities", 3: "leaf certificates",
          4: "serve PQ certificates and accept PQ SSH keys", 5: "artifact signing"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(plan: dict) -> str:
    return hashlib.sha384(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def _line(root: Path, finding: Finding) -> str:
    return (root / finding.file).read_text(encoding="utf-8").splitlines()[finding.line - 1]


def _replace_value(line: str, value: str) -> str:
    """Swap a setting's value; keep the indentation, name and trailing semicolon."""
    match = re.match(r"(\s*\S+\s+)(.*?)(;?\s*)$", line)
    return match[1] + value + match[3]


SSH_SIGNATURES = {"HostKeyAlgorithms", "PubkeyAcceptedAlgorithms"}


def _ssh_list(line: str, profile: dict, mode: str) -> str | None:
    """New value for an sshd algorithm list, where the installed OpenSSH can prove the result with a live login."""
    name, value = line.split()[0], line.split()[1]
    if value[0] in "+-^" or sshlab.server_kind() != "sshd":
        return None
    if name == "Ciphers":
        return ",".join(c for c in value.split(",") if not re.match("3des|arcfour", c)) or None
    # PQ only would lock everyone out of a server that has no ML-DSA key yet, so that step stays with a person.
    wanted = profile["ssh_signature"]
    if name in SSH_SIGNATURES and mode == "hybrid" and wanted in sshlab.signatures() and \
            set(value.split(",")) <= sshlab.KEYS.keys() - {wanted}:
        return f"{wanted},{value}"
    return None


def _setting(finding: Finding, line: str, policy: dict, profile: dict, mode: str) -> tuple[str, str] | None:
    """Return (new value, target) for a config line this tool has a template for."""
    name = line.split()[0]
    if finding.component == "nginx":
        if name == "ssl_ecdh_curve":
            return profile["tls_groups"][mode], profile["expect_group"]
        if name == "ssl_protocols":
            return policy["tls_protocols"][mode], "TLS 1.2+" if mode == "hybrid" else "TLS 1.3"
    if finding.component == "openssh" and name == "KexAlgorithms" and profile["ssh_kex"]:
        return profile["ssh_kex"][mode], profile["ssh_kex"]["pq-only"].split(",")[0]
    if Path(finding.file).name == "sshd_config" and name in SSH_SIGNATURES | {"Ciphers"}:
        value = _ssh_list(line, profile, mode)
        return (value, "no broken ciphers" if name == "Ciphers" else profile["ssh_signature"]) if value else None
    return None


def create(root: Path, findings: list[Finding], policy: dict, profile_name: str = "default", mode: str = "hybrid") -> dict:
    root = Path(root).resolve()
    profile, context = policy["profiles"][profile_name], lab.context(root)
    vulnerable = [f for f in findings if f.needs_migration]
    actions: dict[str, dict] = {}
    items: list[dict] = []

    def dispose(finding, status, reason="", action=None, fallback=False):
        # fallback: a PQ path exists, but classical peers are still accepted in hybrid mode
        items.append({"finding": finding.id, "file": finding.file, "line": finding.line, "family": finding.family,
                      "score": finding.score, "disposition": status, "reason": reason, "action": action,
                      "classical_fallback": fallback and mode == "hybrid"})

    def add(action_id, phase, kind, finding_score, needs=(), **fields):
        action = actions.setdefault(action_id, {"id": action_id, "phase": phase, "kind": kind, "score": 0.0,
                                                "needs": sorted(needs), **fields})
        action["score"] = max(action["score"], finding_score)

    # PQ chain: each certificate is issued next to the classical one, parents first.
    specs = {c["name"]: c for c in lab.pki(root)}
    signature = profile["signature"]

    def cert_action(name, score):
        spec = specs[name]
        parent = spec.get("issuer")
        if parent:
            cert_action(parent, score)
        add(f"cert:{name}", 2 if spec.get("ca") else 3, "issue_cert", score,
            needs=[f"cert:{parent}"] if parent else [], name=name, target=signature)

    served = {}   # leaf certificate name -> nginx configs that present it
    for endpoint in context.get("endpoints", []):
        for chain in lab.directives(root / endpoint["config"]).get("ssl_certificate", []):
            served.setdefault(Path(chain).name.split(".")[0], []).append(endpoint["config"])

    # Only certificates that something in the lab presents can be migrated and then checked.
    used = set(served)
    if (root / "signing.yaml").exists():
        used |= {s["name"] for s in lab.load_yaml(root / "signing.yaml")["signers"]}
    for name in list(used):
        while specs[name].get("issuer"):
            name = specs[name]["issuer"]
            used.add(name)

    for f in vulnerable:
        cap = capability(f, policy)
        name = Path(f.file).name.split(".")[0]
        if f.component == "pki" and name in specs and name not in used:
            dispose(f, "manual", "No supported component presents this certificate; its user must be migrated by hand")
        elif f.component == "pki" and name in specs and f.family != "SHA1":
            cert_action(name, f.score)
            for config in served.get(name, []):
                add(f"serve:{config}", 4, "serve_cert", f.score, needs=[f"cert:{name}"], file=config, name=name,
                    mode=mode, target=signature)
            dispose(f, "auto", action=f"cert:{name}", fallback=True)
        elif f.component == "signing":
            signer = next(s for s in lab.load_yaml(root / f.file)["signers"] if s["alg"].startswith(f.family))["name"]
            cert_action(signer, f.score)
            add(f"sign:{f.file}", 5, "dual_sign", f.score, needs=[f"cert:{signer}"], file=f.file, name=signer,
                target=signature, mode=mode)
            dispose(f, "auto", action=f"sign:{f.file}", fallback=True)
        elif f.component in {"nginx", "openssh"}:
            line = _line(root, f)
            change = _setting(f, line, policy, profile, mode)
            if change:
                action_id = f"set:{f.file}:{f.line}"
                keys = line.split()[0] in SSH_SIGNATURES
                add(action_id, 4 if keys else 1, "set_line", f.score, file=f.file, line=f.line, old=line,
                    new=_replace_value(line, change[0]), target=change[1])
                dispose(f, "auto", "Used once an ML-DSA key exists; see the key file findings" if keys else "", action_id,
                        fallback=f.primitive in {"kex", "signature"})
            elif line.split()[0] == "ssl_ciphers":
                # TLS 1.2 has no PQ key exchange. Drop DHE and weak ciphers; ECDHE stays as the fallback.
                if mode == "pq-only":
                    protocol = next((x for x in vulnerable if x.file == f.file and "ssl_protocols" in x.evidence), None)
                    if protocol:
                        dispose(f, "auto", "Unused once only TLS 1.3 is enabled", f"set:{f.file}:{protocol.line}")
                    else:
                        action_id = _tls13_only(root, f, policy, add)
                        dispose(f, "auto", "Unused once only TLS 1.3 is enabled", action_id)
                elif f.family == "ECDH":
                    dispose(f, "residual", "ECDHE ciphers are the TLS 1.2 fallback; remove them in pq-only mode")
                else:
                    action_id = f"set:{f.file}:{f.line}"
                    add(action_id, 1, "set_line", f.score, file=f.file, line=f.line, old=line,
                        new=_replace_value(line, policy["tls12_ciphers"]), target="ECDHE only")
                    dispose(f, "auto", action=action_id)
            elif cap["status"] == "auto":
                dispose(f, "blocked" if f.component == "openssh" else "manual",
                        "No template for this setting in the selected profile")
            else:
                dispose(f, cap["status"], cap["reason"])
        else:
            dispose(f, cap["status"], cap.get("reason", "No migration template for this component"))

    ordered = _order(actions)
    files = sorted({a["file"] for a in ordered if "file" in a})
    plan = {
        "schema": 1, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pipeline": root.name, "type": context.get("type", "unknown"), "profile": profile_name, "mode": mode,
        "policy_version": policy["version"], "actions": ordered, "items": items,
        "preconditions": {f: sha256(root / f) for f in files},
    }
    problems = check(plan, root, policy, {f.id for f in vulnerable})
    if problems:
        raise ValueError("planner produced an invalid plan: " + "; ".join(problems))
    return plan


def _tls13_only(root, finding, policy, add) -> str:
    for number, line in enumerate((root / finding.file).read_text(encoding="utf-8").splitlines(), 1):
        if line.split()[:1] == ["ssl_protocols"]:
            action_id = f"set:{finding.file}:{number}"
            add(action_id, 1, "set_line", finding.score, file=finding.file, line=number, old=line,
                new=_replace_value(line, policy["tls_protocols"]["pq-only"]), target="TLS 1.3")
            return action_id
    raise ValueError(f"{finding.file}: no ssl_protocols line to restrict")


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
    profile = policy["profiles"].get(plan["profile"])
    if not profile or plan["mode"] not in MODES:
        return ["unknown profile or mode"]
    if plan["policy_version"] != policy["version"]:
        problems.append("plan was made with a different policy version")
    ids = [a["id"] for a in plan["actions"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate action ids")
    try:
        list(TopologicalSorter({a["id"]: a["needs"] for a in plan["actions"]}).static_order())
    except CycleError:
        problems.append("dependency cycle")
    specs = {c["name"] for c in lab.pki(root)}
    phase = 0
    for a in plan["actions"]:
        if set(a["needs"]) - seen:
            problems.append(f"{a['id']} runs before something it depends on")
        seen.add(a["id"])
        if a["phase"] < phase:
            problems.append(f"{a['id']} is out of phase order")
        phase = a["phase"]
        if "file" in a and not (root / a["file"]).resolve().is_relative_to(root):
            problems.append(f"{a['id']} points outside the pipeline")
        if a["kind"] in {"issue_cert", "serve_cert", "dual_sign"}:
            if a["target"] != profile["signature"]:
                problems.append(f"{a['id']} uses an algorithm outside the profile")
            if a["name"] not in specs:
                problems.append(f"{a['id']} names an unknown certificate")
        elif a["kind"] == "set_line":
            allowed = [profile["tls_groups"][plan["mode"]], policy["tls_protocols"][plan["mode"]], policy["tls12_ciphers"]]
            allowed += [profile["ssh_kex"][plan["mode"]]] if profile["ssh_kex"] else []
            if a["file"].endswith("sshd_config") and a["old"].split()[0] in SSH_SIGNATURES | {"Ciphers"}:
                allowed = [_ssh_list(a["old"], profile, plan["mode"]) or ""]
            if a["new"] not in [_replace_value(a["old"], v) for v in allowed]:
                problems.append(f"{a['id']} writes a value the policy does not allow")
        else:
            problems.append(f"{a['id']} has unknown kind {a['kind']}")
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
