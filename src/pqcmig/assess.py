"""Classify assets by data context, then score them for migration priority."""
from __future__ import annotations

from datetime import date
from importlib import resources
from pathlib import Path

import yaml

from .model import QUANTUM_VULNERABLE, Finding

DEFAULTS = {"exposure": "internet", "sensitivity": "confidential", "secrecy_years": 10, "validity_years": 5,
            "owner": "unassigned"}


def load_policy(path: Path | None = None) -> dict:
    text = Path(path).read_text(encoding="utf-8") if path else \
        resources.files("pqcmig").joinpath("data/policy.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


def capability(finding: Finding, policy: dict) -> dict:
    comp = policy["capabilities"].get(finding.component, policy["capabilities"]["other"])
    return comp.get(finding.primitive) or comp.get("*") or policy["capabilities"]["other"]["*"]


def classify(findings: list[Finding], context: dict, scorecard: dict | None = None) -> None:
    """Attach data context. Missing fields use cautious defaults and are listed as assumed.

    `scorecard` is a Part 1 result. If it says the model leaks training data, the data
    flowing through this pipeline is treated as restricted.
    """
    known = {k: context[k] for k in DEFAULTS if k in context}
    base = {**DEFAULTS, **known, "assumed": sorted(set(DEFAULTS) - set(known))}
    if scorecard and str(scorecard.get("dimensions", {}).get("privacy", {}).get("verdict", "")).upper() == "FAIL":
        base.update(sensitivity="restricted", raised_by="Part 1 privacy verdict: FAIL")
    for finding in findings:
        finding.context = dict(base)


def prioritise(findings: list[Finding], policy: dict, today: date | None = None) -> list[Finding]:
    """Score 0-100 = 100 * primitive * (w1*lifetime + w2*exposure + w3*sensitivity).

    lifetime = min(1, (required years + migration years) / years until the assumed CRQC).
    A value of 1 means protection is needed past that date (Mosca's inequality).
    """
    p = policy["priority"]
    horizon = max(1, p["crqc_year"] - (today or date.today()).year)
    for f in findings:
        if not f.needs_migration:
            f.score = 0.0
            continue
        ctx, w = f.context, p["weights"]
        years = ctx["secrecy_years"] if f.primitive in {"kex", "pke"} else ctx["validity_years"]
        lifetime = min(1.0, (years + p["migration_years"][capability(f, policy)["status"]]) / horizon) \
            if f.family in QUANTUM_VULNERABLE else 1.0   # classically weak: already a problem
        f.score = round(100 * p["primitive"][f.primitive] * (
            w["lifetime"] * lifetime + w["exposure"] * p["exposure"][ctx["exposure"]]
            + w["sensitivity"] * p["sensitivity"][ctx["sensitivity"]]), 1)
    return sorted(findings, key=lambda f: (-f.score, f.file, f.line))


def posture(findings: list[Finding], items: list[dict] = (), completed_phase: int = 0, phases: dict | None = None) -> dict:
    """Risk-weighted cryptographic posture, 0-100. Feeds the Part 1 scorecard.

    `pq_available` counts assets with a working PQ path. `pq_only` counts those that no
    longer accept classical peers. In hybrid mode the second number stays low by design.
    """
    scores = {f.id: f.score for f in findings if f.needs_migration}
    done = [i for i in items if i["disposition"] == "auto" and (phases or {}).get(i["action"], 99) <= completed_phase]
    total = sum(scores.values())

    def share(chosen):
        return round(100 * sum(scores[i["finding"]] for i in chosen) / total, 1) if total else 100.0

    return {"dimension": "cryptographic_posture", "pq_available": share(done),
            "pq_only": share([i for i in done if not i["classical_fallback"]]),
            "vulnerable_assets": len(scores), "migrated_assets": len(done),
            "residual": [{k: i[k] for k in ("file", "line", "family", "disposition", "reason")}
                         for i in items if i["disposition"] != "auto"]}
