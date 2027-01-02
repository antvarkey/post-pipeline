"""Certificates: a PQ chain is issued next to the classical one, parents first."""
from __future__ import annotations

import functools
from pathlib import Path

from .. import lab, openssl

PRODUCTS = ("openssl",)
KINDS = {"issue_cert"}


def issue(planner, name: str, score: float) -> str:
    """Plan a certificate and its issuers. Returns the action id."""
    spec = planner.ctx.specs[name]
    parent = spec.get("issuer")
    if parent:
        issue(planner, parent, score)
    return planner.add(f"cert:{name}", 2 if spec.get("ca") else 3, "issue_cert", score, "pki",
                       needs=[f"cert:{parent}"] if parent else [], name=name, target=planner.ctx.profile["signature"])


def served(ctx) -> dict[str, list[str]]:
    """Leaf certificate name -> nginx configs that present it."""
    found: dict[str, list[str]] = {}
    for endpoint in lab.context(ctx.root).get("endpoints", []):
        for chain in lab.directives(ctx.root / endpoint["config"]).get("ssl_certificate", []):
            found.setdefault(Path(chain).name.split(".")[0], []).append(endpoint["config"])
    return found


def _used(ctx) -> set[str]:
    """Certificates that something in the lab presents. Only those can be migrated and then checked."""
    used = set(served(ctx))
    if (ctx.root / "signing.yaml").exists():
        used |= {s["name"] for s in lab.load_yaml(ctx.root / "signing.yaml")["signers"]}
    for name in list(used):
        while ctx.specs[name].get("issuer"):
            name = ctx.specs[name]["issuer"]
            used.add(name)
    return used


def propose(planner, finding) -> bool:
    ctx, name = planner.ctx, Path(finding.file).name.split(".")[0]
    if name not in ctx.specs:
        return False
    if name not in _used(ctx):
        planner.dispose(finding, "manual", "No supported component presents this certificate; its user must be migrated by hand")
        return True
    if finding.family == "SHA1":
        return False
    signature = ctx.profile["signature"]
    if reason := ctx.lacking(signature, PRODUCTS):
        planner.dispose(finding, "manual", reason)
        return True
    action = issue(planner, name, finding.score)
    for config in served(ctx).get(name, []):
        planner.add(f"serve:{config}", 4, "serve_cert", finding.score, "nginx", needs=[f"cert:{name}"], file=config, name=name,
                    mode=ctx.mode, target=signature)
    planner.dispose(finding, "auto", action=action, fallback=True)
    return True


def allowed(ctx, action) -> bool:
    return action["target"] == ctx.profile["signature"] and action["name"] in ctx.specs


def apply(root: Path, action: dict) -> set[str]:
    spec = next(c for c in lab.pki(root) if c["name"] == action["name"])
    return {p.relative_to(root).as_posix() for p in lab.issue(root / "certs", spec, action["target"], ".pq")}


def jobs(ctx, plan, actions, phase):
    names = [a["name"] for a in actions if a["kind"] == "issue_cert"]
    return [functools.partial(certificates, ctx.root, names, ctx.profile["signature"])] if names else []


def root_of(root: Path, name: str) -> str:
    specs = {c["name"]: c for c in lab.pki(root)}
    while specs[name].get("issuer"):
        name = specs[name]["issuer"]
    return name


def certificates(root: Path, names: list[str], signature: str) -> list[dict]:
    checks = []
    specs = {c["name"]: c for c in lab.pki(root)}
    for name in names:
        crt = root / f"certs/{name}.pq.crt"
        args, parent = ["verify", "-CAfile", root / f"certs/{root_of(root, name)}.pq.crt"], specs[name].get("issuer")
        while parent and specs[parent].get("issuer"):
            args += ["-untrusted", root / f"certs/{parent}.pq.crt"]
            parent = specs[parent]["issuer"]
        proc = openssl.run(*args, crt, check=False)
        text = openssl.run("x509", "-in", crt, "-noout", "-text", check=False).stdout
        ok = proc.returncode == 0 and text.count(signature) >= 2   # public key and signature
        checks.append({"check": f"certs/{name}.pq.crt: chain verifies with {signature}", "ok": ok,
                       "detail": (proc.stdout + proc.stderr).strip()[-200:]})
    return checks
