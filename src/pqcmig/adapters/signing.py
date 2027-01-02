"""Artifact signing: sign with ML-DSA as well as (hybrid) or instead of (pq-only) the classical key."""
from __future__ import annotations

import functools
import tempfile
from pathlib import Path

import yaml

from .. import lab, openssl
from . import pki

PRODUCTS = ("openssl",)
KINDS = {"dual_sign"}


def propose(planner, finding) -> bool:
    ctx, signature = planner.ctx, planner.ctx.profile["signature"]
    if reason := ctx.lacking(signature, PRODUCTS):
        planner.dispose(finding, "manual", reason)
        return True
    signer = next(s for s in lab.load_yaml(ctx.root / finding.file)["signers"] if s["alg"].startswith(finding.family))["name"]
    certificate = pki.issue(planner, signer, finding.score)
    action = planner.add(f"sign:{finding.file}", 5, "dual_sign", finding.score, "signing", needs=[certificate], file=finding.file,
                         name=signer, target=signature, mode=ctx.mode)
    planner.dispose(finding, "auto", action=action, fallback=True)
    return True


def allowed(ctx, action) -> bool:
    return pki.allowed(ctx, action) and action["mode"] == ctx.mode


def apply(root: Path, action: dict) -> set[str]:
    path = root / action["file"]
    config = lab.load_yaml(path)
    added = {"alg": action["target"], "name": f"{action['name']}.pq"}
    keep = config["signers"] if action["mode"] == "hybrid" else [s for s in config["signers"] if s["name"] != action["name"]]
    config["signers"] = keep + [added]
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8", newline="\n")
    return {action["file"]}


def jobs(ctx, plan, actions, phase):
    return [functools.partial(signing, ctx.root, "signing.yaml")] if (ctx.root / "signing.yaml").exists() else []


def signing(root: Path, file: str) -> list[dict]:
    """Sign the artifact with every configured signer, verify, then check a tampered copy fails."""
    config, checks = lab.load_yaml(root / file), []
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "tampered"
        artifact = root / config["artifact"]
        bad.write_bytes(artifact.read_bytes() + b"x")
        for signer in config["signers"]:
            sig, name = Path(tmp) / f"{signer['name']}.sig", signer["name"]
            verify = ["pkeyutl", "-verify", "-rawin", "-certin", "-inkey", root / f"certs/{name}.crt", "-sigfile", sig]
            signed = openssl.run("pkeyutl", "-sign", "-rawin", "-inkey", root / f"certs/{name}.key", "-in", artifact,
                                 "-out", sig, check=False)
            good = signed.returncode == 0 and openssl.run(*verify, "-in", artifact, check=False).returncode == 0
            refused = signed.returncode == 0 and openssl.run(*verify, "-in", bad, check=False).returncode != 0
            checks.append({"check": f"{file}: {signer['alg']} signature verifies and rejects tampering",
                           "ok": good and refused, "detail": {"bytes": sig.stat().st_size if sig.exists() else 0}})
    return checks
