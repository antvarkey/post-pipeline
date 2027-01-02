"""Validation: check a pipeline by what it negotiates, not by what its config says. The checks are in `adapters`."""
from __future__ import annotations

import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import lab, openssl
from .adapters import ADAPTERS
from .adapters.base import Context
from .tls import CLASSICAL_SIGALGS, KEY_SHARE, handshake  # noqa: F401  (used by tests and scripts)


def pipeline(root: Path, plan: dict, policy: dict, phase: int) -> list[dict]:
    """All checks that must hold once `phase` is complete (0 is the baseline)."""
    ctx = Context.load(root, policy, plan["profile"], plan["mode"])
    actions = [a for a in plan["actions"] if a["phase"] <= phase]
    jobs = [job for adapter in ADAPTERS.values() for job in adapter.jobs(ctx, plan, actions, phase)]

    def guarded(job):
        try:
            return job()
        except (lab.LabError, openssl.OpenSSLError, OSError, subprocess.SubprocessError) as error:
            return [{"check": f"{job.func.__name__} {job.args[1]}", "ok": False, "detail": str(error)}]

    with ThreadPoolExecutor(4) as pool:
        return [c for group in pool.map(guarded, jobs) for c in group]
