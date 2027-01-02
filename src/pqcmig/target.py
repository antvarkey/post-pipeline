"""Versions on the machines that will run the migrated config.

A config that names an algorithm the server does not know can stop it from starting. So a plan uses only what the
declared target supports, records those versions, and is refused when they change. `pipeline.yaml` declares them:

    target: {openssh: "10.7", openssl: "3.5", nats-server: "2.12"}
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from . import lab

COMMANDS = {"openssl": (os.environ.get("PQCMIG_OPENSSL", "openssl"), "version"), "openssh": (os.environ.get("PQCMIG_SSH", "ssh"), "-V"),
            "nginx": ("nginx", "-v"), "nats-server": (os.environ.get("PQCMIG_NATS", "nats-server"), "--version")}


def parse(version: str) -> tuple[int, ...]:
    """"OpenSSH_10.7p2" and "3.5" as comparable numbers."""
    found = re.search(r"\d+(?:\.\d+)*", str(version))
    if not found:
        raise ValueError(f"not a version: {version!r}")
    return tuple(map(int, found[0].split(".")))


def at_least(version: str, minimum: str) -> bool:
    have, want = parse(version), parse(minimum)
    return have + (0,) * (len(want) - len(have)) >= want


def declared(root: Path) -> dict[str, str]:
    versions = lab.context(root).get("target") or {}
    if not isinstance(versions, dict):
        raise ValueError("pipeline.yaml: target must list versions, such as {openssh: \"10.7\"}")
    for product, version in versions.items():
        if not isinstance(version, str):   # YAML reads 9.10 as 9.1
            raise ValueError(f"pipeline.yaml: write the {product} version in quotes")
        parse(version)
    return dict(sorted(versions.items()))


def installed() -> dict[str, str]:
    """Versions on this machine, where the live checks run."""
    found = {}
    for product, (binary, flag) in COMMANDS.items():
        if shutil.which(binary):
            out = subprocess.run([binary, flag], capture_output=True, text=True, timeout=10)
            version = re.search(r"\d+\.\d+(?:\.\d+)?", out.stdout + out.stderr)
            if version:
                found[product] = version[0]
    return found
