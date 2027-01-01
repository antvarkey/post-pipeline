"""Thin wrapper around the openssl command line (3.5+ needed for ML-KEM and ML-DSA)."""
from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess


class OpenSSLError(RuntimeError):
    pass


def binary() -> str:
    path = os.environ.get("PQCMIG_OPENSSL") or shutil.which("openssl")
    if not path:
        raise OpenSSLError("openssl not found; install 3.5+ or set PQCMIG_OPENSSL")
    return path


def env() -> dict:
    # Stop Git Bash rewriting arguments such as /CN=localhost into Windows paths.
    return {**os.environ, "MSYS_NO_PATHCONV": "1", "MSYS2_ARG_CONV_EXCL": "*"}


def run(*args, check=True, timeout=30) -> subprocess.CompletedProcess:
    proc = subprocess.run([binary(), *map(str, args)], stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, errors="replace", timeout=timeout, env=env())
    if check and proc.returncode:
        raise OpenSSLError(f"openssl {args[0]} failed: {proc.stderr.strip()[:400]}")
    return proc


@functools.lru_cache(maxsize=1)
def supports_pqc() -> bool:
    try:
        match = re.search(r"OpenSSL (\d+)\.(\d+)", run("version").stdout)
    except OpenSSLError:
        return False
    return bool(match) and tuple(map(int, match.groups())) >= (3, 5)
