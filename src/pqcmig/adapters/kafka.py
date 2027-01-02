"""Kafka brokers: switch off old TLS versions and cipher suites that are not ECDHE.

Hybrid key exchange needs JDK 27 (JEP 527) and stays manual. Checks run a Java TLS server with the broker's protocols and
suites, set the way Kafka sets them. Kafka itself is not started.
"""
from __future__ import annotations

import functools
import shutil
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from ..tls import handshake
from .base import line_of, replace_value, set_line

PRODUCTS = ()
KINDS = {"set_line"}
PROTOCOLS, SUITES = "ssl.enabled.protocols", "ssl.cipher.suites"
MODERN = {"TLSv1.2", "TLSv1.3"}


def _split(line: str) -> tuple[str, list[str]]:
    name, _, value = line.partition("=")
    return name.strip(), [v.strip() for v in value.split(",") if v.strip()]


def value(line: str) -> str | None:
    """The line's list without old versions or suites. None if nothing would be left, or the line goes on below."""
    name, old = _split(line)
    if name == PROTOCOLS:
        new = [v for v in old if v in MODERN]
    elif name == SUITES:   # names without a key exchange are TLS 1.3 suites
        new = [v for v in old if "_ECDHE_" in v or "_WITH_" not in v]
    else:
        return None
    return ",".join(new) if new and new != old and not line.rstrip().endswith("\\") else None


def propose(planner, finding) -> bool:
    line = line_of(planner.ctx.root, finding)
    new = value(line)
    if not new or finding.family in {"ECDH", "ECDSA"} or not shutil.which("java"):
        return False
    action = planner.add(f"set:{finding.file}:{finding.line}", 1, "set_line", finding.score, "kafka", file=finding.file, line=finding.line,
                         old=line, new=replace_value(line, new), target="TLS 1.2+" if _split(line)[0] == PROTOCOLS else "ECDHE only")
    planner.dispose(finding, "auto", action=action)
    return True


def allowed(ctx, action) -> bool:
    new = value(action["old"])
    return bool(new) and action["new"] == replace_value(action["old"], new)


def apply(root: Path, action: dict) -> set[str]:
    return set_line(root, action)


def jobs(ctx, plan, actions, phase):
    mine = [a for a in plan["actions"] if a["system"] == "kafka"]
    dropped = sorted({s for a in mine if _split(a["old"])[0] == SUITES for s in set(_split(a["old"])[1]) - set(_split(a["new"])[1])})
    return [functools.partial(broker, ctx.root, file, dropped, any(a["file"] == file for a in actions)) for file in sorted({a["file"] for a in mine})]


@contextmanager
def serve(root: Path, file: str):
    settings = dict(_split(x) for x in (root / file).read_text(encoding="utf-8").splitlines() if x.startswith("ssl."))
    with tempfile.TemporaryDirectory() as tmp:
        store, password = f"{tmp}/keys.p12", "throwaway"
        for algorithm in ("RSA", "EC"):   # so that any suite has a key to use
            subprocess.run(["keytool", "-genkeypair", "-alias", algorithm, "-keyalg", algorithm, "-dname", "CN=localhost", "-keystore", store,
                            "-storetype", "PKCS12", "-storepass", password], check=True, capture_output=True, timeout=30)
        source = resources.files("pqcmig").joinpath("data/JsseServer.java")
        with resources.as_file(source) as program:
            proc = subprocess.Popen(["java", str(program), store, password, ",".join(settings.get(PROTOCOLS, sorted(MODERN))),
                                     ",".join(settings.get(SUITES, []))], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)
            timer = threading.Timer(30, proc.kill)
            timer.start()
            try:
                ready = proc.stdout.readline().split()
                if ready[:1] != ["PORT"]:
                    raise OSError(f"Java TLS server did not start: {proc.stderr.read()[-300:].strip()}")
                yield int(ready[1])
            finally:
                timer.cancel()
                proc.kill()
                proc.wait(10)
                proc.stdout.close()
                proc.stderr.close()


def broker(root: Path, file: str, dropped: list[str], changed: bool) -> list[dict]:
    def check(name, ok, detail):
        return {"check": f"{file}: {name} (Java TLS with the broker's settings)", "ok": bool(ok), "detail": detail}

    with serve(root, file) as port:
        checks = [check("TLS 1.2 client connects", (r := handshake(port, "-tls1_2"))["ok"], r)]
        if changed:
            old = handshake(port, "-tls1_1", "-cipher", "ALL:@SECLEVEL=0")
            checks.append(check("TLS 1.1 client is refused", not old["ok"], old))
            if any("_DHE_" in s for s in dropped):
                finite = handshake(port, "-tls1_2", "-cipher", "DHE")
                checks.append(check("client that only has DHE is refused", not finite["ok"], finite))
    return checks
