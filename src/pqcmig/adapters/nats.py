"""NATS: put the hybrid group first in `curve_preferences`. Checked against a real nats-server running the pipeline's own config."""
from __future__ import annotations

import functools
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ..tls import handshake
from .base import replace_block

PRODUCTS = ("nats-server",)
KINDS = {"set_block"}
OPEN = re.compile(r"""^(\s*["']?curve_preferences["']?\s*[:=]?\s*\[)(.*)$""")
NAMES = {"X25519": "X25519", "CurveP256": "secp256r1", "CurveP384": "secp384r1", "CurveP521": "secp521r1"}   # NATS -> OpenSSL


def binary() -> str | None:
    return shutil.which(os.environ.get("PQCMIG_NATS", "nats-server"))


def _curves(lines: list[str]) -> list[str]:
    return re.findall(r"[A-Za-z]\w+", "\n".join(lines).partition("[")[2])


def block(text: str, number: int) -> tuple[int, list[str]] | None:
    """The `curve_preferences` list that holds a line: its first line number and its lines."""
    lines = text.split("\n")
    for start in range(number - 1, -1, -1):
        if OPEN.match(lines[start]):
            for end in range(start, len(lines)):
                if "]" in lines[end]:
                    return (start + 1, lines[start:end + 1]) if end >= number - 1 else None
            return None
    return None


def rewrite(ctx, old: list[str]) -> list[str] | None:
    """The same list with the hybrid first, or alone in pq-only mode. None for a list with names this adapter does not know."""
    wanted = ctx.profile.get("nats_curve")
    if not wanted or not _curves(old) or not set(_curves(old)) <= NAMES.keys() or any("#" in x or "//" in x for x in old):
        return None
    head, rest = OPEN.match(old[0]).groups()
    if ctx.mode == "pq-only":
        return [f'{head}"{wanted}"]' + rest.partition("]")[2] if len(old) == 1 else f'{head}"{wanted}"]']
    if len(old) == 1:
        return [f'{head}"{wanted}", {rest.lstrip()}']
    indent = re.match(r"\s*", old[1])[0]
    return [old[0], f'{indent}"{wanted}",', *old[1:]]


def _plan_curves(planner, finding) -> tuple[str | None, str]:
    """Plan the change to the file's curve list. Returns the action id, or why it needs a person."""
    ctx = planner.ctx
    text = (ctx.root / finding.file).read_text(encoding="utf-8")
    first = next((n for n, line in enumerate(text.split("\n"), 1) if OPEN.match(line)), None)
    found = block(text, first) if first else None
    wanted = ctx.profile.get("nats_curve")
    if not wanted or not found or not (new := rewrite(ctx, found[1])):
        return None, ""
    if reason := ctx.lacking(wanted, PRODUCTS):
        return None, reason
    if not binary():
        return None, "nats-server is not installed here, so the change could not be checked"
    return planner.add(f"set:{finding.file}:{found[0]}", 1, "set_block", finding.score, "nats", file=finding.file, line=found[0],
                       old=found[1], new=new, target=wanted), ""


def propose(planner, finding) -> bool:
    ctx = planner.ctx
    text = (ctx.root / finding.file).read_text(encoding="utf-8")
    if finding.family != "ECDH":
        return False
    action, reason = _plan_curves(planner, finding)
    if action and block(text, finding.line):
        planner.dispose(finding, "auto", action=action, fallback=True)
    elif action and ctx.mode == "pq-only":
        planner.dispose(finding, "auto", "Unused once no classical curve is left", action)
    elif action:
        planner.dispose(finding, "residual", "ECDHE ciphers are the TLS 1.2 fallback; remove them in pq-only mode")
    elif reason:
        planner.dispose(finding, "manual", reason)
    return bool(action or reason)


def allowed(ctx, action) -> bool:
    return bool(OPEN.match(action["old"][0])) and action["new"] == rewrite(ctx, action["old"])


def apply(root: Path, action: dict) -> set[str]:
    if not replace_block(root / action["file"], action["old"], action["new"], action["line"]):
        raise ValueError(f"{action['file']}: expected lines not found")
    return {action["file"]}


def jobs(ctx, plan, actions, phase):
    return [functools.partial(server, ctx.root, a["file"], [NAMES[c] for c in _curves(a["old"])], a["target"], ctx.mode, a in actions)
            for a in plan["actions"] if a["system"] == "nats"]


@contextmanager
def serve(root: Path, config: str):
    """Run nats-server with the pipeline's config on a loopback port, behind a relay that TLS clients can use directly.

    NATS sends one plain text line before TLS starts, which the OpenSSL client does not expect. The relay drops it.
    """
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryFile("w+") as log:
        proc = subprocess.Popen([binary(), "-c", str(root / config), "-a", "127.0.0.1", "-p", str(port)], cwd=root,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log, text=True)
        relay = socket.create_server(("127.0.0.1", 0))
        try:
            for _ in range(200):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                if proc.poll() is not None:
                    log.seek(0)
                    raise OSError(f"nats-server did not start: {log.read()[-300:].strip()}")
                time.sleep(0.05)
            threading.Thread(target=_relay, args=(relay, port), daemon=True).start()
            yield relay.getsockname()[1]
        finally:
            relay.close()
            proc.terminate()
            proc.wait(10)


def _relay(listener: socket.socket, port: int) -> None:
    def pump(source, sink):
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    while True:
        try:
            client, _ = listener.accept()
        except OSError:   # closed
            return
        upstream = socket.create_connection(("127.0.0.1", port), 10)
        while upstream.recv(1) not in {b"\n", b""}:
            pass
        for pair in ((client, upstream), (upstream, client)):
            threading.Thread(target=pump, args=pair, daemon=True).start()


def server(root: Path, config: str, legacy: list[str], wanted: str, mode: str, changed: bool) -> list[dict]:
    def check(name, ok, detail):
        return {"check": f"{config}: {name}", "ok": bool(ok), "detail": detail}

    with serve(root, config) as port:
        old = {g: handshake(port, "-groups", g) for g in legacy}
        if not changed:
            return [check(f"{g} client connects", r["ok"], r) for g, r in old.items()]
        pq, both = handshake(port, "-groups", wanted), handshake(port, "-groups", f"{legacy[0]}:{wanted}")
    keep = mode == "hybrid"
    return [check("PQ client negotiates the planned group", pq["ok"] and pq["group"] == wanted, pq),
            check("client that offers classical first still gets PQ", both["group"] == wanted, both),
            *(check(f"{g} client " + ("still connects" if keep else "is refused"), r["ok"] == keep, r) for g, r in old.items())]
