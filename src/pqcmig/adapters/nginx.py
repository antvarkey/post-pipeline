"""nginx: key exchange groups, protocol versions, TLS 1.2 ciphers and a second, post-quantum certificate."""
from __future__ import annotations

import functools
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import lab
from ..tls import CLASSICAL_SIGALGS, handshake
from .base import line_of, replace_value, set_line
from .pki import root_of

PRODUCTS = ("openssl", "nginx")
KINDS = {"set_line", "serve_cert"}


def _value(ctx, name: str) -> tuple[str, str] | None:
    """(new value, target) of a directive this adapter has a template for."""
    if name == "ssl_ecdh_curve":
        return ctx.profile["tls_groups"][ctx.mode], ctx.profile["expect_group"]
    if name == "ssl_protocols":
        return ctx.policy["tls_protocols"][ctx.mode], "TLS 1.2+" if ctx.mode == "hybrid" else "TLS 1.3"
    if name == "ssl_ciphers":   # TLS 1.2 has no PQ key exchange. Drop DHE and weak ciphers; ECDHE stays as the fallback.
        return ctx.policy["tls12_ciphers"], "ECDHE only"
    return None


def _set(planner, finding, number: int, line: str) -> str:
    value, goal = _value(planner.ctx, line.split()[0])
    return planner.add(f"set:{finding.file}:{number}", 1, "set_line", finding.score, "nginx", file=finding.file, line=number, old=line,
                       new=replace_value(line, value), target=goal)


def propose(planner, finding) -> bool:
    ctx, line = planner.ctx, line_of(planner.ctx.root, finding)
    name = line.split()[0]
    if _value(ctx, name) is None:
        return False
    if reason := ctx.lacking(_value(ctx, name)[1], PRODUCTS):
        planner.dispose(finding, "manual", reason)
    elif name != "ssl_ciphers":
        planner.dispose(finding, "auto", action=_set(planner, finding, finding.line, line), fallback=finding.primitive in {"kex", "signature"})
    elif ctx.mode == "pq-only":
        for number, text in enumerate((ctx.root / finding.file).read_text(encoding="utf-8").splitlines(), 1):
            if text.split()[:1] == ["ssl_protocols"]:
                planner.dispose(finding, "auto", "Unused once only TLS 1.3 is enabled", _set(planner, finding, number, text))
                return True
        raise ValueError(f"{finding.file}: no ssl_protocols line to restrict")
    elif finding.family == "ECDH":
        planner.dispose(finding, "residual", "ECDHE ciphers are the TLS 1.2 fallback; remove them in pq-only mode")
    else:
        planner.dispose(finding, "auto", action=_set(planner, finding, finding.line, line))
    return True


def allowed(ctx, action) -> bool:
    if action["kind"] == "serve_cert":
        return action["target"] == ctx.profile["signature"] and action["name"] in ctx.specs and action["mode"] == ctx.mode
    value = _value(ctx, action["old"].split()[0])
    return bool(value) and action["new"] == replace_value(action["old"], value[0])


def apply(root: Path, action: dict) -> set[str]:
    if action["kind"] == "set_line":
        return set_line(root, action)
    path, name, out = root / action["file"], action["name"], []
    for text in path.read_text(encoding="utf-8").split("\n"):
        is_cert = text.split()[:1] in (["ssl_certificate"], ["ssl_certificate_key"]) and f"/{name}." in text
        if not is_cert or action["mode"] == "hybrid":
            out.append(text)
        if is_cert:
            out.append(text.replace(f"/{name}.", f"/{name}.pq."))
    path.write_text("\n".join(out), encoding="utf-8", newline="\n")
    return {action["file"]}


def jobs(ctx, plan, actions, phase):
    def original_groups(config):
        old = next((a["old"].split()[1].rstrip(";") for a in plan["actions"]
                    if a.get("file") == config and a["kind"] == "set_line" and "ssl_ecdh_curve" in a["old"]), "X25519")
        return [g for g in re.split("[:/]", old) if "MLKEM" not in g]

    if not any(a["system"] in {"nginx", "pki"} for a in plan["actions"]):
        phase = 0   # nothing here changes, so it must keep working as before
    return [functools.partial(endpoint, ctx.root, e["config"], ctx.profile["expect_group"], ctx.profile["signature"], ctx.mode, phase,
                              original_groups(e["config"])) for e in lab.context(ctx.root).get("endpoints", [])]


def endpoint(root: Path, config: str, expect_group: str, signature: str, mode: str, phase: int,
             legacy_groups: list[str]) -> list[dict]:
    """Probe one endpoint. `phase` is the last completed phase and decides what must hold."""
    checks = []

    def check(name, ok, detail):
        checks.append({"check": f"{config}: {name}", "ok": bool(ok), "detail": detail})

    pq_sig = signature.lower().replace("-", "")
    conf = lab.directives(root / config)
    leaf = Path(conf["ssl_certificate"][0]).name.split(".")[0]
    classical = "secp384r1" if expect_group == "MLKEM1024" else "X25519"
    probes = {"pq": ["-groups", expect_group], "downgrade": ["-groups", f"{classical}:{expect_group}"]}
    # One client per group the original config accepted, so a dropped curve is noticed.
    legacy = {f"legacy {g}": ["-groups", g, "-sigalgs", CLASSICAL_SIGALGS] for g in legacy_groups}
    probes |= legacy
    if phase >= 4:
        probes["pq_cert"] = ["-groups", expect_group, "-sigalgs", pq_sig, "-CAfile", root / f"certs/{root_of(root, leaf)}.pq.crt",
                             "-verify_return_error", "-verify_hostname", "localhost"]

    def probe(args):
        # s_server handles one client at a time, so each probe gets its own server.
        with lab.serve(root, config) as port:
            return handshake(port, *args)

    with ThreadPoolExecutor(len(probes)) as pool:
        result = dict(zip(probes, pool.map(probe, probes.values())))
    if phase < 1:
        for name in legacy:
            check(f"{name} client connects", result[name]["ok"], result[name])
        return checks
    check("PQ client negotiates the planned group", result["pq"]["ok"] and result["pq"]["group"] == expect_group, result["pq"])
    check("client that offers classical first still gets PQ", result["downgrade"]["group"] == expect_group, result["downgrade"])
    for name in legacy:
        if mode == "hybrid":
            check(f"{name} client still connects", result[name]["ok"], result[name])
        else:
            check(f"{name} client is refused", not result[name]["ok"], result[name])
    if phase >= 4:
        cert = result["pq_cert"]
        check("PQ certificate chain verifies", cert["ok"] and cert["signature"] == pq_sig and cert["verified"], cert)
    return checks
