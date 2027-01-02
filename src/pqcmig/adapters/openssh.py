"""OpenSSH: key exchange, broken ciphers, and accepting ML-DSA keys next to the classical ones."""
from __future__ import annotations

import functools
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import sshlab
from .base import line_of, replace_value, set_line

PRODUCTS = ("openssh",)
KINDS = {"set_line"}
SIGNATURE_LISTS = {"HostKeyAlgorithms", "PubkeyAcceptedAlgorithms"}
CLASSICAL_KEX = "curve25519-sha256"
PQ_KEX = re.compile("mlkem|sntrup")


def kex_list(ctx) -> str | None:
    """The profile's key exchanges that the target knows. An unknown name would stop sshd from starting."""
    if not ctx.profile["ssh_kex"]:
        return None
    usable = [a for a in ctx.profile["ssh_kex"][ctx.mode].split(",") if not ctx.lacking(a, PRODUCTS)]
    return ",".join(usable) if any(PQ_KEX.search(a) for a in usable) else None


def algorithm_list(ctx, line: str) -> str | None:
    """New value for an sshd algorithm list, where the installed OpenSSH can prove the result with a live login."""
    name, value = line.split()[0], line.split()[1]
    if value[0] in "+-^" or sshlab.server_kind() != "sshd":
        return None
    if name == "Ciphers":
        return ",".join(c for c in value.split(",") if not re.match("3des|arcfour", c)) or None
    # PQ only would lock everyone out of a server that has no ML-DSA key yet, so that step stays with a person.
    wanted = ctx.profile["ssh_signature"]
    if name in SIGNATURE_LISTS and ctx.mode == "hybrid" and wanted in sshlab.signatures() and not ctx.lacking(wanted, PRODUCTS) and \
            set(value.split(",")) <= sshlab.KEYS.keys() - {wanted}:
        return f"{wanted},{value}"
    return None


def _change(ctx, file: str, line: str) -> tuple[str, str] | None:
    """(new value, target) for a line, or None when a person has to do it."""
    name = line.split()[0]
    if name == "KexAlgorithms":
        value = kex_list(ctx)
        return (value, value.split(",")[0]) if value else None
    if Path(file).name == "sshd_config" and name in SIGNATURE_LISTS | {"Ciphers"}:
        value = algorithm_list(ctx, line)
        return (value, "no broken ciphers" if name == "Ciphers" else ctx.profile["ssh_signature"]) if value else None
    return None


def propose(planner, finding) -> bool:
    ctx, line = planner.ctx, line_of(planner.ctx.root, finding)
    name, change = line.split()[0], _change(ctx, finding.file, line)
    if change:
        keys = name in SIGNATURE_LISTS
        action = planner.add(f"set:{finding.file}:{finding.line}", 4 if keys else 1, "set_line", finding.score, "openssh",
                             file=finding.file, line=finding.line, old=line, new=replace_value(line, change[0]), target=change[1])
        planner.dispose(finding, "auto", "Used once an ML-DSA key exists; see the key file findings" if keys else "", action,
                        fallback=finding.primitive in {"kex", "signature"})
        return True
    wanted = None
    if name == "KexAlgorithms" and ctx.profile["ssh_kex"]:
        wanted = ctx.profile["ssh_kex"]["pq-only"].split(",")[-1]   # the one old versions have
    elif name in SIGNATURE_LISTS and ctx.mode == "hybrid":
        wanted = ctx.profile["ssh_signature"]
    if wanted and (reason := ctx.lacking(wanted, PRODUCTS)):
        planner.dispose(finding, "manual", reason)
        return True
    return False


def allowed(ctx, action) -> bool:
    change = _change(ctx, action["file"], action["old"])
    return bool(change) and action["new"] == replace_value(action["old"], change[0])


def apply(root: Path, action: dict) -> set[str]:
    return set_line(root, action)


def jobs(ctx, plan, actions, phase):
    mine, found = [a for a in actions if a["system"] == "openssh"], []
    for file in sorted({a["file"] for a in mine if "KexAlgorithms" in a["new"]}):
        found.append(functools.partial(key_exchange, ctx.root, file, ctx.mode, {a["new"].strip() for a in mine if a["file"] == file}))
    return found + [functools.partial(algorithms, ctx.root, a["file"], a["old"], a["new"]) for a in mine
                    if a["new"].split()[0] in SIGNATURE_LISTS | {"Ciphers"}]


def key_exchange(root: Path, file: str, mode: str, changed: set[str]) -> list[dict]:
    """Check each KexAlgorithms value against the OpenSSH build, then by logging in over a live connection."""
    known, checks = sshlab.client_kex(), []
    if not known:
        return [{"check": f"{file}: key exchange supported by OpenSSH", "ok": False, "detail": "ssh is not installed"}]
    for line in (root / file).read_text(encoding="utf-8").splitlines():
        words = line.split()
        if words[:1] == ["KexAlgorithms"]:
            names = words[1].split(",")
            pq = [bool(PQ_KEX.search(a)) for a in names]
            ok = set(names) <= known and pq[0] and (mode == "hybrid" or all(pq))
            checks.append({"check": f"{file}: key exchange is PQ first and supported by OpenSSH", "ok": ok,
                           "detail": {"unsupported": sorted(set(names) - known), "value": words[1]}})
            if ok:
                # A line that was PQ only before the migration must still refuse classical peers.
                classical = mode == "hybrid" if line.strip() in changed else not all(pq)
                checks += _live(file, names, classical)
    return checks


def _live(file: str, names: list[str], classical: bool) -> list[dict]:
    """Play the configured side against an up-to-date peer and a classical-only one."""
    if not sshlab.server_kind():
        return [{"check": f"{file}: live SSH session (skipped)", "ok": True, "detail": "no sshd and no asyncssh installed"}]
    is_server = "sshd_config" in file
    modern = [names[0], CLASSICAL_KEX]

    def connect(peer):
        return sshlab.session(names, peer) if is_server else sshlab.session(peer, names)

    with ThreadPoolExecutor(2) as pool:
        new, old = pool.map(connect, (modern, [CLASSICAL_KEX]))
    accepted = old["ok"] and old["kex"] == CLASSICAL_KEX
    return [{"check": f"{file}: live session negotiates PQ key exchange", "ok": new["ok"] and new["kex"] == names[0], "detail": new},
            {"check": f"{file}: classical-only peer " + ("still connects" if classical else "is refused"),
             "ok": accepted if classical else not old["ok"] and "no matching key exchange" in old["error"], "detail": old}]


def algorithms(root: Path, file: str, old: str, new: str) -> list[dict]:
    """Log in to a real sshd that uses the new line, as an up-to-date peer and as the ones the old line allowed."""
    name, value = new.split()[:2]
    before, added = old.split()[1].split(","), value.split(",")[0]
    if new not in (root / file).read_text(encoding="utf-8").splitlines():
        return [{"check": f"{file}: {name} is set as planned", "ok": False, "detail": new}]
    kex = [CLASSICAL_KEX]

    def login(job):
        label, options, user, expected = job
        got = sshlab.session(kex, kex, (new.strip(),), options, user)
        return {"check": f"{file}: {name}: {label}", "ok": bool(expected(got)), "detail": got}

    if name == "Ciphers":
        gone = [c for c in before if c not in value.split(",")]
        logins = [("up-to-date client logs in", (), "user", lambda r: r["ok"])]
        logins += [(f"client that only has {c} is refused", (f"Ciphers={c}",), "user",
                    lambda r: not r["ok"] and "no matching cipher" in r["error"]) for c in gone]
    elif name == "HostKeyAlgorithms":
        logins = [("server proves itself with ML-DSA", (), "user", lambda r: r["ok"] and r["host_key"] == added)]
        logins += [(f"client that only knows {a} still logs in", (f"HostKeyAlgorithms={a}",), "user",
                    lambda r, a=a: r["ok"] and r["host_key"] == a) for a in before]
    else:
        logins = [("ML-DSA user key logs in", (), sshlab.user_key(added), lambda r: r["ok"])]
        logins += [(f"{a} user key still logs in", (), sshlab.user_key(a), lambda r: r["ok"]) for a in before]
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(login, logins))
