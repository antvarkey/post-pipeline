"""Validation: check a pipeline by what it negotiates, not by what its config says."""
from __future__ import annotations

import functools
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import lab, openssl, sshlab

CLASSICAL_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
# Server and client key shares, FIPS 203: encapsulation key (client) and ciphertext (server), plus X25519.
KEY_SHARE = {"X25519MLKEM768": {"client": 1184 + 32, "server": 1088 + 32}, "MLKEM1024": {"client": 1568, "server": 1568}}


def handshake(port: int, *args) -> dict:
    out = openssl.run("s_client", "-connect", f"127.0.0.1:{port}", *args, check=False, timeout=20)
    text = out.stdout + out.stderr
    group = re.search(r"Negotiated TLS1.3 group: (\S+)", text) or re.search(r"Peer Temp Key: (?:ECDH, )?([\w-]+)", text)
    size = re.search(r"has read (\d+) bytes and written (\d+)", text)
    signature = re.search(r"Peer signature type: (\S+)", text)
    return {"ok": bool(signature) and out.returncode == 0,
            "group": group[1] if group and group[1] != "<NULL>" else None,
            "signature": signature[1] if signature else None,
            "verified": "Verify return code: 0 (ok)" in text,
            "read": int(size[1]) if size else 0, "written": int(size[2]) if size else 0}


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
        root_name = _root_of(root, leaf)
        probes["pq_cert"] = ["-groups", expect_group, "-sigalgs", pq_sig, "-CAfile", root / f"certs/{root_name}.pq.crt",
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


def _root_of(root: Path, name: str) -> str:
    specs = {c["name"]: c for c in lab.pki(root)}
    while specs[name].get("issuer"):
        name = specs[name]["issuer"]
    return name


def certificates(root: Path, names: list[str], signature: str) -> list[dict]:
    checks = []
    specs = {c["name"]: c for c in lab.pki(root)}
    for name in names:
        crt = root / f"certs/{name}.pq.crt"
        args, parent = ["verify", "-CAfile", root / f"certs/{_root_of(root, name)}.pq.crt"], specs[name].get("issuer")
        while parent and specs[parent].get("issuer"):
            args += ["-untrusted", root / f"certs/{parent}.pq.crt"]
            parent = specs[parent]["issuer"]
        proc = openssl.run(*args, crt, check=False)
        text = openssl.run("x509", "-in", crt, "-noout", "-text", check=False).stdout
        ok = proc.returncode == 0 and text.count(signature) >= 2   # public key and signature
        checks.append({"check": f"certs/{name}.pq.crt: chain verifies with {signature}", "ok": ok,
                       "detail": (proc.stdout + proc.stderr).strip()[-200:]})
    return checks


SSH_LISTS = {"HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "Ciphers"}
CLASSICAL_KEX = "curve25519-sha256"


def ssh_config(root: Path, file: str, mode: str, changed: set[str]) -> list[dict]:
    """Check each KexAlgorithms value against the OpenSSH build, then by logging in over a live connection."""
    known, checks = sshlab.client_kex(), []
    if not known:
        return [{"check": f"{file}: key exchange supported by OpenSSH", "ok": False, "detail": "ssh is not installed"}]
    for line in (root / file).read_text(encoding="utf-8").splitlines():
        words = line.split()
        if words[:1] == ["KexAlgorithms"]:
            algorithms = words[1].split(",")
            pq = [bool(re.search("mlkem|sntrup", a)) for a in algorithms]
            ok = set(algorithms) <= known and pq[0] and (mode == "hybrid" or all(pq))
            checks.append({"check": f"{file}: key exchange is PQ first and supported by OpenSSH", "ok": ok,
                           "detail": {"unsupported": sorted(set(algorithms) - known), "value": words[1]}})
            if ok:
                # A line that was PQ only before the migration must still refuse classical peers.
                classical = mode == "hybrid" if line.strip() in changed else not all(pq)
                checks += _ssh_live(file, algorithms, classical)
    return checks


def _ssh_live(file: str, algorithms: list[str], classical: bool) -> list[dict]:
    """Play the configured side against an up-to-date peer and a classical-only one."""
    if not sshlab.server_kind():
        return [{"check": f"{file}: live SSH session (skipped)", "ok": True, "detail": "no sshd and no asyncssh installed"}]
    is_server = "sshd_config" in file
    modern = [algorithms[0], CLASSICAL_KEX]

    def connect(peer):
        return sshlab.session(algorithms, peer) if is_server else sshlab.session(peer, algorithms)

    with ThreadPoolExecutor(2) as pool:
        new, old = pool.map(connect, (modern, [CLASSICAL_KEX]))
    accepted = old["ok"] and old["kex"] == CLASSICAL_KEX
    return [{"check": f"{file}: live session negotiates PQ key exchange", "ok": new["ok"] and new["kex"] == algorithms[0], "detail": new},
            {"check": f"{file}: classical-only peer " + ("still connects" if classical else "is refused"),
             "ok": accepted if classical else not old["ok"] and "no matching key exchange" in old["error"], "detail": old}]


def ssh_algorithms(root: Path, file: str, old: str, new: str) -> list[dict]:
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
        jobs = [("up-to-date client logs in", (), "user", lambda r: r["ok"])]
        jobs += [(f"client that only has {c} is refused", (f"Ciphers={c}",), "user",
                  lambda r: not r["ok"] and "no matching cipher" in r["error"]) for c in gone]
    elif name == "HostKeyAlgorithms":
        jobs = [("server proves itself with ML-DSA", (), "user", lambda r: r["ok"] and r["host_key"] == added)]
        jobs += [(f"client that only knows {a} still logs in", (f"HostKeyAlgorithms={a}",), "user",
                  lambda r, a=a: r["ok"] and r["host_key"] == a) for a in before]
    else:
        jobs = [("ML-DSA user key logs in", (), sshlab.user_key(added), lambda r: r["ok"])]
        jobs += [(f"{a} user key still logs in", (), sshlab.user_key(a), lambda r: r["ok"]) for a in before]
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(login, jobs))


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


def pipeline(root: Path, plan: dict, policy: dict, phase: int) -> list[dict]:
    """All checks that must hold once `phase` is complete (0 is the baseline)."""
    profile, mode = policy["profiles"][plan["profile"]], plan["mode"]
    actions = [a for a in plan["actions"] if a["phase"] <= phase]

    def original_groups(config):
        old = next((a["old"].split()[1].rstrip(";") for a in plan["actions"]
                    if a.get("file") == config and a["kind"] == "set_line" and "ssl_ecdh_curve" in a["old"]), "X25519")
        return [g for g in re.split("[:/]", old) if "MLKEM" not in g]

    jobs = [functools.partial(endpoint, root, e["config"], profile["expect_group"], profile["signature"], mode, phase,
                              original_groups(e["config"])) for e in lab.context(root).get("endpoints", [])]
    names = [a["name"] for a in actions if a["kind"] == "issue_cert"]
    if names:
        jobs.append(functools.partial(certificates, root, names, profile["signature"]))
    for file in sorted({a["file"] for a in actions if a["kind"] == "set_line" and "KexAlgorithms" in a["new"]}):
        changed = {a["new"].strip() for a in actions if a.get("file") == file and a["kind"] == "set_line"}
        jobs.append(functools.partial(ssh_config, root, file, mode, changed))
    for a in actions:
        if a["kind"] == "set_line" and a["file"].endswith("sshd_config") and a["new"].split()[0] in SSH_LISTS:
            jobs.append(functools.partial(ssh_algorithms, root, a["file"], a["old"], a["new"]))
    if (root / "signing.yaml").exists():
        jobs.append(functools.partial(signing, root, "signing.yaml"))

    def guarded(job):
        try:
            return job()
        except (lab.LabError, openssl.OpenSSLError, OSError, subprocess.TimeoutExpired) as error:
            return [{"check": f"{job.func.__name__} {job.args[1]}", "ok": False, "detail": str(error)}]

    with ThreadPoolExecutor(4) as pool:
        return [c for group in pool.map(guarded, jobs) for c in group]
