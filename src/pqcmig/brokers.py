"""NATS and Kafka: read and rewrite their TLS settings, and serve them for live checks.

The real broker is used when it is available (`nats-server` on PATH or in PQCMIG_NATS, a Kafka folder in PQCMIG_KAFKA).
Otherwise `openssl s_server` stands in, set up to choose key exchange the way that broker does.
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import lab

OPENSSL_GROUPS = {"CurveP256": "secp256r1", "CurveP384": "secp384r1", "CurveP521": "secp521r1", "x25519": "X25519", "x448": "X448"}
# What each broker offers when its config does not say: nats-server 2.15.4 and Java 27.
DEFAULT_GROUPS = {"nats": ["X25519MLKEM768", "X25519", "CurveP256", "CurveP384"], "kafka": ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"]}

CURVES = re.compile(r"(\s*curve_preferences\s*[:=]?\s*)\[([^\]]*)\](\s*,?\s*)")
PROPERTY = re.compile(r"(\s*(ssl\.enabled\.protocols|ssl\.cipher\.suites)\s*[=:]\s*)(.*?)(\s*)")
JAVA_GROUPS = re.compile(r"(-Djdk\.tls\.namedGroups=)([\w,.-]+)")
CERT = re.compile(r"\s*(cert_file|key_file)\s*[:=]?\s*[\"']?([^\"'\s,#]+)[\"']?\s*,?\s*")


def setting(text: str) -> str | None:
    """Which policy value belongs in this setting, or None if there is no template for it."""
    if CURVES.fullmatch(text):
        return "curve_preferences"
    if match := PROPERTY.fullmatch(text):
        return None if text.endswith("\\") else match[2]   # a trailing backslash continues on the next line
    return "jdk.tls.namedGroups" if JAVA_GROUPS.search(text) else None


def rewrite(text: str, value: str) -> str:
    """Replace the value of a setting that `setting` recognised. Comma-separated, as in the policy."""
    if match := CURVES.fullmatch(text):
        return match[1] + "[" + ", ".join(f'"{g}"' for g in value.split(",")) + "]" + match[3]
    if match := PROPERTY.fullmatch(text):
        return match[1] + value + match[4]
    return JAVA_GROUPS.sub(lambda m: m[1] + value, text)


def block(lines: list[str], number: int) -> tuple[int, str]:
    """The setting that holds line `number`, as (first line, text). A NATS list can span several lines."""
    for first in range(number, max(0, number - 20), -1):
        if re.match(r"\s*curve_preferences\b", lines[first - 1]):
            for last in range(first, min(len(lines), first + 20) + 1):
                if "]" in lines[last - 1]:
                    return (first, "\n".join(lines[first - 1:last])) if last >= number else (number, lines[number - 1])
    return number, lines[number - 1]


def original_groups(text: str) -> list[str]:
    """OpenSSL names of the classical groups a setting lists."""
    match = CURVES.fullmatch(text)
    names = re.findall(r"[\w.-]+", match[2]) if match else JAVA_GROUPS.search(text)[2].split(",")
    return [OPENSSL_GROUPS.get(n, n) for n in names if "MLKEM" not in n]


def serve_certificate(text: str, name: str, mode: str) -> str:
    """Make a NATS config present the PQ certificate, next to the classical one in hybrid mode."""
    lines = text.split("\n")
    found = {m[1]: (i, m[2]) for i, line in enumerate(lines) if (m := CERT.fullmatch(line)) and f"/{name}." in m[2]}
    if set(found) != {"cert_file", "key_file"}:
        raise ValueError(f"expected one cert_file and one key_file line for {name}")
    new = {key: path.replace(f"/{name}.", f"/{name}.pq.") for key, (_, path) in found.items()}
    if mode == "pq-only":
        for key, (i, path) in found.items():
            lines[i] = lines[i].replace(path, new[key])
        return "\n".join(lines)
    first, last = sorted(i for i, _ in found.values())
    indent = re.match(r"\s*", lines[first])[0]
    pairs = [{key: path for key, (_, path) in found.items()}, new]
    lines[first] = "\n".join([f"{indent}certs: [", *(f'{indent}  {{cert_file: "{p["cert_file"]}", key_file: "{p["key_file"]}"}}' for p in pairs), f"{indent}]"])
    del lines[last]
    return "\n".join(lines)


def _properties(path: Path) -> dict[str, str]:
    lines = (line.strip() for line in path.read_text(encoding="utf-8").splitlines())
    return dict(re.split(r"\s*[=:]\s*", line, maxsplit=1) for line in lines if re.match(r"[^#!].*[=:]", line))


def java_options(root: Path, endpoint: dict) -> str:
    file = endpoint.get("java_options")
    match = re.search(r"(?m)^\s*(?:export\s+)?KAFKA_OPTS=(\"[^\"]*\"|'[^']*'|\S*)", (root / file).read_text(encoding="utf-8")) if file else None
    return match[1].strip("\"'") if match else ""


def certificate(root: Path, endpoint: dict) -> str:
    """Name of the certificate a broker presents."""
    if endpoint["server"] == "kafka":
        return endpoint["certificate"]
    return Path(re.search(r"cert_file\s*[:=]?\s*[\"']?([^\"'\s,]+)", (root / endpoint["config"]).read_text(encoding="utf-8"))[1]).name.split(".")[0]


# --- Serving --------------------------------------------------------------------------


def real(server: str) -> str | None:
    """The real broker to use, if there is one."""
    if server == "nats":
        return os.environ.get("PQCMIG_NATS") or shutil.which("nats-server")
    return os.environ.get("PQCMIG_KAFKA")


@contextmanager
def serve(root: Path, endpoint: dict):
    """Serve a broker endpoint and yield its port. The real brokers take many clients; the stand-in takes one at a time."""
    binary = real(endpoint["server"])
    start = {"nats": _nats, "kafka": _kafka}[endpoint["server"]] if binary else _stand_in
    with tempfile.TemporaryDirectory() as tmp, start(Path(root), endpoint, Path(tmp), binary) as port:
        yield port


def _stand_in(root: Path, endpoint: dict, tmp: Path, _):
    text = (root / endpoint["config"]).read_text(encoding="utf-8")
    if endpoint["server"] == "nats":
        text = re.sub(r"(?m)(^|\s)#.*$", "", text)
        curves, suites = (re.search(rf"{key}\s*[:=]?\s*\[([^\]]*)\]", text) for key in ("curve_preferences", "cipher_suites"))
        groups = re.findall(r"[\w.-]+", curves[1]) if curves else DEFAULT_GROUPS["nats"]
        ciphers, protocols, tls13 = re.findall(r"\w+", suites[1]) if suites else [], ["TLSv1.2", "TLSv1.3"], True
        pairs = list(zip(*(re.findall(rf"{key}\s*[:=]?\s*[\"']?([^\"'\s,}}]+)", text) for key in ("cert_file", "key_file"))))
        # Go picks a PQ group whenever both sides have one, whatever the order. "/" makes OpenSSL do the same.
        pq = [g for g in groups if "MLKEM" in g]
        spec = "/".join(":".join(OPENSSL_GROUPS.get(g, g) for g in part) for part in (pq, [g for g in groups if g not in pq]) if part)
    else:
        config, options = _properties(root / endpoint["config"]), java_options(root, endpoint)
        match, name = JAVA_GROUPS.search(options), endpoint["certificate"]
        spec = ":".join(OPENSSL_GROUPS.get(g, g) for g in (match[2].split(",") if match else DEFAULT_GROUPS["kafka"]))   # the client's order decides
        suites = [s for s in config.get("ssl.cipher.suites", "").split(",") if s]
        ciphers = [s for s in suites if "_WITH_" in s]
        # A list without TLS 1.3 names turns TLS 1.3 off, whatever the protocol setting says. Java itself refuses TLS 1.0 and 1.1.
        tls13 = not suites or len(ciphers) < len(suites)
        protocols = [p for p in config.get("ssl.enabled.protocols", "TLSv1.2,TLSv1.3").split(",") if p in ("TLSv1.2", "TLSv1.3")]
        pairs = [(f"certs/{name}.crt", f"certs/{name}.key")]
    protocols = [p for p in protocols if tls13 or p != "TLSv1.3"]
    return lab.tls_server(root, pairs, spec, ":".join(ciphers), protocols, endpoint["config"])


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def running(command: list, port: int, log: Path, cwd: Path | None = None, env: dict | None = None):
    """Run a server until the block ends. Raises if it stops or never listens."""
    with log.open("w") as out:
        proc = subprocess.Popen([str(c) for c in command], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, cwd=cwd,
                                env={**os.environ, **(env or {})})
    try:
        deadline = time.monotonic() + 60
        while True:
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            if proc.poll() is not None or time.monotonic() > deadline:
                raise lab.LabError(f"{Path(command[0]).name} did not start: {log.read_text(errors='replace')[-500:].strip()}")
            time.sleep(0.05)
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def _nats(root: Path, endpoint: dict, tmp: Path, binary: str):
    port, depth = free_port(), 0
    lines = [f"listen: 127.0.0.1:{port}"]
    for line in (root / endpoint["config"]).read_text(encoding="utf-8").splitlines():
        if depth == 0 and re.match(r"\s*(port|host|net|listen)\b", line):
            continue
        # By default NATS sends a line of text before TLS starts, which a plain TLS client cannot handle.
        lines.append(re.sub(r"^(\s*tls\s*[:=]?\s*\{)", r"\1 handshake_first: true" + "\n", line) if depth == 0 else line)
        depth += line.count("{") - line.count("}")
    (tmp / "nats.conf").write_text("\n".join(lines) + "\n")
    return running([binary, "-c", tmp / "nats.conf"], port, tmp / "log", cwd=root)


def _kafka(root: Path, endpoint: dict, tmp: Path, home: str):
    port, controller, name, home = free_port(), free_port(), endpoint["certificate"], Path(home).resolve()
    (tmp / "keystore.pem").write_bytes((root / f"certs/{name}.key").read_bytes() + (root / f"certs/{name}.crt").read_bytes())
    # Keep only the TLS settings: the rest of a production config would not start on one loopback machine.
    config = {k: v for k, v in _properties(root / endpoint["config"]).items() if k in ("ssl.enabled.protocols", "ssl.cipher.suites")} | {
        "process.roles": "broker,controller", "node.id": "1", "controller.quorum.bootstrap.servers": f"127.0.0.1:{controller}",
        "listeners": f"SSL://127.0.0.1:{port},CONTROLLER://127.0.0.1:{controller}", "controller.listener.names": "CONTROLLER",
        "inter.broker.listener.name": "SSL", "listener.security.protocol.map": "CONTROLLER:PLAINTEXT,SSL:SSL",
        "ssl.keystore.type": "PEM", "ssl.keystore.location": tmp / "keystore.pem", "ssl.truststore.type": "PEM",
        "ssl.truststore.location": root / f"certs/{name}.crt", "ssl.endpoint.identification.algorithm": "",
        "log.dirs": tmp / "data", "offsets.topic.replication.factor": "1"}
    (tmp / "server.properties").write_text("".join(f"{k}={v}\n" for k, v in config.items()))
    env = {"LOG_DIR": str(tmp / "logs"), "KAFKA_HEAP_OPTS": "-Xmx512m"}
    tool = home / "bin/kafka-storage.sh"
    cluster = base64.urlsafe_b64encode(b"pqcmig" + os.urandom(10)).decode().rstrip("=")
    subprocess.run([tool, "format", "--standalone", "-t", cluster, "-c", tmp / "server.properties"], capture_output=True, check=True, env={**os.environ, **env})
    return running([home / "bin/kafka-server-start.sh", tmp / "server.properties"], port, tmp / "log", env=env | {"KAFKA_OPTS": java_options(root, endpoint)})
