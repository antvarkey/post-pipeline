"""Lab environment: build pipelines with throwaway PKI and serve their TLS endpoints.

The endpoint server is an emulator. It reads the TLS directives from an nginx config and
starts `openssl s_server` with them, so handshakes are real OpenSSL handshakes but nginx
itself is not exercised.
"""
from __future__ import annotations

import re
import shutil
import socket
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

import yaml

from . import openssl

MARKER = ".pqc-lab"


class LabError(RuntimeError):
    pass


def require_lab(root: Path) -> Path:
    """Refuse to touch any directory that was not created by `lab build`."""
    root = Path(root).resolve()
    if not (root / MARKER).is_file():
        raise LabError(f"{root} is not a lab pipeline (no {MARKER} marker); migration is lab-only")
    return root


def load_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}


def context(root: Path) -> dict:
    return load_yaml(Path(root) / "pipeline.yaml") or {}


def pki(root: Path) -> list[dict]:
    return (load_yaml(Path(root) / "pki.yaml") or {}).get("certificates", [])


def key_args(alg: str) -> list[str]:
    if alg.startswith("RSA-"):
        return ["-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{alg[4:]}"]
    if alg.startswith("EC-"):
        return ["-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{alg[3:].replace('P', 'P-').replace('--', '-')}"]
    # OpenSSL's default ML-DSA key file holds the seed and the expanded key. Go refuses it (seen with nats-server 2.15.4), so write the seed.
    return ["-algorithm", alg, *(["-provparam", "ml-dsa.output_formats=seed-only"] if alg.startswith("ML-DSA") else [])]


def issue(certs: Path, spec: dict, alg: str, suffix: str = "") -> list[Path]:
    """Create a key and certificate. Returns every file written."""
    name, issuer = spec["name"] + suffix, spec.get("issuer")
    key, crt = certs / f"{name}.key", certs / f"{name}.crt"
    openssl.run("genpkey", *key_args(alg), "-out", key)
    ext = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" if spec.get("ca") else \
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=critical,digitalSignature\n"
    subject = f"/O=PQC lab/CN={'localhost' if name.startswith('server') else name}"
    with tempfile.TemporaryDirectory() as tmp:
        csr, extfile = Path(tmp) / "r.csr", Path(tmp) / "ext.cnf"
        extfile.write_text(ext)
        openssl.run("req", "-new", "-key", key, "-subj", subject, "-out", csr)
        signer = ["-CA", certs / f"{issuer}{suffix}.crt", "-CAkey", certs / f"{issuer}{suffix}.key"] if issuer \
            else ["-signkey", key]
        openssl.run("x509", "-req", "-in", csr, *signer, "-days", 90, "-extfile", extfile, "-out", crt)
    written = [key, crt]
    if not spec.get("ca"):
        # The chain file carries the leaf and its intermediates. The root is distributed separately.
        chain, by_name, parent = [crt.read_text()], {c["name"]: c for c in pki(certs.parent)}, issuer
        while parent and by_name[parent].get("issuer"):
            chain.append((certs / f"{parent}{suffix}.crt").read_text())
            parent = by_name[parent]["issuer"]
        full = certs / f"{name}.fullchain.crt"
        full.write_text("".join(chain))
        written.append(full)
    return written


def build(source: Path, dest: Path) -> Path:
    if dest.exists():
        raise LabError(f"{dest} already exists; choose a new directory")
    shutil.copytree(source, dest)
    certs = dest / "certs"
    certs.mkdir()
    for spec in pki(dest):
        issue(certs, spec, spec["alg"])
    (dest / MARKER).write_text("Created by pqcmig lab build. Throwaway keys; do not deploy.\n")
    return dest


# --- TLS endpoint emulator ------------------------------------------------------------


def directives(config: Path) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for line in config.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*(ssl_\w+)\s+([^;#]+);", line)
        if match:
            found.setdefault(match[1], []).append(match[2].strip())
    return found


def serve(root: Path, config: str):
    """Serve the endpoint described by an nginx config on a free loopback port."""
    conf = directives(Path(root) / config)
    chains, keys = conf.get("ssl_certificate", []), conf.get("ssl_certificate_key", [])
    if len(chains) != len(keys):
        raise LabError(f"{config}: certificates and keys do not match up")
    return tls_server(root, list(zip(chains, keys)), *(conf.get(k, [""])[0] for k in ("ssl_ecdh_curve", "ssl_ciphers")),
                      conf.get("ssl_protocols", ["TLSv1.2 TLSv1.3"])[0].split(), config)


@contextmanager
def tls_server(root: Path, pairs: list[tuple[str, str]], groups: str, ciphers: str, protocols: list[str], config: str):
    """Run `openssl s_server` with these settings and yield its port. `config` only names the source in errors."""
    if not 1 <= len(pairs) <= 2:
        raise LabError(f"{config}: expected one or two certificate and key pairs")
    with tempfile.TemporaryDirectory() as tmp:
        args = []
        for prefix, chain, key in zip(("", "d"), *zip(*pairs)):
            blocks = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\n?",
                                (root / chain).read_text())
            if not blocks:
                raise LabError(f"{chain}: no certificate found")
            leaf = Path(tmp) / f"{prefix}leaf.crt"
            leaf.write_text(blocks[0])
            args += [f"-{prefix}cert", leaf, f"-{prefix}key", root / key]
            if blocks[1:]:
                rest = Path(tmp) / f"{prefix}chain.crt"
                rest.write_text("".join(blocks[1:]))
                args += [f"-{prefix}cert_chain", rest]
        if groups:
            args += ["-groups", groups]
        if ciphers:
            args += ["-cipher", ciphers]
        args += [flag for name, flag in (("TLSv1", "-no_tls1"), ("TLSv1.1", "-no_tls1_1"),
                                         ("TLSv1.2", "-no_tls1_2"), ("TLSv1.3", "-no_tls1_3")) if name not in protocols]
        for _ in range(3):   # another process can take the free port before we bind it
            proc, port, output, reader = _start(args)
            if proc.poll() is None or not re.search("bind|in use", "".join(output)):
                break
        try:
            if proc.poll() is not None:
                raise LabError(f"{config}: endpoint did not start: {''.join(output)[-300:].strip()}")
            yield port
        finally:
            proc.kill()
            proc.wait()
            reader.join(2)
            proc.stdout.close()


def _start(args):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([openssl.binary(), "s_server", "-accept", f"127.0.0.1:{port}", "-www", *map(str, args)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", env=openssl.env())
    ready, output = threading.Event(), []

    def drain():
        for line in proc.stdout:
            output.append(line)
            if "ACCEPT" in line:
                ready.set()
        proc.wait()
        ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    if not ready.wait(15):
        proc.kill()
        proc.wait()
    return proc, port, output, reader
