"""Evidence that does not come from reading code: declared dependencies, and what servers really offer.

It is compared with the scan to show where the scan may have missed something. It never adds findings to migrate.
"""
from __future__ import annotations

import functools
import json
import os
import re
import socket
import struct
import xml.etree.ElementTree as ElementTree
from importlib import resources
from pathlib import Path

import yaml

from . import discover, target
from .model import Finding
from .tls import handshake

SOURCE_OF = {"python": {".py"}, "npm": {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}, "go": {".go"}, "maven": {".java", ".kt", ".scala"},
             "cargo": {".rs"}, "gem": {".rb"}}


@functools.lru_cache(maxsize=1)
def _packages() -> dict:
    return yaml.safe_load(resources.files("pqcmig").joinpath("data/crypto_packages.yaml").read_text(encoding="utf-8"))


# --- Dependencies ---------------------------------------------------------------------------


def _requirements(text):
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"\s*([A-Za-z][\w.-]*)(?:\[[^\]]*\])?\s*(?:[=~<>!]=?=?\s*([\w.]+))?", line.split("#")[0]):
            yield n, m[1], m[2] or ""


def _pyproject(text):
    """Strings in `dependencies = [...]` lists and keys of `[tool.poetry.dependencies]`."""
    inside = poetry = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("["):
            poetry = "dependencies" in line
            inside = "optional-dependencies" in line or line.strip() == "[dependency-groups]"
            continue
        opens = re.match(r"\s*(?:dependencies|[\w-]+)\s*=\s*\[", line) and (inside or line.startswith("dependencies"))
        if opens or not inside and re.match(r"""\s+["']""", line):
            for name, version in re.findall(r"""["']([A-Za-z][\w.-]*)(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([\w.]+))?""", line):
                yield n, name, version
        elif poetry and (m := re.match(r"""([A-Za-z][\w.-]*)\s*=\s*(?:\{.*?version\s*=\s*)?["']?[\^~>=<]*([\w.]*)""", line)):
            yield n, m[1], m[2]


def _lock(text):
    """poetry.lock, uv.lock and Cargo.lock."""
    name = None
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r'name = "([^"]+)"', line):
            name = (n, m[1])
        elif name and (m := re.match(r'version = "([^"]+)"', line)):
            yield (*name, m[1])
            name = None


def _package_json(text):
    data, lines = json.loads(text), text.splitlines()
    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, version in (data.get(group) or {}).items():
            yield next((n for n, x in enumerate(lines, 1) if f'"{name}"' in x), 1), name, str(version).lstrip("^~>=")


def _package_lock(text):
    lines = {m[1]: n for n, x in enumerate(text.splitlines(), 1) if (m := re.match(r'\s*"([^"]+)": \{', x))}
    for path, info in (json.loads(text).get("packages") or {}).items():
        if "node_modules/" in path:
            yield lines.get(path, 1), path.rpartition("node_modules/")[2], info.get("version", "")


def _go_mod(text):
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"\s*(?:require\s+)?([\w.-]+\.[a-z]+/\S+)\s+(v\S+)", line):
            yield n, re.sub(r"/v\d+$", "", m[1]), m[2]


def _pom(text):
    lines = text.splitlines()
    if "<!DOCTYPE" in text or "<!ENTITY" in text:   # no entity expansion from untrusted files
        return
    root = ElementTree.fromstring(text)
    for dep in (e for e in root.iter() if e.tag.endswith("}dependency") or e.tag == "dependency"):
        parts = {c.tag.rpartition("}")[2]: (c.text or "").strip() for c in dep}
        artifact = parts.get("artifactId", "")
        yield next((n for n, x in enumerate(lines, 1) if f">{artifact}<" in x), 1), f"{parts.get('groupId')}:{artifact}", parts.get("version", "")


def _gradle(text):
    for n, line in enumerate(text.splitlines(), 1):
        for group, artifact, version in re.findall(r"""["']([\w.-]+):([\w.-]+):([\w.-]+)["']""", line):
            yield n, f"{group}:{artifact}", version


def _gemfile(text):
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"""\s*gem\s+["']([\w-]+)["'](?:\s*,\s*["'][~>= ]*([\w.]+))?|^ {4}([\w-]+) \(([\w.]+)\)""", line):
            yield n, m[1] or m[3], m[2] or m[4] or ""


def _cargo(text):
    table = ""
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("["):
            table = line
        elif "dependencies" in table and (m := re.match(r"""([\w-]+)\s*=\s*(?:\{.*?version\s*=\s*)?"?([\w.]*)""", line)):
            yield n, m[1], m[2]


MANIFESTS = [("requirements*.txt", "python", _requirements), ("pyproject.toml", "python", _pyproject), ("poetry.lock", "python", _lock),
             ("uv.lock", "python", _lock), ("package.json", "npm", _package_json), ("package-lock.json", "npm", _package_lock),
             ("go.mod", "go", _go_mod), ("pom.xml", "maven", _pom), ("build.gradle*", "maven", _gradle), ("Gemfile*", "gem", _gemfile),
             ("Cargo.toml", "cargo", _cargo), ("Cargo.lock", "cargo", _lock)]


def _files(root: Path):
    for folder, names, files in os.walk(root):
        names[:] = sorted(set(names) - discover.SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder) / name
            if not path.is_symlink() and path.stat().st_size <= 20 * discover.MAX_BYTES:
                yield path


def dependencies(root: Path) -> tuple[list[dict], list[str]]:
    """Cryptographic libraries the project declares, and manifests that could not be read."""
    root, found, unread = Path(root), [], []
    for path in _files(root):
        for pattern, ecosystem, reader in MANIFESTS:
            if not path.match(pattern):
                continue
            rel = path.relative_to(root).as_posix()
            try:
                entries = list(reader(path.read_text(encoding="utf-8", errors="replace")))
            except (ValueError, ElementTree.ParseError, AttributeError) as error:
                unread.append(f"{rel}: {type(error).__name__}")
                continue
            for line, name, version in entries:
                key = name.lower().replace("_", "-") if ecosystem == "python" else name
                if use := _packages()[ecosystem].get(key):
                    found.append({"file": rel, "line": line, "ecosystem": ecosystem, "package": name, "version": version, "used_for": use})
    return found, unread


# --- What servers offer ---------------------------------------------------------------------

SSH_KINDS = ("kex", "signature", "cipher", "cipher", "mac", "mac")
SSH_LISTS = ("kex", "host_key", "cipher_in", "cipher_out", "mac_in", "mac_out")


def _exactly(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise OSError("connection closed early")
        data += part
    return data


def observe_ssh(host: str, port: int = 22, timeout: float = 10) -> dict:
    """Read an SSH server's version and algorithm lists. They are sent before any login; nothing else is attempted."""
    with socket.create_connection((host, port), timeout) as sock:
        sock.sendall(b"SSH-2.0-pqcmig\r\n")
        for _ in range(20):   # a server may send other lines first
            line = b""
            while not line.endswith(b"\n") and len(line) < 1024:
                line += _exactly(sock, 1)
            if line.startswith(b"SSH-"):
                break
        else:
            raise OSError("no SSH banner")
        size = struct.unpack(">I", _exactly(sock, 4))[0]
        if not 20 < size < 100_000:
            raise OSError("not an SSH key exchange message")
        packet = _exactly(sock, size)
    if packet[1] != 20:
        raise OSError("expected SSH_MSG_KEXINIT")
    lists, at = {}, 18   # padding length, message type and a 16 byte cookie
    for name in SSH_LISTS:
        length = struct.unpack(">I", packet[at:at + 4])[0]
        lists[name] = packet[at + 4:at + 4 + length].decode("ascii", "replace").split(",")
        at += 4 + length
    banner = line.decode("ascii", "replace").strip()
    version = re.search(r"OpenSSH_(\d+\.\d+)", banner)
    families = {hit[0] for name, kind in zip(SSH_LISTS, SSH_KINDS) for hit in discover._match_vocab(kind, ",".join(lists[name]))}
    return {"kind": "ssh", "address": f"{host}:{port}", "banner": banner, "versions": {"openssh": version[1]} if version else {},
            "algorithms": lists, "families": sorted(families)}


SIGNATURE_FAMILY = (("RSA", "rsa"), ("ECDSA", "ecdsa"), ("EDDSA", "ed25519|ed448"), ("ML-DSA", "mldsa"))


def observe_tls(host: str, port: int = 443) -> dict:
    """Connect as an up-to-date client, then as one that only speaks old TLS. The certificate is not verified."""
    name = ["-servername", host] if not re.fullmatch(r"[\d.]+|.*:.*", host) else []
    modern = handshake(port, *name, "-groups", "X25519MLKEM768:X25519:secp256r1:secp384r1", host=host)
    if not modern["ok"]:
        raise OSError(f"no TLS session with {host}:{port}")
    old = handshake(port, *name, "-tls1_1", "-cipher", "ALL:@SECLEVEL=0", host=host)
    group = modern["group"] or ""
    families = {"HYBRID-KEM" if "MLKEM" in group.upper() else "DH" if group.upper().startswith(("FFDHE", "DH")) else "ECDH"} if group else set()
    families |= {family for family, pattern in SIGNATURE_FAMILY if re.search(pattern, modern["signature"] or "", re.I)}
    families |= {"TLS-LEGACY"} if old["ok"] else set()
    return {"kind": "tls", "address": f"{host}:{port}", "versions": {}, "group": group, "signature": modern["signature"],
            "protocol": modern["protocol"], "accepts_tls_1_1": old["ok"], "families": sorted(families)}


def address(text: str, default: int) -> tuple[str, int]:
    match = re.fullmatch(r"\[?([^\[\]\s/@]+?)\]?(?::(\d{1,5}))?", text) if text.count(":") < 2 or text.startswith("[") else None
    if not match or match[1].startswith("-") or not 0 < int(match[2] or default) < 65536:
        raise ValueError(f"not a host or host:port: {text!r}")
    return match[1], int(match[2] or default)


# --- Comparison -----------------------------------------------------------------------------

SETTINGS = {"ssh": {"openssh"}, "tls": {"nginx", "haproxy", "envoy", "kafka", "nats", "pki"}}


def gaps(root: Path, findings: list[Finding], packages: list[dict], observed: list[dict], versions: dict[str, str]) -> list[dict]:
    """Places where the other evidence and the scan disagree. Each is a question for a person, not a finding."""
    out, root = [], Path(root)
    with_findings = {f.file for f in findings}
    suffixes = {Path(f).suffix for f in with_findings}
    for p in {(p["ecosystem"], p["package"]): p for p in packages}.values():
        if not suffixes & SOURCE_OF[p["ecosystem"]]:
            out.append({"kind": "dependency without findings", "where": f"{p['file']}:{p['line']}",
                        "detail": f"{p['package']} ({p['used_for']}) is declared, but no {p['ecosystem']} source has a finding"})
    patterns = {s: re.compile(rf"(?m)^\s*(?:import|from|use|const|let|var)?\b.*?(?:^|[\s\"'(]){'(?:' + '|'.join(p) + ')'}(?:[\s\"';.:)]|$)")
                for s, p in _packages()["imports"].items()}
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix in patterns and rel not in with_findings:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            hit = next((n for n, x in enumerate(lines, 1) if re.match(r"\s*(?:import|from|use|(?:const|let|var)\b.*require|[\w.]*\s*\")", x)
                        and patterns[path.suffix].search(x)), None)
            if hit:
                out.append({"kind": "import without findings", "where": f"{rel}:{hit}", "detail": lines[hit - 1].strip()[:120]})
    for seen in observed:
        known = {f.family for f in findings if f.component in SETTINGS[seen["kind"]]}
        if missing := sorted(set(seen["families"]) - known):
            out.append({"kind": "offered but not in any config", "where": seen["address"],
                        "detail": f"{', '.join(missing)}: a default of the server, or a config the scan did not see"})
        for product, version in seen["versions"].items():
            declared = versions.get(product)
            if declared and target.parse(declared)[:2] != target.parse(version)[:2]:
                out.append({"kind": "version differs", "where": seen["address"],
                            "detail": f"{product} {version} is running; pipeline.yaml declares {declared}"})
    return out
