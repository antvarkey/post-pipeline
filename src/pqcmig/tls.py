"""One TLS handshake with the OpenSSL client, and what it negotiated."""
from __future__ import annotations

import re

from . import openssl

CLASSICAL_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
# Server and client key shares, FIPS 203: encapsulation key (client) and ciphertext (server), plus X25519.
KEY_SHARE = {"X25519MLKEM768": {"client": 1184 + 32, "server": 1088 + 32}, "MLKEM1024": {"client": 1568, "server": 1568}}


def handshake(port: int, *args, host: str = "127.0.0.1") -> dict:
    host = f"[{host}]" if ":" in host else host
    out = openssl.run("s_client", "-connect", f"{host}:{port}", *args, check=False, timeout=20)
    text = out.stdout + out.stderr
    group = re.search(r"Negotiated TLS1.3 group: (\S+)", text) or re.search(r"Peer Temp Key: (?:ECDH, )?([\w-]+)", text)
    size = re.search(r"has read (\d+) bytes and written (\d+)", text)
    signature = re.search(r"Peer signature type: (\S+)", text)
    protocol = re.search(r"^New, (\S+), Cipher is (\S+)", text, re.M)
    return {"ok": bool(signature) and out.returncode == 0,
            "group": group[1] if group and group[1] != "<NULL>" else None,
            "signature": signature[1] if signature else None,
            "protocol": protocol[1].rstrip(",") if protocol else None, "cipher": protocol[2] if protocol else None,
            "verified": "Verify return code: 0 (ok)" in text,
            "read": int(size[1]) if size else 0, "written": int(size[2]) if size else 0}
