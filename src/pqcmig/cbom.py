"""CycloneDX 1.6 cryptographic bill of materials."""
from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timezone

from . import __version__
from .model import Finding

PRIMITIVE = {"signature": "signature", "pke": "pke", "hash": "hash", "cipher": "block-cipher"}
KEX = {"ECDH": "key-agree", "DH": "key-agree", "RSA": "pke", "ML-KEM": "kem", "HYBRID-KEM": "combiner"}


def build(findings: list[Finding], uncovered: list[str] = ()) -> dict:
    """`uncovered` is recorded in the file, so nobody reads a partial inventory as a complete one."""
    groups = defaultdict(list)
    for finding in findings:
        groups[finding.family, finding.primitive].append(finding)
    components = []
    for (family, primitive), items in sorted(groups.items()):
        if primitive == "protocol":
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "<=1.1"}}
        else:
            kind = KEX.get(family, "unknown") if primitive == "kex" else PRIMITIVE[primitive]
            if family == "RC4":
                kind = "stream-cipher"
            crypto = {"assetType": "algorithm", "algorithmProperties": {"primitive": kind}}
            if items[0].needs_migration and primitive not in {"hash", "cipher"}:
                crypto["algorithmProperties"]["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/{family.lower()}/{primitive}", "name": family,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [{
                "bom-ref": f"finding/{f.id}", "location": f"{f.pipeline}/{f.file}", "line": f.line,
                "additionalContext": f"{f.detector}: {f.params}"} for f in items]},
        })
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "pqcmig", "version": __version__}]}},
        "components": components,
        "compositions": [{"aggregate": "incomplete" if uncovered else "unknown", "assemblies": [c["bom-ref"] for c in components]}],
        "properties": [{"name": "pqcmig:uncovered", "value": item} for item in uncovered],
    }
