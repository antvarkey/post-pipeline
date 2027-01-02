"""Shared data types."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

# Broken by a quantum computer (Shor). Everything else in WEAK is broken classically.
QUANTUM_VULNERABLE = {"RSA", "DH", "ECDH", "ECDSA", "EDDSA", "DSA"}
WEAK = {"SHA1", "MD5", "3DES", "RC4", "TLS-LEGACY"}
# What a line does. Only the first two are work: a name table or a comparison has nothing to migrate.
ACTIVE, PASSIVE = {"uses", "selects"}, {"defines", "mentions"}
PQ_SAFE = {"HYBRID-KEM", "ML-KEM", "ML-DSA", "SLH-DSA"}


@dataclass
class Finding:
    file: str
    line: int
    family: str          # RSA, ECDH, ...
    primitive: str       # kex, pke, signature, hash, cipher, protocol
    params: str          # the matched algorithm text
    evidence: str        # the source line, or a description of the parsed object
    detector: str
    component: str
    pipeline: str = ""
    role: str = "uses"         # uses, selects, defines or mentions
    confidence: float = 0.8    # how directly the line names the algorithm
    context: dict = field(default_factory=dict)
    score: float = 0.0
    id: str = ""

    def __post_init__(self):
        if not self.id:
            raw = f"{self.pipeline}|{self.file}|{self.line}|{self.family}|{self.primitive}"
            self.id = hashlib.sha256(raw.encode()).hexdigest()[:12]

    @property
    def needs_migration(self) -> bool:
        return self.family not in PQ_SAFE and self.role in ACTIVE

    def to_dict(self) -> dict:
        return asdict(self)
