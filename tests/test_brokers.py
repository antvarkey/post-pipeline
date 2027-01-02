import os

import pytest
from conftest import make_plan, needs_pqc

from pqcmig import brokers, execute, lab, validate
from pqcmig import plan as planning

P3 = "P3-message-stream"
pytestmark = needs_pqc
# The real brokers are large downloads, so only the CI job that fetches them runs those tests.
REAL = bool(os.environ.get("PQCMIG_KAFKA"))
NATS = {"server": "nats", "config": "nats.conf"}
KAFKA = {"server": "kafka", "config": "server.properties", "java_options": "broker-env.sh", "certificate": "broker"}


@pytest.fixture
def stand_in(monkeypatch):
    monkeypatch.setattr(brokers, "real", lambda server: None)


def _migrate(root, policy, mode, **kwargs):
    plan = make_plan(root, policy, "default", mode)
    return plan, execute.migrate(root, plan, planning.approve(plan, "test"), policy, **kwargs)


@pytest.mark.parametrize("old,new", [
    ('  curve_preferences: [\n    "CurveP256",\n    "X25519"\n  ]', '  curve_preferences: ["A", "B"]'),
    ("curve_preferences = [CurveP256],", 'curve_preferences = ["A", "B"],'),
    ("ssl.cipher.suites = TLS_X", "ssl.cipher.suites = A,B"),
    ("ssl.enabled.protocols=TLSv1.1,TLSv1.2", "ssl.enabled.protocols=A,B"),
    ('export KAFKA_OPTS="-Djdk.tls.namedGroups=secp256r1,x25519 -Dx=y"', 'export KAFKA_OPTS="-Djdk.tls.namedGroups=A,B -Dx=y"')])
def test_rewrite_changes_only_the_value(old, new):
    assert brokers.setting(old) and brokers.rewrite(old, "A,B") == new


@pytest.mark.parametrize("text", ["ssl.cipher.suites=TLS_X,\\", "ssl.keystore.type=PEM", "# curve_preferences: [CurveP256]", "tls { curve_preferences: [CurveP256] }"])
def test_settings_it_cannot_rewrite_safely_are_left_alone(text):
    assert brokers.setting(text) is None


def test_hybrid_mode_keeps_the_old_certificate_and_every_other_setting(build, policy, stand_in):
    root = build(P3)
    before = (root / "server.properties").read_text().splitlines()
    plan, result = _migrate(root, policy, "hybrid")
    assert result["status"] == "migrated", result
    after = (root / "server.properties").read_text().splitlines()
    assert [a.split("=")[0] for a, b in zip(after, before, strict=True) if a != b] == ["ssl.enabled.protocols", "ssl.cipher.suites"]
    nats = (root / "nats.conf").read_text()
    assert "certs/broker.crt" in nats and "certs/broker.pq.crt" in nats and "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" in nats
    assert any("client's order decides" in note for note in plan["notes"])


@pytest.mark.parametrize("mode", planning.MODES)
def test_what_kafka_still_uses_is_not_called_migrated(build, policy, mode):
    items = make_plan(build(P3), policy, "default", mode)["items"]
    assert {i["disposition"] for i in items if i["file"].startswith(("certs/broker", "certs/root"))} == {"blocked"}


def test_enabling_the_group_alone_fails_and_rolls_back(build, policy, stand_in):
    """Kafka's cipher list had no TLS 1.3 entry, so with only the group added it stays on TLS 1.2, which has no PQ key exchange."""
    root = build(P3)
    old = (root / "server.properties").read_text()

    def undo_ciphers(root, phase):
        text = (root / "server.properties").read_text().splitlines()
        keep = next(line for line in old.splitlines() if line.startswith("ssl.cipher.suites"))
        (root / "server.properties").write_text("\n".join(keep if line.startswith("ssl.cipher.suites") else line for line in text))

    _, result = _migrate(root, policy, "hybrid", fault=undo_ciphers)
    assert result["status"] == "rolled_back" and result["service_restored"]
    assert [c["check"] for c in result["failed"]][0] == "server.properties: PQ client negotiates the planned group"
    assert (root / "server.properties").read_text() == old


def test_a_broker_the_profile_cannot_migrate_is_left_running(build, policy, stand_in):
    root = build(P3)
    plan = make_plan(root, policy, "cnsa2")
    assert not plan["actions"] and {i["disposition"] for i in plan["items"]} == {"manual"}


def test_ml_dsa_keys_are_written_in_the_format_go_reads(build):
    root = build(P3)
    lab.issue(root / "certs", {"name": "root", "ca": True}, "ML-DSA-65", ".pq")
    assert len((root / "certs/root.pq.key").read_text()) < 200   # the seed alone; the expanded key is over 4,000 bytes


CLIENTS = {"PQ": ["-groups", "X25519MLKEM768"], "classical": ["-groups", "X25519"], "P-256": ["-groups", "secp256r1"],
           "classical first": ["-groups", "X25519:X25519MLKEM768"], "both shares": ["-groups", "*X25519:*X25519MLKEM768"], "TLS 1.2": ["-tls1_2"]}


def _negotiated(root, endpoint):
    out = {}
    for name, args in CLIENTS.items():
        with brokers.serve(root, endpoint) as port:
            result = validate.handshake(port, *args)
            out[name] = (result["ok"], result["ok"] and ("MLKEM" in (result["group"] or "")))
    return out


if REAL:
    @pytest.mark.parametrize("mode", planning.MODES)
    def test_migration_on_real_brokers(build, policy, mode):
        assert brokers.real("nats") and brokers.real("kafka")
        _, result = _migrate(build(P3), policy, mode)
        assert result["status"] == "migrated", result

    @pytest.mark.parametrize("state", ["before", *planning.MODES])
    @pytest.mark.parametrize("endpoint", [NATS, KAFKA], ids=["nats", "kafka"])
    def test_stand_in_behaves_like_the_real_broker(build, policy, state, endpoint, monkeypatch):
        """Ordinary test runs use the stand-in, so it has to give every client the same answer."""
        root = build(P3)
        real = brokers.real(endpoint["server"])
        monkeypatch.setattr(brokers, "real", lambda server: None)
        if state != "before":
            assert _migrate(root, policy, state)[1]["status"] == "migrated"
        emulated = _negotiated(root, endpoint)
        monkeypatch.setattr(brokers, "real", lambda server: real)
        with brokers.serve(root, endpoint) as port:
            actual = {n: validate.handshake(port, *a) for n, a in CLIENTS.items()}
        assert emulated == {n: (r["ok"], r["ok"] and "MLKEM" in (r["group"] or "")) for n, r in actual.items()}
