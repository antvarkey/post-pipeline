"""Plans use only what the declared target supports, and are refused when it changes."""
import re
import shutil

import pytest
from conftest import make_plan

from pqcmig import execute, sshlab, target
from pqcmig import plan as planning
from pqcmig.adapters import kafka, nats

needs_nats = pytest.mark.skipif(not nats.binary(), reason="needs nats-server")
needs_java = pytest.mark.skipif(not shutil.which("java"), reason="needs Java")


def declare(root, text):
    path = root / "pipeline.yaml"
    path.write_text(re.sub(r"(?m)^target:.*$", f"target: {text}" if text else "", path.read_text()))


def migrate(root, plan, policy, **kw):
    return execute.migrate(root, plan, planning.approve(plan, "test"), policy, **kw)


@pytest.mark.parametrize("have,want,ok", [("OpenSSH_10.7p2", "10.7", True), ("9.9", "10.0", False), ("3.5", "3.5.0", True), ("2.9.1", "2.12", False)])
def test_versions_compare_as_numbers(have, want, ok):
    assert target.at_least(have, want) is ok


@pytest.mark.parametrize("text", ["{openssh: 9.10}", "[openssh]", '{openssh: "new"}'])
def test_bad_target_is_an_error(build, policy, text):
    root = build("P6-remote-access")
    declare(root, text)
    with pytest.raises(ValueError):
        make_plan(root, policy)


def _kex(plan):
    return [a["new"].split()[1] for a in plan["actions"] if a["new"].split()[0] == "KexAlgorithms"]


def test_old_openssh_gets_only_names_it_knows(build, policy):
    root = build("P6-remote-access")
    declare(root, '{openssh: "9.6"}')
    plan = make_plan(root, policy)
    assert _kex(plan) and all(k == "sntrup761x25519-sha512@openssh.com,curve25519-sha256" for k in _kex(plan))
    assert plan["requires"] == {"openssh": "8.5"}


@pytest.mark.parametrize("version,words", [('{openssh: "8.0"}', "the target runs 8.0"), ("", "Declare the target's openssh version")])
def test_too_old_or_unknown_openssh_is_left_to_a_person(build, policy, version, words):
    root = build("P6-remote-access")
    declare(root, version)
    plan = make_plan(root, policy)
    assert not _kex(plan) and any(words in i["reason"] for i in plan["items"])


def test_new_openssh_here_does_not_speak_for_the_target(build, policy, monkeypatch):
    monkeypatch.setattr(sshlab, "server_kind", lambda: "sshd")
    monkeypatch.setattr(sshlab, "signatures", lambda: frozenset(sshlab.KEYS))
    root = build("P6-remote-access")
    declare(root, '{openssh: "10.0"}')
    plan = make_plan(root, policy)
    assert not any("mldsa" in a["new"] for a in plan["actions"])
    assert any("ssh-mldsa44-ed25519 needs openssh 10.7" in i["reason"] for i in plan["items"])


def test_plan_is_refused_when_the_target_changed(build, policy):
    root = build("P1-tls-model-api")
    plan = make_plan(root, policy)
    declare(root, '{openssl: "3.0", nginx: "1.26"}')
    with pytest.raises(execute.ExecutionError, match="now declares"):
        migrate(root, plan, policy)


def test_plan_is_refused_where_it_cannot_be_checked(build, policy, monkeypatch):
    root = build("P1-tls-model-api")
    plan = make_plan(root, policy)
    monkeypatch.setattr(target, "installed", lambda: {"openssl": "3.0.2"})
    with pytest.raises(execute.ExecutionError, match="this machine has openssl 3.0.2"):
        migrate(root, plan, policy)


@needs_nats
@needs_java
@pytest.mark.parametrize("mode", planning.MODES)
def test_message_stream_migrates_and_rolls_back(build, policy, mode):
    root = build("P3-message-stream")
    plan, before = make_plan(root, policy, mode=mode), execute._tree(root)
    result = migrate(root, plan, policy)
    assert result["status"] == "migrated", result
    names = " ".join(c["check"] for c in result["checks"])
    assert "client that offers classical first still gets PQ" in names and "only has DHE is refused" in names
    execute.rollback(root, result["run"])
    assert execute._tree(root) == before


@needs_nats
def test_a_config_nats_rejects_is_rolled_back(build, policy):
    root = build("P3-message-stream")
    plan = make_plan(root, policy)

    def fault(path, phase):
        (path / "nats.conf").write_text((path / "nats.conf").read_text().replace("X25519MLKEM768", "NoSuchCurve"))

    result = migrate(root, plan, policy, fault=fault)
    assert result["status"] == "rolled_back" and result["service_restored"]


@needs_nats
def test_old_nats_is_left_to_a_person(build, policy):
    root = build("P3-message-stream")
    declare(root, '{nats-server: "2.11"}')
    plan = make_plan(root, policy)
    assert not any(a["system"] == "nats" for a in plan["actions"])
    assert any("needs nats-server 2.12 or later; the target runs 2.11" in i["reason"] for i in plan["items"])


class _Ctx:
    mode, profile = "hybrid", {"nats_curve": "X25519MLKEM768"}


@pytest.mark.parametrize("old,hybrid,only", [
    (["  curve_preferences: [X25519, CurveP256]"], ['  curve_preferences: ["X25519MLKEM768", X25519, CurveP256]'], ['  curve_preferences: ["X25519MLKEM768"]']),
    (["curve_preferences = [", ' "X25519"', "]"], ["curve_preferences = [", ' "X25519MLKEM768",', ' "X25519"', "]"], ['curve_preferences = ["X25519MLKEM768"]']),
    (["curve_preferences: [X25519, NewCurve]"], None, None),
    (["curve_preferences: [", " X25519 # fast", "]"], None, None),
])
def test_nats_curve_lists(old, hybrid, only):
    ctx = _Ctx()
    assert nats.rewrite(ctx, old) == hybrid
    ctx.mode = "pq-only"
    assert nats.rewrite(ctx, old) == only


@pytest.mark.parametrize("line,value", [
    ("ssl.enabled.protocols=TLSv1.1,TLSv1.2", "TLSv1.2"), ("ssl.enabled.protocols=TLSv1", None), ("ssl.enabled.protocols=TLSv1.3", None),
    ("ssl.cipher.suites=TLS_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_AES_128_GCM_SHA256"),
    ("ssl.cipher.suites=TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", None), ("ssl.enabled.protocols=TLSv1.1,TLSv1.2,\\", None), ("listeners=SSL://:9093", None)])
def test_kafka_values(line, value):
    assert kafka.value(line) == value
