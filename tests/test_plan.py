import copy

import pytest
from conftest import PIPELINES, make_plan

from pqcmig import plan as planning
from pqcmig import sshlab
from pqcmig.adapters import openssh
from pqcmig.adapters.base import Context
from pqcmig.discover import scan


@pytest.mark.parametrize("name", PIPELINES)
@pytest.mark.parametrize("profile", ["default", "cnsa2"])
@pytest.mark.parametrize("mode", planning.MODES)
def test_every_plan_is_valid_and_accounts_for_every_finding(build, policy, name, profile, mode):
    root = build(name)
    plan = make_plan(root, policy, profile, mode)   # create() raises if check() finds a problem
    assert {i["finding"] for i in plan["items"]} == {f.id for f in scan(root)[0] if f.needs_migration}
    assert all(i["reason"] for i in plan["items"] if i["disposition"] != "auto")


def _reorder(p): p["actions"].reverse()
def _escape(p): p["actions"][0]["file"] = "../outside.conf"
def _weaken(p): p["actions"][0]["new"] = p["actions"][0]["old"].replace("X25519", "secp256r1")
def _wrong_alg(p): next(a for a in p["actions"] if a["kind"] == "issue_cert")["target"] = "RSA-2048"
def _drop_item(p): p["items"].pop()
def _cycle(p): p["actions"][3]["needs"] = [p["actions"][4]["id"]]
def _other_system(p): p["actions"][0]["system"] = "openssh"
def _hide_version(p): p["requires"] = {}
def _other_target(p): p["target"] = {"openssl": "4.0"}
def _unknown_kind(p): p["actions"][0]["kind"] = "shell"


@pytest.mark.parametrize("tamper", [_reorder, _escape, _weaken, _wrong_alg, _drop_item, _cycle, _unknown_kind, _other_system, _hide_version, _other_target])
def test_checker_rejects_tampered_plans(build, policy, tamper):
    root = build("P1-tls-model-api")
    plan = make_plan(root, policy)
    vulnerable = {i["finding"] for i in plan["items"]}
    assert planning.check(plan, root, policy, vulnerable) == []
    bad = copy.deepcopy(plan)
    tamper(bad)
    assert planning.check(bad, root, policy, vulnerable)


def test_ssh_key_files_are_left_to_a_person(build, policy):
    items = make_plan(build("P6-remote-access"), policy)["items"]
    host_key = next(i for i in items if i["file"] == "sshd_config" and i["family"] == "RSA")
    assert host_key["disposition"] == "manual" and "ssh-keygen" in host_key["reason"]


def _sshd_lines(root, policy, mode="hybrid"):
    return {a["new"] for a in make_plan(root, policy, mode=mode)["actions"] if a["file"] == "sshd_config"}


@pytest.fixture
def real_sshd(monkeypatch):
    monkeypatch.setattr(sshlab, "server_kind", lambda: "sshd")
    monkeypatch.setattr(sshlab, "signatures", lambda: frozenset(sshlab.KEYS))


def test_ssh_lists_gain_ml_dsa_and_lose_broken_ciphers(build, policy, real_sshd):
    lines = _sshd_lines(build("P6-remote-access"), policy)
    assert {"HostKeyAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512,ssh-ed25519", "Ciphers aes256-gcm@openssh.com",
            "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp256,ssh-ed25519"} <= lines


def test_pq_only_never_removes_the_keys_people_log_in_with(build, policy, real_sshd):
    assert not any(line.split()[0] in openssh.SIGNATURE_LISTS for line in _sshd_lines(build("P6-remote-access"), policy, "pq-only"))


@pytest.mark.parametrize("kind,known", [("simulated", sshlab.KEYS), ("sshd", ["ssh-ed25519", "rsa-sha2-512"])])
def test_ssh_signatures_stay_manual_without_an_openssh_that_can_prove_them(build, policy, monkeypatch, kind, known):
    monkeypatch.setattr(sshlab, "server_kind", lambda: kind)
    monkeypatch.setattr(sshlab, "signatures", lambda: frozenset(known))
    assert not any("mldsa" in line for line in _sshd_lines(build("P6-remote-access"), policy))


@pytest.mark.parametrize("value", ["+ssh-rsa", "sk-ssh-ed25519@openssh.com,ssh-ed25519", "ssh-mldsa44-ed25519,ssh-ed25519"])
def test_ssh_lists_the_lab_cannot_test_are_not_changed(build, policy, real_sshd, value):
    ctx = Context.load(build("P6-remote-access"), policy, "default", "hybrid")
    assert openssh.algorithm_list(ctx, f"HostKeyAlgorithms {value}") is None


def test_certificates_nothing_presents_are_not_claimed(build, policy):
    items = make_plan(build("P2-object-store"), policy)["items"]
    assert {i["disposition"] for i in items if "kms-client" in i["file"]} == {"manual"}
