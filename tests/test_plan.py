import copy

import pytest
from conftest import PIPELINES, make_plan

from pqcmig import plan as planning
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
def _unknown_kind(p): p["actions"][0]["kind"] = "shell"


@pytest.mark.parametrize("tamper", [_reorder, _escape, _weaken, _wrong_alg, _drop_item, _cycle, _unknown_kind])
def test_checker_rejects_tampered_plans(build, policy, tamper):
    root = build("P1-tls-model-api")
    plan = make_plan(root, policy)
    vulnerable = {i["finding"] for i in plan["items"]}
    assert planning.check(plan, root, policy, vulnerable) == []
    bad = copy.deepcopy(plan)
    tamper(bad)
    assert planning.check(bad, root, policy, vulnerable)


def test_ssh_host_keys_are_blocked_not_migrated(build, policy):
    items = make_plan(build("P6-remote-access"), policy)["items"]
    host_key = next(i for i in items if i["file"] == "sshd_config" and i["family"] == "RSA")
    assert host_key["disposition"] == "blocked"


def test_certificates_nothing_presents_are_not_claimed(build, policy):
    items = make_plan(build("P2-object-store"), policy)["items"]
    assert {i["disposition"] for i in items if "kms-client" in i["file"]} == {"manual"}


def test_a_certificate_outside_the_pipeline_pki_is_left_to_a_person(build, policy):
    """It used to be marked automatic with no action, and planning failed."""
    root = build("P1-tls-model-api")
    (root / "extra.pem").write_bytes((root / "certs/root.crt").read_bytes().replace(b"\n", b"\n", 1) + b"\n")
    (root / "certs/root.crt").unlink()
    item, = [i for i in make_plan(root, policy)["items"] if i["file"] == "extra.pem"]
    assert item["disposition"] == "manual"
