"""Live SSH sessions: OpenSSH client against sshd, or the simulated server where sshd is missing."""
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import make_plan

from pqcmig import execute, sshlab, validate
from pqcmig import plan as planning

PQ, NTRU, CLASSICAL = "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"
pytestmark = [pytest.mark.ssh, pytest.mark.skipif(not sshlab.server_kind() or PQ not in sshlab.client_kex(),
                                                  reason="needs an ssh client with ML-KEM and an SSH server")]


@pytest.mark.parametrize("server,client,used", [
    ([PQ, CLASSICAL], [PQ, CLASSICAL], PQ),
    ([PQ, CLASSICAL], [CLASSICAL], CLASSICAL),
    ([CLASSICAL], [PQ, CLASSICAL], CLASSICAL),
    # The client's order decides (RFC 4253, 7.1), so a server that still allows classical cannot force PQ.
    ([PQ, CLASSICAL], [CLASSICAL, PQ], CLASSICAL),
])
def test_negotiated_key_exchange(server, client, used):
    result = sshlab.session(server, client)
    assert (result["ok"], result["kex"]) == (True, used), result


def test_pq_only_server_refuses_classical_clients():
    result = sshlab.session([PQ], [CLASSICAL])
    assert not result["ok"] and "no matching key exchange" in result["error"]


@pytest.mark.parametrize("mode", ["hybrid", "pq-only"])
def test_migrated_configs_are_checked_over_live_sessions(build, policy, mode):
    root = build("P6-remote-access")
    plan = make_plan(root, policy, mode=mode)
    result = execute.migrate(root, plan, planning.approve(plan, "test"), policy)
    assert result["status"] == "migrated", result.get("failed", result)
    live = [c for c in result["checks"] if "live session" in c["check"]]
    assert {c["check"].split(":")[0] for c in live} == {"sshd_config", "ssh_config"}
    assert {c["detail"]["kex"] for c in live} == {PQ, NTRU}


@pytest.mark.parametrize("kept,lost", [(PQ, NTRU), (NTRU, PQ)])
def test_losing_one_group_of_pq_clients_is_caught(build, policy, kept, lost):
    """One probe with the first algorithm used to pass, though clients that only have the other one got classical."""
    policy["profiles"]["default"]["ssh_kex"]["hybrid"] = f"{kept},{CLASSICAL}"
    root = build("P6-remote-access")
    plan = make_plan(root, policy)
    result = execute.migrate(root, plan, planning.approve(plan, "test"), policy)
    assert result["status"] == "rolled_back"
    assert {str(c["detail"]) for c in result["failed"]} == {str({"lost": [lost]})}
    policy["ssh_peers"] = [kept]   # a policy may accept the loss
    assert execute.migrate(root, plan, planning.approve(plan, "test"), policy)["status"] == "migrated"


def test_a_client_group_without_a_common_pq_algorithm_gets_classical():
    """Why the check above matters: nothing fails, the session is just not PQ."""
    assert sshlab.session([NTRU, CLASSICAL], [PQ, CLASSICAL])["kex"] == CLASSICAL


def test_an_existing_choice_is_probed_but_not_overruled(tmp_path):
    (tmp_path / "ssh_config").write_text(f"KexAlgorithms {PQ}\n")
    checks = validate.ssh_config(tmp_path, "ssh_config", "hybrid", set(), [PQ, NTRU])
    assert all(c["ok"] for c in checks) and not any("keeps every" in c["check"] for c in checks)


def test_first_use_from_several_threads():
    """Key creation used to race: one thread's key folder was deleted while its session was starting."""
    sshlab._make_keys.cache_clear()
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda _: sshlab.session([PQ], [PQ]), range(6)))
    assert all(r["ok"] for r in results), results
