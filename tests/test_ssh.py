"""Live SSH sessions: OpenSSH client against sshd, or the simulated server where sshd is missing."""
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import make_plan

from pqcmig import execute, sshlab
from pqcmig import plan as planning

PQ, CLASSICAL = "mlkem768x25519-sha256", "curve25519-sha256"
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
    live = [c for c in result["checks"] if "live session" in c["check"]]
    assert result["status"] == "migrated"
    assert {c["check"].split(":")[0] for c in live} == {"sshd_config", "ssh_config"}
    assert all(c["detail"]["kex"] == PQ for c in live)


@pytest.mark.skipif(sshlab.server_kind() != "sshd", reason="needs a real sshd")
def test_removed_cipher_is_refused_and_a_bad_list_rolls_back(build, policy):
    root = build("P6-remote-access")
    before = (root / "sshd_config").read_text()
    plan = make_plan(root, policy)

    def fault(folder, phase):
        config = folder / "sshd_config"
        config.write_text(config.read_text().replace("Ciphers aes256-gcm@openssh.com", "Ciphers 3des-cbc"))

    result = execute.migrate(root, plan, planning.approve(plan, "test"), policy, fault)
    assert result["status"] == "rolled_back" and result["service_restored"]
    assert (root / "sshd_config").read_text() == before
    result = execute.migrate(root, plan, planning.approve(plan, "test"), policy)
    assert any("only has 3des-cbc is refused" in c["check"] and c["ok"] for c in result["checks"])


def test_first_use_from_several_threads():
    """Key creation used to race: one thread's key folder was deleted while its session was starting."""
    sshlab._make_keys.cache_clear()
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda _: sshlab.session([PQ], [PQ]), range(6)))
    assert all(r["ok"] for r in results), results
