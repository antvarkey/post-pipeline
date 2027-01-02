import shutil

import pytest
from conftest import PIPELINES, REPO, make_plan, needs_pqc

from pqcmig import execute, lab, validate
from pqcmig import plan as planning

pytestmark = needs_pqc
P1 = "P1-tls-model-api"


def run(root, policy, plan=None, **kw):
    plan = plan or make_plan(root, policy)
    return execute.migrate(root, plan, planning.approve(plan, "test"), policy, **kw)


def ok(result):
    return result["status"], [c for c in result.get("failed", result["checks"]) if not c["ok"]]


@pytest.mark.parametrize("name", PIPELINES)
@pytest.mark.parametrize("profile,mode", [("default", "hybrid"), ("default", "pq-only"), ("cnsa2", "hybrid"), ("cnsa2", "pq-only")])
def test_pipelines_migrate(build, policy, name, profile, mode):
    root = build(name)
    plan = make_plan(root, policy, profile, mode)
    assert ok(run(root, policy, plan)) == ("migrated" if plan["actions"] else "nothing_to_do", [])


def test_refuses_without_valid_approval(build, policy):
    root = build(P1)
    plan = make_plan(root, policy)
    approval, before = planning.approve(plan, "test"), execute._tree(root)
    for bad in (None, {}, {**approval, "plan_digest": "0"}):
        with pytest.raises(execute.ExecutionError, match="not approved"):
            execute.migrate(root, plan, bad, policy)
    plan["actions"][0]["score"] = 1   # edited after approval
    with pytest.raises(execute.ExecutionError, match="not approved"):
        execute.migrate(root, plan, approval, policy)
    assert execute._tree(root) == before


def test_refuses_when_files_changed_since_planning(build, policy):
    root = build(P1)
    plan = make_plan(root, policy)
    with (root / "nginx.conf").open("a") as handle:
        handle.write("# edited\n")
    with pytest.raises(execute.ExecutionError, match="changed since planning"):
        run(root, policy, plan)


def test_refuses_directories_that_are_not_labs(build, policy):
    plan = make_plan(build(P1), policy)
    with pytest.raises(lab.LabError, match="lab-only"):
        run(REPO / "lab/pipelines" / P1, policy, plan)


def _corrupt_config(root):
    path = root / "nginx.conf"
    path.write_text(path.read_text().replace("X25519MLKEM768", "X25519"))


def _corrupt_ca(root): (root / "certs/root.pq.crt").write_text("broken")
def _wrong_leaf(root): (root / "certs/server.pq.crt").write_bytes((root / "certs/server.crt").read_bytes())
def _missing_key(root): (root / "certs/server.pq.key").unlink()
def _touch_payload(root): (root / "payload/requests.jsonl").write_text("corrupted")
def _crash(root): raise RuntimeError("power loss")


@pytest.mark.parametrize("phase,fault", [(1, _corrupt_config), (2, _corrupt_ca), (3, _wrong_leaf), (4, _missing_key),
                                         (1, _touch_payload), (3, _crash)])
def test_faults_roll_back_to_the_last_good_phase(build, policy, phase, fault):
    root, before = build(P1), {}

    def inject(path, current):
        if current == phase:
            fault(path)
        else:
            before.update({"tree": execute._tree(path)})

    before["tree"] = execute._tree(root)
    result = run(root, policy, fault=inject)
    assert (result["status"], result["failed_phase"], result["service_restored"]) == ("rolled_back", phase, True)
    assert execute._tree(root) == before["tree"]


@pytest.mark.parametrize("error,outcome", [(KeyError("x"), None), (KeyboardInterrupt(), KeyboardInterrupt)])
def test_nothing_is_left_half_applied_when_validation_breaks(build, policy, monkeypatch, error, outcome):
    """An unexpected error or Ctrl-C while checking used to leave the phase in place with no rollback."""
    root, trees, real = build(P1), [], validate.pipeline

    def breaks(path, plan, pol, phase):
        if phase == 2:
            raise error
        trees.append(execute._tree(path))
        return real(path, plan, pol, phase)

    monkeypatch.setattr(validate, "pipeline", breaks)
    if outcome:
        with pytest.raises(outcome):
            run(root, policy)
    else:
        assert run(root, policy)["status"] == "rolled_back"
    assert execute._tree(root) == trees[1]   # the state after phase 1


def test_runs_in_the_same_second_get_their_own_folder(build, policy):
    root = build(P1)
    assert len({execute._new_run(root) for _ in range(3)}) == 3


def test_manual_rollback_restores_every_byte(build, policy):
    root = build(P1)
    before = execute._tree(root)
    result = run(root, policy)
    assert execute._tree(root) != before
    execute.rollback(root, result["run"])
    assert execute._tree(root) == before


def test_works_in_a_deep_directory(built, policy, tmp_path):
    """Nested snapshots used to exceed the 260-character Windows path limit."""
    deep = tmp_path / ("d" * max(1, 195 - len(str(tmp_path))))
    root = shutil.copytree(built(P1), deep)
    before = execute._tree(root)
    result = run(root, policy)
    assert result["status"] == "migrated"
    execute.rollback(root, result["run"])
    assert execute._tree(root) == before


def test_colon_separated_groups_are_caught_as_a_downgrade(build, policy):
    """The commonly documented "hybrid:classical" list lets a client's first key share win."""
    policy["profiles"]["default"]["tls_groups"]["hybrid"] = "X25519MLKEM768:X25519:secp256r1"
    result = run(build(P1), policy)
    assert result["status"] == "rolled_back"
    assert [c["check"] for c in result["failed"]] == ["nginx.conf: client that offers classical first still gets PQ"]


def test_dropped_curve_is_caught(build, policy):
    policy["profiles"]["default"]["tls_groups"]["hybrid"] = "X25519MLKEM768/X25519"
    result = run(build("P2-object-store"), policy)
    assert result["status"] == "rolled_back" and "secp384r1" in str(result["failed"])


def test_hybrid_handshake_grows_by_the_fips_203_sizes(build, policy):
    root = build(P1)
    run(root, policy)
    with lab.serve(root, "nginx.conf") as port:
        old, new = (validate.handshake(port, "-groups", g, "-sigalgs", validate.CLASSICAL_SIGALGS) for g in ("X25519", "X25519MLKEM768"))
    share = validate.KEY_SHARE["X25519MLKEM768"]
    # Growth is the larger key share minus the 32-byte X25519 one, plus a few framing bytes.
    assert abs(new["written"] - old["written"] - (share["client"] - 32)) <= 16
    assert abs(new["read"] - old["read"] - (share["server"] - 32)) <= 16
