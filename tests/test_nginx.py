"""Run a real nginx on the migrated configs. Skipped where nginx is not installed; CI always runs it."""
import re
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager

import pytest
from conftest import make_plan

from pqcmig import execute, lab, validate
from pqcmig import plan as planning

pytestmark = [pytest.mark.nginx, pytest.mark.skipif(not shutil.which("nginx"), reason="nginx is not installed")]
ENDPOINTS = [("P1-tls-model-api", "nginx.conf"), ("P2-object-store", "nginx-minio.conf"), ("P5-agent-tools", "nginx-gateway.conf")]


@contextmanager
def nginx(root, config):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Only the address and the upstream host names change; every ssl_* line is used as migrated.
    text = re.sub(r"listen \d+ ssl", f"listen 127.0.0.1:{port} ssl", (root / config).read_text())
    text = re.sub(r"(server|http://)(\s*)(?:app|minio|tools):\d+", r"\g<1>\g<2>127.0.0.1:9", text)
    live = root / "live.conf"
    live.write_text(text)
    proc = subprocess.Popen(["nginx", "-p", str(root), "-c", str(live), "-e", "stderr", "-g", f"daemon off; pid {root}/nginx.pid;"],
                            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(100):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            assert proc.poll() is None, proc.stderr.read()
            time.sleep(0.05)
        yield port
    finally:
        proc.terminate()
        proc.wait(10)
        proc.stderr.close()


@pytest.mark.parametrize("name,config", ENDPOINTS)
@pytest.mark.parametrize("profile,mode", [("default", "hybrid"), ("default", "pq-only"), ("cnsa2", "hybrid")])
def test_real_nginx_negotiates_what_was_planned(build, policy, name, config, profile, mode):
    root = build(name)
    plan = make_plan(root, policy, profile, mode)
    assert execute.migrate(root, plan, planning.approve(plan, "test"), policy)["status"] == "migrated"
    group, signature = (policy["profiles"][profile][k] for k in ("expect_group", "signature"))
    classical = "secp384r1" if group == "MLKEM1024" else "X25519"
    trust = next(root.glob("certs/root*.pq.crt"))
    with nginx(root, config) as port:
        offers = validate.handshake(port, "-groups", f"{classical}:{group}")
        certificate = validate.handshake(port, "-groups", group, "-sigalgs", signature.lower().replace("-", ""), "-CAfile", trust,
                                         "-verify_return_error")
        legacy = validate.handshake(port, "-groups", classical, "-sigalgs", validate.CLASSICAL_SIGALGS)
    assert offers["ok"] and offers["group"] == group          # not downgraded by a classical first share
    assert certificate["ok"] and certificate["verified"]
    assert legacy["ok"] == (mode == "hybrid")


def test_real_nginx_shows_the_colon_list_downgrade(build, policy):
    """The commonly documented "hybrid:classical" list, on nginx itself."""
    root = build("P1-tls-model-api")
    path = root / "nginx.conf"
    for separator, used in ((":", "X25519"), ("/", "X25519MLKEM768")):
        path.write_text(re.sub(r"(?m)^(\s*ssl_ecdh_curve) .*;", rf"\1 X25519MLKEM768{separator}X25519;", path.read_text()))
        assert lab.directives(path)["ssl_ecdh_curve"] == [f"X25519MLKEM768{separator}X25519"]
        with nginx(root, "nginx.conf") as port:
            assert validate.handshake(port, "-groups", "X25519:X25519MLKEM768")["group"] == used
