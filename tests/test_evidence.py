"""Dependencies and live servers, compared with the scan."""
import json
import socket
import threading

import pytest

from pqcmig import cli, evidence, lab, sshlab
from pqcmig.discover import scan
from conftest import needs_pqc


@pytest.mark.parametrize("name,text,expected", [
    ("requirements.txt", "# x\npyjwt[crypto]==2.9.0\nrequests\n", ("pyjwt", "2.9.0", 2)),
    ("pyproject.toml", '[project]\ndependencies = ["requests", "PyNaCl>=1.5"]\n', ("PyNaCl", "1.5", 2)),
    ("pyproject.toml", '[project]\ndependencies = [\n  "paramiko>=3",\n]\n', ("paramiko", "3", 3)),
    ("pyproject.toml", '[tool.poetry.dependencies]\npython-jose = "^3.3"\n', ("python-jose", "3.3", 2)),
    ("poetry.lock", '[[package]]\nname = "cryptography"\nversion = "45.0.1"\n', ("cryptography", "45.0.1", 2)),
    ("package.json", '{\n "dependencies": {\n  "jsonwebtoken": "^9.0.2"\n }\n}', ("jsonwebtoken", "9.0.2", 3)),
    ("package-lock.json", '{\n "packages": {\n  "": {},\n  "node_modules/a/node_modules/elliptic": {\n "version": "6.6.1"}\n }\n}', ("elliptic", "6.6.1", 4)),
    ("go.mod", "module a\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n)\n", ("github.com/golang-jwt/jwt", "v5.2.1", 4)),
    ("pom.xml", "<project xmlns='http://maven.apache.org/POM/4.0.0'><dependencies><dependency>\n<groupId>com.auth0</groupId>\n<artifactId>java-jwt</artifactId>"
                "<version>4.4.0</version></dependency></dependencies></project>", ("com.auth0:java-jwt", "4.4.0", 3)),
    ("build.gradle.kts", 'dependencies {\n  implementation("com.jcraft:jsch:0.1.55")\n}\n', ("com.jcraft:jsch", "0.1.55", 2)),
    ("Gemfile.lock", "GEM\n  specs:\n    net-ssh (7.2.0)\n", ("net-ssh", "7.2.0", 3)),
    ("Cargo.toml", '[dependencies]\np256 = { version = "0.13", features = ["ecdh"] }\n', ("p256", "0.13", 2)),
])
def test_manifests(tmp_path, name, text, expected):
    (tmp_path / name).write_text(text)
    found, unread = evidence.dependencies(tmp_path)
    assert [(f["package"], f["version"], f["line"]) for f in found] == [expected] and not unread


def test_unreadable_manifests_are_reported(tmp_path):
    (tmp_path / "package.json").write_text("{")
    (tmp_path / "pom.xml").write_text("<project>")
    assert len(evidence.dependencies(tmp_path)[1]) == 2


def test_gaps_point_at_what_the_scan_did_not_find(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyjwt==2.9\n")
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef f(k: rsa.RSAPublicKey): ...\n")
    (tmp_path / "b.py").write_text("import os\n")
    found = evidence.gaps(tmp_path, scan(tmp_path)[0], evidence.dependencies(tmp_path)[0], [], {})
    assert {(g["kind"], g["where"]) for g in found} == {("dependency without findings", "requirements.txt:1"), ("import without findings", "a.py:1")}


@pytest.mark.skipif(sshlab.server_kind() != "sshd", reason="needs sshd")
def test_ssh_server_is_read_without_logging_in(tmp_path):
    from pathlib import Path
    keys = Path(sshlab._keys().name)
    with sshlab._openssh_server(["curve25519-sha256", "diffie-hellman-group14-sha256"], keys) as port:
        seen = evidence.observe_ssh("127.0.0.1", port)
        (tmp_path / "pipeline.yaml").write_text('target: {openssh: "7.4"}\n')
        out = tmp_path / "evidence.json"
        assert cli.main(["evidence", str(tmp_path), "--ssh", f"127.0.0.1:{port}", "--out", str(out)]) == 0
    assert seen["algorithms"]["kex"][:2] == ["curve25519-sha256", "diffie-hellman-group14-sha256"]
    assert {"ECDH", "DH", "EDDSA"} <= set(seen["families"]) and seen["versions"]["openssh"]
    assert {"version differs", "offered but not in any config"} <= {g["kind"] for g in json.loads(out.read_text())["gaps"]}
    assert cli.main(["plan", str(tmp_path), "--out", str(tmp_path / "plan.json"), "--evidence", str(out)]) == 2


@needs_pqc
def test_tls_server_is_read(build):
    root = build("P1-tls-model-api")
    with lab.serve(root, lab.context(root)["endpoints"][0]["config"]) as port:
        seen = evidence.observe_tls("127.0.0.1", port)
    assert "ECDH" in seen["families"] and seen["signature"] and seen["protocol"] == "TLSv1.3"


@pytest.mark.parametrize("reply", [b"", b"hello\n" * 30, b"SSH-2.0-x\r\n\xff\xff\xff\xff", b"SSH-2.0-x\r\n\x00\x00\x00\x40ab"])
def test_servers_that_talk_nonsense_are_an_error(reply):
    with socket.create_server(("127.0.0.1", 0)) as server:
        def answer():
            sock, _ = server.accept()
            with sock:
                sock.sendall(reply)
        threading.Thread(target=answer, daemon=True).start()
        with pytest.raises(OSError):
            evidence.observe_ssh("127.0.0.1", server.getsockname()[1], timeout=3)


@pytest.mark.parametrize("text", ["-oProxyCommand=x", "a b", "user@host", "host:99999", "http://x"])
def test_bad_addresses(text):
    with pytest.raises(ValueError):
        evidence.address(text, 22)


def test_good_addresses():
    assert [evidence.address(a, 22) for a in ("h", "h:23", "[::1]:24")] == [("h", 22), ("h", 23), ("::1", 24)]
