import base64
import re
import subprocess
from pathlib import Path

import pytest
from conftest import PIPELINES, REGRESSION, REPO, needs_pqc
from hypothesis import given
from hypothesis import strategies as st

from pqcmig import discover, evaluate, languages, openssl
from pqcmig.discover import scan, strip_comments
from pqcmig.prefilter import Lines, needed


@pytest.mark.parametrize("name", PIPELINES)
def test_dev_pipelines_are_fully_found(name):
    result = evaluate.score(REPO / "lab/pipelines" / name, REPO / "lab/truth" / f"{name}.yaml")
    assert not result["missed"] and not result["false_positives"]


@pytest.mark.parametrize("name", REGRESSION)
def test_first_heldout_set_is_now_fully_found(name):
    """The scanner has since been tuned on this set, so this guards against regressions and is not a recall estimate."""
    result = evaluate.score(REPO / "lab/regression" / name, REPO / "lab/truth" / f"{name}.yaml")
    assert not result["missed"] and not result["false_positives"]


def test_files_without_rules_are_reported_as_uncovered(tmp_path):
    (tmp_path / "a.lua").write_text("x")
    (tmp_path / "b.rs").write_text("x")
    assert scan(tmp_path)[1] == ["a.lua"]


def test_comments_are_removed_but_strings_and_line_numbers_survive():
    go = strip_comments('u := "https://x"\n/* rsa\nrsa */ y()\n// rsa', Path("a.go"))
    assert go == ['u := "https://x"', "", " y()", ""]
    assert strip_comments("a # rsa\nb#c", Path("x.conf")) == ["a ", "b#c"]


@pytest.mark.parametrize("line,families", [
    ("ssl_ecdh_curve X25519MLKEM768;", {"HYBRID-KEM"}),
    ("ssl_ecdh_curve X25519MLKEM768:X25519;", {"HYBRID-KEM", "ECDH"}),
    ("ssl_ecdh_curve MLKEM1024;", {"ML-KEM"}),
    ("sigalgs: ML-DSA-65", {"ML-DSA"}),   # used to be reported as classical DSA too
    ("sigalgs: SLH-DSA-SHA2-128s", {"SLH-DSA"}),
    ("sigalgs: DSA", {"DSA"}),
    ("KexAlgorithms mlkem768x25519-sha256", {"HYBRID-KEM"}),
    ("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!3DES:!RC4;", {"ECDH"}),
    ("ssl_protocols TLSv1.2 TLSv1.3;", set()),
    ("description RSA conference", set()),
])
def test_config_lines(tmp_path, line, families):
    (tmp_path / "a.conf").write_text(line)
    assert {f.family for f in scan(tmp_path)[0]} == families


def _key(path, *args):
    openssl.run("genpkey", *args, "-out", path)


@needs_pqc
@pytest.mark.parametrize("args,family,primitive", [
    (["RSA"], "RSA", "signature"), (["EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "ECDSA", "signature"), (["ED25519"], "EDDSA", "signature"),
    (["X25519"], "ECDH", "kex"), (["ML-DSA-65"], "ML-DSA", "signature"), (["ML-KEM-768"], "ML-KEM", "kex"),
    (["SLH-DSA-SHA2-128s"], "SLH-DSA", "signature")])
def test_every_key_type_is_named(tmp_path, args, family, primitive):
    """X25519, ML-KEM and SLH-DSA keys used to be dropped without a word."""
    _key(tmp_path / "a.key", "-algorithm", *args)
    found, uncovered = scan(tmp_path)
    assert [(f.family, f.primitive) for f in found] == [(family, primitive)] and not uncovered


@needs_pqc
def test_an_ec_certificate_from_an_ml_dsa_authority_is_still_vulnerable(tmp_path):
    """The issuer's algorithm used to be taken for the key's, which listed a vulnerable key as already PQ."""
    ca, leaf, out = tmp_path / "ca.key", tmp_path / "leaf.key", tmp_path / "out"
    out.mkdir()
    _key(ca, "-algorithm", "ML-DSA-65")
    _key(leaf, "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    openssl.run("req", "-x509", "-key", ca, "-subj", "/CN=ca", "-out", tmp_path / "ca.crt")
    openssl.run("req", "-new", "-key", leaf, "-subj", "/CN=leaf", "-out", tmp_path / "leaf.csr")
    openssl.run("x509", "-req", "-in", tmp_path / "leaf.csr", "-CA", tmp_path / "ca.crt", "-CAkey", ca, "-out", out / "leaf.crt")
    assert [(f.family, f.needs_migration) for f in scan(out)[0]] == [("ECDSA", True)]


def test_ml_dsa_is_recognised_in_the_output_of_older_openssl():
    text = "Public Key Algorithm: 2.16.840.1.101.3.4.3.18\n Unable to load Public Key"
    assert next(f for f, p in discover.KEY_TYPES if p.search(text)) == "ML-DSA"


def test_unreadable_keys_are_reported_not_skipped(tmp_path):
    (tmp_path / "bad.crt").write_text("-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----\n")
    (tmp_path / "cut.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIBAAAA\n")
    (tmp_path / "params.pem").write_text("-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n")
    openssl.run("genpkey", "-algorithm", "RSA", "-aes256", "-pass", "pass:x", "-out", tmp_path / "locked.key")
    openssl.run("genrsa", "-aes256", "-passout", "pass:x", "-traditional", "-out", tmp_path / "old.key", "2048")
    found, uncovered = scan(tmp_path)
    assert [(f.file, f.family) for f in found] == [("old.key", "RSA")]   # this format names its type outside the encrypted part
    assert [u.split(":")[0] for u in uncovered] == ["bad.crt", "cut.pem", "locked.key", "params.pem"]


def test_openssh_keys_without_an_extension_are_found_even_when_encrypted(tmp_path):
    keygen = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "secret", "-f", str(tmp_path / "id_ed25519")]
    try:
        subprocess.run(keygen, check=True, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        pytest.skip("ssh-keygen is not installed")
    assert {(f.file, f.family) for f in scan(tmp_path)[0]} == {("id_ed25519", "EDDSA"), ("id_ed25519.pub", "EDDSA")}


@pytest.mark.parametrize("name,text,noted", [
    ("nginx.conf", "server {\n listen 443 ssl;\n}", True),
    ("nginx.conf", "server {\n listen 443 ssl;\n # ssl_ecdh_curve X25519;\n}", True),
    ("nginx.conf", "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519;\n}", False),
    ("nginx.conf", "server {\n listen 80;\n}", False),
    ("server.properties", "listeners=SSL://:9093", True),
    ("server.properties", "listeners=PLAINTEXT://:9092", False),
    ("nats.conf", "tls {\n cert_file: a\n}", True),
    ("sshd_config", "Port 22", True),
    ("sshd_config", "KexAlgorithms mlkem768x25519-sha256", False)])
def test_key_exchange_left_to_a_library_default_is_reported(tmp_path, name, text, noted):
    (tmp_path / name).write_text(text)
    assert [u.startswith(f"{name}: key exchange is not set") for u in scan(tmp_path)[1]] == [True] * noted


def test_unusual_line_breaks_do_not_shift_the_evidence(tmp_path):
    """Form feeds and CRLF used to move the quoted line away from the reported line number."""
    (tmp_path / "a.conf").write_bytes(b"one\x0ctwo\r\nssl_ecdh_curve X25519;\r\n")
    finding, = scan(tmp_path)[0]
    assert (finding.line, finding.evidence) == (2, "ssl_ecdh_curve X25519;")


def test_skipped_folders_are_not_entered(tmp_path):
    for folder in (".git", "node_modules", "app"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "a.conf").write_text("ssl_ecdh_curve X25519;")
    assert [f.file for f in scan(tmp_path)[0]] == ["app/a.conf"]


RULES = [*discover.SOURCE_RULES, *discover.COMMAND_RULES, *discover.CONFIG_RULES, *languages.COMMON,
         *(rule for rules in languages.BY_SUFFIX.values() for rule in rules)]


@given(st.data())
def test_the_prefilter_never_hides_a_match(data):
    pattern = data.draw(st.sampled_from(RULES))[2]
    line = data.draw(st.from_regex(pattern)).replace("\n", " ")
    if pattern.search(line):
        assert Lines(["", line, "x"]).candidates([pattern]).get(1) == [pattern]


@pytest.mark.parametrize("pattern,literals", [
    (r"\b\w*rsa\.(?:sign|verify)", {"rsa.", "verify", "sign"}), (r"(?i:ECDH)|x25519", {"ecdh", "x25519"}), (r"(?:abc)?de+f?", None), (r"\w+|abc", None)])
def test_literals_every_match_needs(pattern, literals):
    found = needed(re.compile(pattern))
    assert found is None if literals is None else found <= literals


def _certificate(tmp_path):
    openssl.run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp_path / "k", "-subj", "/CN=x", "-out", tmp_path / "c")
    return (tmp_path / "c").read_text()


@pytest.mark.parametrize("name,text,found", [
    ("kubelet.yaml", "tlsCurvePreferences:\n  - 29\n  - 23\n", [(2, "ECDH"), (3, "ECDH")]),
    ("api.yaml", "- command:\n  - --tls-curve-preferences=4588,29\n  - --tls-min-version=VersionTLS11", [(2, "HYBRID-KEM"), (2, "ECDH"), (3, "TLS-LEGACY")]),
    ("api.yaml", "- --tls-curve-preferences=4588\n- --tls-min-version=VersionTLS13\n- --port=29", [(1, "HYBRID-KEM")]),
    ("kubelet.yaml", "serverCertificateKeyAlgorithm: ML-DSA-65", [(1, "ML-DSA")])])
def test_kubernetes_tls_settings(tmp_path, name, text, found):
    (tmp_path / name).write_text(text)
    assert [(f.line, f.family) for f in scan(tmp_path)[0]] == found


def test_certificates_inside_configs_are_found(tmp_path):
    cert, out = _certificate(tmp_path), tmp_path / "out"
    out.mkdir()
    encoded = base64.b64encode((cert * 2).encode()).decode()
    (out / "secret.yaml").write_text(f"kind: Secret\ndata:\n  tls.crt: {encoded}\n")
    (out / "values.yaml").write_text("ca: |\n" + "".join(f"    {line}\n" for line in _certificate(tmp_path).splitlines()))
    (out / "bad.yaml").write_text("tls.crt: LS0tLS1CRUdJTiBDRVJU=\nnote: a file that starts with -----BEGIN is PEM\n")
    found, uncovered = scan(out)
    assert [(f.file, f.line, f.family) for f in found] == [("secret.yaml", 3, "RSA"), ("values.yaml", 2, "RSA")]
    assert uncovered == ["bad.yaml:1: base64 PEM could not be read"]
