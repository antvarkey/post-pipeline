from pathlib import Path

import pytest
from conftest import REGRESSION, PIPELINES, REPO

from pqcmig import evaluate
from pqcmig.discover import scan, strip_comments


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
    ("KexAlgorithms mlkem768x25519-sha256", {"HYBRID-KEM"}),
    ("HostKeyAlgorithms ssh-mldsa44-ed25519", {"ML-DSA"}),
    ("HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519", {"ML-DSA", "EDDSA"}),
    ("HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key", {"ML-DSA"}),
    ("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!3DES:!RC4;", {"ECDH"}),
    ("ssl_protocols TLSv1.2 TLSv1.3;", set()),
    ("description RSA conference", set()),
])
def test_config_lines(tmp_path, line, families):
    (tmp_path / "a.conf").write_text(line)
    assert {f.family for f in scan(tmp_path)[0]} == families
