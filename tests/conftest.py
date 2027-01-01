import os
import shutil
from pathlib import Path

import pytest

from pqcmig import assess, lab, openssl
from pqcmig import plan as planning
from pqcmig.discover import scan

REPO = Path(__file__).parents[1]
PIPELINES = sorted(p.name for p in (REPO / "lab/pipelines").iterdir())
REGRESSION = sorted(p.name for p in (REPO / "lab/regression").iterdir())
needs_pqc = pytest.mark.skipif(not openssl.supports_pqc(), reason="needs OpenSSL 3.5+")


@pytest.fixture
def policy():
    return assess.load_policy()


@pytest.fixture(scope="session")
def built(tmp_path_factory):
    """Key generation is slow, so each worker builds a pipeline once and tests get their own copy."""
    base = tmp_path_factory.mktemp("labs")
    return lambda name: base / name if (base / name).exists() else lab.build(REPO / "lab/pipelines" / name, base / name)


@pytest.fixture
def build(built, tmp_path):
    return lambda name: Path(shutil.copytree(built(name), tmp_path / name))


def make_plan(root, policy, profile="default", mode="hybrid"):
    findings, _ = scan(root)
    assess.classify(findings, lab.context(root))
    return planning.create(root, assess.prioritise(findings, policy), policy, profile, mode)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """CI sets PQCMIG_NO_SKIPS, so a missing nginx, sshd or OpenSSL 3.5 fails the run instead of hiding tests."""
    report = (yield).get_result()
    if report.skipped and os.environ.get("PQCMIG_NO_SKIPS"):
        report.outcome, report.longrepr = "failed", f"skipped, but PQCMIG_NO_SKIPS is set: {report.longrepr}"
