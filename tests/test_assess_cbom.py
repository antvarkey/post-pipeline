import json
from datetime import date

from conftest import REPO
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from pqcmig import assess, cbom, lab
from pqcmig.discover import scan
from pqcmig.model import Finding

DAY = date(2026, 12, 31)


def finding(**kw):
    return Finding(**{"file": "f", "line": 1, "family": "ECDH", "primitive": "kex", "params": "", "evidence": "",
                      "detector": "", "component": "nginx", **kw})


def ranked(policy, *findings, context=None, scorecard=None):
    assess.classify(list(findings), context or {}, scorecard)
    return assess.prioritise(list(findings), policy, DAY)


def test_long_lived_confidentiality_goes_before_signatures(policy):
    assert ranked(policy, finding(family="RSA", primitive="signature"), finding(line=2))[0].primitive == "kex"


def test_longer_secrecy_raises_the_score(policy):
    short, = ranked(policy, finding(), context={"secrecy_years": 1})
    long, = ranked(policy, finding(), context={"secrecy_years": 25})
    assert long.score > short.score


def test_missing_context_is_flagged_as_assumed(policy):
    item, = ranked(policy, finding(), context={"owner": "me"})
    assert "exposure" in item.context["assumed"] and "owner" not in item.context["assumed"]


def test_part1_privacy_failure_raises_sensitivity(policy):
    card = {"dimensions": {"privacy": {"verdict": "FAIL"}}}
    base, = ranked(policy, finding(), context={"sensitivity": "internal"})
    raised, = ranked(policy, finding(), context={"sensitivity": "internal"}, scorecard=card)
    assert raised.score > base.score and raised.context["sensitivity"] == "restricted"


def test_cbom_matches_the_official_schema_and_covers_every_finding():
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in (REPO / "tests/schema").glob("*.json")}
    registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in schemas.values()])
    findings = [f for d in ("pipelines", "regression") for p in (REPO / "lab" / d).iterdir() for f in scan(p)[0]]
    bom = cbom.build(findings)
    assert not list(Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry).iter_errors(bom))
    occurrences = [o["bom-ref"] for c in bom["components"] for o in c["evidence"]["occurrences"]]
    assert sorted(occurrences) == sorted(f"finding/{f.id}" for f in findings)


def test_generated_keys_and_certificates_are_found(build):
    from pqcmig import evaluate
    root = build("P1-tls-model-api")
    result = evaluate.score(root, REPO / "lab/truth/P1-tls-model-api.yaml")
    assert result["pem"] == (8, 8, 8) and len(lab.pki(root)) == 4
