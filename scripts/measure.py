"""Measure migration outcomes on the lab pipelines and write docs/results.json (about a minute)."""
import json
import re
import statistics
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from pqcmig import assess, evaluate, execute, lab, openssl, validate, sshlab  # noqa: E402
from pqcmig import plan as planning  # noqa: E402
from pqcmig.discover import scan  # noqa: E402

policy = assess.load_policy()


def prepare(name, tmp):
    root = lab.build(REPO / "lab/pipelines" / name, Path(tmp) / name)
    findings, _ = scan(root)
    assess.classify(findings, lab.context(root))
    findings = assess.prioritise(findings, policy)
    return root, findings, planning.create(root, findings, policy)


def migrate(name):
    with tempfile.TemporaryDirectory() as tmp:
        root, findings, plan = prepare(name, tmp)
        discovery = evaluate.score(root, REPO / "lab/truth" / f"{name}.yaml")
        result = execute.migrate(root, plan, planning.approve(plan, "measure.py"), policy)
        phases = {a["id"]: a["phase"] for a in plan["actions"]}
        summary = assess.posture(findings, plan["items"], result["completed_phase"], phases)
        summary.pop("residual")
        row = {"status": result["status"], "dispositions": dict(Counter(i["disposition"] for i in plan["items"])),
               "migrated": evaluate.rate(summary["migrated_assets"], summary["vulnerable_assets"]), "posture": summary}
        endpoints = lab.context(root).get("endpoints", [])
        if endpoints:
            with lab.serve(root, endpoints[0]["config"]) as port:
                probes = {"classical": ["-groups", "X25519", "-sigalgs", validate.CLASSICAL_SIGALGS],
                          "hybrid_kex": ["-groups", "X25519MLKEM768", "-sigalgs", validate.CLASSICAL_SIGALGS],
                          "hybrid_kex_mldsa_cert": ["-groups", "X25519MLKEM768", "-sigalgs", "mldsa65"]}
                row["handshake_bytes"] = {k: {x: h[x] for x in ("read", "written")}
                                          for k, h in ((k, validate.handshake(port, *a)) for k, a in probes.items())}
        return name, row, discovery


def inject(phase):
    def fault(root, current):
        if current == phase:
            (root / "payload/requests.jsonl").write_text("corrupted")

    with tempfile.TemporaryDirectory() as tmp:
        root, _, plan = prepare("P1-tls-model-api", tmp)
        r = execute.migrate(root, plan, planning.approve(plan, "measure.py"), policy, fault=fault)
        return {"phase": phase, "restored": r["service_restored"], "seconds": r["rollback_seconds"]}


names = sorted(p.name for p in (REPO / "lab/pipelines").iterdir())
with ThreadPoolExecutor(4) as pool:
    rows = list(pool.map(migrate, names))
    faults = list(pool.map(inject, [1, 2, 3, 4] * 3))
done, total = (sum(r["migrated"][k] for _, r, _ in rows) for k in ("hits", "total"))
seconds = [f["seconds"] for f in faults]
report = {
    "environment": {"openssl": re.match(r"OpenSSL \S+", openssl.run("version").stdout)[0], "platform": sys.platform,
                    "ssh_server": sshlab.server_kind(), "ssh_ml_dsa": "ssh-mldsa44-ed25519" in sshlab.signatures()},
    "scope": "Lab only. TLS endpoints are openssl s_server started from nginx config, not nginx.",
    "profile": "default", "mode": "hybrid",
    "discovery_dev": evaluate.summarise({n: d for n, _, d in rows})["totals"],
    "migrated_without_manual_work": evaluate.rate(done, total),
    "rollback": {"injected_faults": len(faults), "restored": sum(f["restored"] for f in faults),
                 "median_seconds": statistics.median(seconds), "max_seconds": max(seconds)},
    "pipelines": {n: r for n, r, _ in rows},
}
(REPO / "docs/results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
print(json.dumps(report, indent=1))
