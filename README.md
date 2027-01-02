# post-pipeline

Part 2 of the model security and PQC migration project: find quantum-vulnerable cryptography in a data
pipeline, rank it, plan the change, apply it in a lab, check it with real handshakes, and roll back on failure.

**Research prototype, lab use only.** It uses standardised algorithms through OpenSSL and makes no FIPS-validation claim.
Current results and gaps: [docs/STATUS.md](docs/STATUS.md).

## Setup

Needs Python 3.10+, OpenSSL 3.5+ on `PATH` (or `PQCMIG_OPENSSL`), and the OpenSSH client.

```
python -m pip install -e ".[dev]"
python -m pytest -n 8
```

Tests that need nginx are skipped where it is not installed. Without `sshd`, SSH is tested against a simulated server
(`asyncssh`, in the `dev` and `ssh` extras). `PQCMIG_SSH` picks the ssh client; the one in Windows may lack ML-KEM, so Git's
is used if it is newer. `PQCMIG_NATS` (the `nats-server` program) and `PQCMIG_KAFKA` (an unpacked Kafka 4.4 folder, with Java 27)
make the NATS and Kafka checks use real brokers; without them OpenSSL stands in. In CI, `PQCMIG_NO_SKIPS=1` turns any skip into a failure.

| Command | What it measures |
|---|---|
| `python scripts/measure.py` | Migration, rollback and message sizes, to `docs/results.json` |
| `python scripts/latency.py` | Handshake latency, to `docs/latency.json` |
| `python scripts/latency.py --sweep --rtt-ms 40` | The certificate size that costs another round trip (needs a delay added first) |
| `python scripts/brokers.py --nats nats-server` | Key exchange on real NATS, MinIO and Kafka, to `docs/brokers.json` |
| `python scripts/external_eval.py 3` | The scanner against pinned open-source files (sets 1 to 5; downloads them) |

## Use

```
pqcmig lab lab/pipelines/P1-tls-model-api out/p1        # lab copy with throwaway keys
pqcmig scan out/p1 --out out/reports                    # CBOM, findings, what was not covered
pqcmig plan out/p1 --out out/p1-plan.json               # review this file
pqcmig approve out/p1-plan.json --by "your name"
pqcmig migrate out/p1 out/p1-plan.json                  # validates after every phase
pqcmig rollback out/p1 out/p1/.pqcmig/<run>
```

`scan` is read-only and works on any directory. `migrate` only runs on directories made by `pqcmig lab`.
`plan` options: `--mode hybrid|pq-only`, `--profile default|cnsa2`, `--scorecard <Part 1 JSON>`.

## How it works

| Stage | Module | Notes |
|---|---|---|
| Discover | `discover.py`, `languages.py`, `names.py`, `prefilter.py`, `cbom.py` | Every finding cites file and line. Unreadable keys, library defaults and languages without rules are listed as not covered |
| Classify, prioritise | `assess.py` | Formula and weights are in `data/policy.yaml` |
| Plan | `plan.py` | Each finding is `auto`, `residual`, `manual` or `blocked`, with a reason |
| Execute, roll back | `execute.py` | Needs an approval that matches the plan's hash. Snapshot before each phase |
| Validate | `validate.py`, `sshlab.py`, `brokers.py` | Checks what is negotiated over live TLS and SSH, including a downgrade probe and every curve the old config accepted |

Languages with rules: C, C++, Objective-C, C#, Go, Java, Kotlin, Scala, JavaScript, TypeScript, PHP, Python, Ruby, Rust,
Swift, shell. Rules are text patterns, not a parser. Constants and imported names are followed within a file, not across files. See the status page for how much they miss.

## Part 1 interface

`--scorecard` reads `{"dimensions": {"privacy": {"verdict": "PASS|FAIL|INCONCLUSIVE"}}}`. A privacy `FAIL` raises the
pipeline's data to restricted. In return, `posture.json` supplies the cryptographic posture dimension.
