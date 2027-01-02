# post-pipeline

Part 2 of the model security and PQC migration project: find quantum-vulnerable cryptography in a data
pipeline, rank it, plan the change, apply it in a lab, check it with real handshakes, and roll back on failure.

**Research prototype, lab use only.** It uses standardised algorithms through OpenSSL and makes no FIPS-validation claim.
Current results and gaps: [docs/STATUS.md](docs/STATUS.md).

## Setup

Needs Python 3.10+, OpenSSL 3.5+ on `PATH` (or `PQCMIG_OPENSSL`), and the OpenSSH client.

```
python -m pip install -e ".[dev,parser]"
python -m pytest -n 8
```

The `parser` extra (tree-sitter) reads Python, Go and Java properly; without it they fall back to text patterns, which find about half as much.

Tests that need nginx, NATS (`PQCMIG_NATS`) or Java are skipped where those are not installed. Without `sshd`, SSH is tested against a simulated server
(`asyncssh`, in the `dev` and `ssh` extras). `PQCMIG_SSH` picks the ssh client; the one in Windows may lack ML-KEM, so Git's
is used if it is newer. In CI, `PQCMIG_NO_SKIPS=1` turns any skip into a failure.

| Command | What it measures |
|---|---|
| `python scripts/measure.py` | Migration, rollback and message sizes, to `docs/results.json` |
| `python scripts/latency.py` | Handshake latency, to `docs/latency.json` |
| `python scripts/external_eval.py 3` | The scanner against pinned open-source files (sets 1 to 5; downloads them). `--scanner patterns` turns the parser off |
| `python scripts/draw_set.py`, `scripts/label_kit.py` | Draw a new test set and hand it to a person to label ([how](lab/labelling/README.md)). Set 6 is sealed |

## Use

```
pqcmig lab lab/pipelines/P1-tls-model-api out/p1        # lab copy with throwaway keys
pqcmig scan out/p1 --out out/reports                    # CBOM, findings, uncovered files
pqcmig evidence out/p1                                  # dependencies, and with --ssh/--tls HOST, what servers offer
pqcmig plan out/p1 --out out/p1-plan.json               # review this file
pqcmig approve out/p1-plan.json --by "your name"
pqcmig migrate out/p1 out/p1-plan.json                  # validates after every phase
pqcmig rollback out/p1 out/p1/.pqcmig/<run>
```

`scan` is read-only and works on any directory. `migrate` only runs on directories made by `pqcmig lab`.
`evidence` connects only to the hosts you name. List the versions your servers run in `pipeline.yaml`, such as `target: {openssh: "10.7"}`:
plans use only what those versions support.
`plan` options: `--mode hybrid|pq-only`, `--profile default|cnsa2`, `--scorecard <Part 1 JSON>`.

## How it works

| Stage | Module | Notes |
|---|---|---|
| Discover | `discover.py`, `cbom.py` | Every finding cites file and line, and says if the line uses, selects, defines or mentions the algorithm. Files in languages without rules are listed as not covered |
| Python, Go, Java | `syntax.py`, `resolve.py`, `data/crypto_apis.yaml` | Parsed. Names are followed through variables, wrappers and imports to library calls listed in the data file |
| Other languages | `languages.py`, `names.py` | Text patterns |
| Cross-check | `evidence.py`, `data/crypto_packages.yaml` | Dependency lists and running servers, compared with the scan |
| Classify, prioritise | `assess.py` | Formula and weights are in `data/policy.yaml` |
| Plan | `plan.py`, `target.py` | Each finding is `auto`, `residual`, `manual` or `blocked`, with a reason |
| Execute, roll back | `execute.py` | Needs an approval that matches the plan's hash. Snapshot before each phase |
| Systems | `adapters/` | One module each for nginx, OpenSSH, NATS, Kafka, certificates and signing: what it changes, which versions it needs, how it is checked |
| Validate | `validate.py`, `sshlab.py` | Checks what is negotiated over live TLS and SSH, including a downgrade probe and every curve the old config accepted |

Languages with rules: C, C++, Objective-C, C#, Go, Java, Kotlin, Scala, JavaScript, TypeScript, PHP, Python, Ruby, Rust,
Swift, shell. See the status page for how much they miss.

## Part 1 interface

`--scorecard` reads `{"dimensions": {"privacy": {"verdict": "PASS|FAIL|INCONCLUSIVE"}}}`. A privacy `FAIL` raises the
pipeline's data to restricted. In return, `posture.json` supplies the cryptographic posture dimension.
