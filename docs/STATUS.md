# Part 2 status, 2026-12-31

Measured with OpenSSL 3.5.7 on Windows. Raw numbers: [results.json](results.json) (rerun with `python scripts/measure.py`)
[latency.json](latency.json), and the first run on each unseen set: heldout-run-[1](heldout-run-1.json),
[2](heldout-run-2.json), [3](heldout-run-3.json), [4](heldout-run-4.json).

| Plan metric (section 5.5) | Target | Result | Met |
|---|---|---|---|
| Discovery recall, dev set (tuned on) | 95% | 78/78 in text, 28/28 keys and certificates | Yes |
| Discovery recall, held-out | 85% | **72/93 = 77%** (95% CI 68-85%) | **No** |
| Discovery precision, held-out | 90% | **72/84 = 86%** (95% CI 77-92%) | **No** |
| Plan validity | 100% | 24/24 pipeline, profile and mode combinations | Yes |
| Automated migration success | 85% of assets | **28/106 = 26%** (95% CI 19-36%) | **No** |
| Rollback time | 5 min | 1.5 s worst of 12 injected faults, all restored | Yes, in the lab |
| Data integrity events | 0 | 0; any file changed outside the plan fails the phase | Yes |
| Downgrades that succeed | 0 | 0 on 3 TLS endpoints. SSH cannot prevent them in hybrid mode, see below | TLS only |

Not measured: classification accuracy and priority agreement (both need human labels), throughput and CPU.

## What is behind the two misses

- **Held-out recall.** Each row is a single run on code the scanner had not been tuned on. After it, the misses were fixed
  and that set became a regression set. The scanner has not changed since run 4.

  | Run | Unseen set | Recall | Precision |
  |---|---|---|---|
  | 1 | Own examples (C#, Rust, C, infrastructure) | 29/45 = 64% | 29/29 |
  | 2 | 26 open-source files, mostly crypto libraries | 122/205 = 60% | 122/142 = 86% |
  | 3 | 33 more, mostly crypto libraries | 39/155 = 25% | 39/58 = 67% |
  | 4 | 20 files of application code | 72/93 = 77% | 72/84 = 86% |

  Run 4 has no Python and no labelled C#, Rust, Kotlin, Scala or Swift lines, so it says nothing about those. Code inside
  crypto libraries is likely to do worse, as run 3 did. Lines in a file are not independent, so the intervals are too narrow.
  The code is not the author's, but the labels are. Typical misses: names passed through variables, and wrapper functions.
- **Automated migration.** Every action the planner attempted passed. The denominator is every vulnerable asset, and most
  are application code, KMS keys, JWTs, Kafka and NATS settings that the planner hands to a person. Seven SSH
  key findings are blocked because the OpenSSH release tested has no ML-DSA keys.

## Findings worth keeping

- `X25519MLKEM768:X25519` is a silent downgrade in OpenSSL 3.5: a client whose first key share is X25519 gets X25519,
  though both sides support the hybrid. `X25519MLKEM768/X25519` fixes it. A regression test covers this.
- Hybrid key exchange added 1176 bytes from the client and 1074 from the server; FIPS 203 sizes predict 1184 and 1088
  before framing differences. An ML-DSA-65 chain is the larger cost: P1's server flight grew from 3463 to 15855 bytes.

- **SSH differs from TLS: the client's order decides.** A server in hybrid mode gives a classical-first client classical key
  exchange even when both support ML-KEM. Only changing the client or using pq-only mode stops that. Tested live.

## Latency

Median TLS 1.3 handshake on loopback, 300 each, Windows, one client at a time:

| Handshake | Median | Added (95% CI) |
|---|---|---|
| X25519, RSA certificate | 1.98 ms | |
| X25519MLKEM768, RSA certificate | 2.22 ms | 0.24 ms (0.17-0.30) |
| Same, client sent an X25519 share first (one retry) | 2.50 ms | 0.52 ms (0.43-0.58) |
| X25519MLKEM768, ML-DSA-65 chain | 3.11 ms | 1.13 ms (1.00-1.25) |

Loopback hides round trips. The same handshakes in CI (Linux, OpenSSL 3.5.10), 300 each on loopback and 40 each with 40 ms
of added round trip and 1500-byte packets
([run 53067322418](https://github.com/antvarkey/post-pipeline/actions/runs/53067322418)):

| Handshake | Added, loopback | Added, 40 ms round trip |
|---|---|---|
| X25519MLKEM768, RSA certificate | 0.20 ms | 0.25 ms |
| Same, client sent an X25519 share first (one retry) | 0.31 ms | **40.6 ms** |
| X25519MLKEM768, ML-DSA-65 chain | 0.70 ms | **39.8 ms** |

So the key exchange is nearly free, but a retry or the ML-DSA chain costs one more round trip. For the chain, the likely cause
is its size (about 16 KB) exceeding TCP's usual initial window (about 14.6 KB); this was not confirmed with a packet capture.
If so, a shorter chain or a larger initial window would avoid it.

A whole `ssh host command` showed no measurable difference (69 ms against 70 ms, 20 each).

## Limits

- The migration's own checks use `openssl s_server` started from nginx config. CI also runs the migrated configs on real nginx
  1.26.3 and OpenSSH 10.0 `sshd`, and all pass. MinIO, Kafka and NATS were not run.
- Without `sshd`, as on the Windows development machine, the SSH server is simulated with asyncssh.
- Client certificates and broker certificates are inventoried but not migrated.
- Approval is an audit record, not authentication.
- Capability entries in `policy.yaml` come from web searches on 2026-12-31, mostly secondary sources. Recheck before citing.

## Next

1. Follow names through variables and wrappers (a parser, such as tree-sitter), then a new held-out set labelled by someone else.
2. Docker Compose lab with real MinIO, Kafka and NATS.
3. Human labels for sensitivity and priority ranking.
4. Part 1. This repo was empty, so the closed loop has nothing to connect to yet.
