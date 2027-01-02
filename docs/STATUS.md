# Part 2 status, 2027-01-02

Measured with OpenSSL 3.5.10 and OpenSSH 10.7 on Linux. Raw numbers: [results.json](results.json) (rerun with `python scripts/measure.py`)
[latency.json](latency.json), and the first run on each unseen set: heldout-run-[1](heldout-run-1.json),
[2](heldout-run-2.json), [3](heldout-run-3.json), [4](heldout-run-4.json), [5](heldout-run-5.json), 6 with the [parser](heldout-run-6-parser.json) and with [text patterns](heldout-run-6-patterns.json).

| Plan metric (section 5.5) | Target | Result | Met |
|---|---|---|---|
| Discovery recall, dev set (tuned on) | 95% | 78/78 in text, 28/28 keys and certificates | Yes |
| Discovery recall, held-out, Python, Go and Java (parser) | 85% | **41/70 = 59%** (95% CI 47-69%) | **No** |
| Discovery precision, held-out, same files | 90% | **41/65 = 63%** (95% CI 51-74%); 41/45 = 91% without one file of cipher names | **No** |
| Discovery recall, held-out, other languages (patterns, run 5, all languages) | 85% | 40/73 = 55% (95% CI 43-66%) | **No** |
| Plan validity | 100% | 24/24 pipeline, profile and mode combinations | Yes |
| Automated migration success | 85% of assets | **37/106 = 35%** (95% CI 27-44%) | **No** |
| Rollback time | 5 min | 0.24 s worst of 12 injected faults, all restored | Yes, in the lab |
| Data integrity events | 0 | 0; any file changed outside the plan fails the phase | Yes |
| Downgrades that succeed | 0 | 0 on 3 TLS endpoints and NATS. SSH cannot prevent them in hybrid mode, see below | TLS only |

Not measured: classification accuracy and priority agreement (both need human labels), throughput and CPU.

## What is behind the misses

- **Held-out recall.** Each row is a single run on code the scanner had not been tuned on. After it, the misses were fixed
  and that set became a regression set.

  | Run | Unseen set | Recall | Precision |
  |---|---|---|---|
  | 1 | Own examples (C#, Rust, C, infrastructure) | 29/45 = 64% | 29/29 |
  | 2 | 26 open-source files, mostly crypto libraries | 122/205 = 60% | 122/142 = 86% |
  | 3 | 33 more, mostly crypto libraries | 39/155 = 25% | 39/58 = 67% |
  | 4 | 20 files of application code | 72/93 = 77% | 72/84 = 86% |
  | 5 | 51 files drawn at random from package registries and Apache releases | 40/73 = 55% | 40/86 = 47% |
  | 6 | 35 Python, Go and Java files drawn the same way: **parser** | 41/70 = 59% | 41/65 = 63% |
  | 6 | The same files: text patterns | 21/70 = 30% | 21/49 = 43% |

  **The parser found twice as much as the patterns on the same unseen files**, with better precision, so Python, Go and Java now use it.
  Both scanners and the labels were committed before the run. certbot and Apache MINA SSHD, two of the packages in set 5, had other files in set 2.

  After tuning, the scanner scores as follows. **These are regression scores, not accuracy on new code:**

  | Set | Recall | Precision |
  |---|---|---|
  | 1 | 205/205 | 205/210 = 98% |
  | 2 | 155/155 | 155/159 = 97% |
  | 3 | 93/93 | 93/93 |
  | 4 (run 5) | 70/73 = 96% | 70/72 = 97% |
  | 5 (run 6) | 66/70 = 94% | 66/79 = 84% |

  Run 5 shows how little tuning carries over. Before it, sets 1 to 3 had been brought to 97% or better, yet the scanner from
  before that work also finds 40/73 on set 4. Its precision there was no worse either (40/82, or 40/53 without the table file).
  Expect roughly half to three quarters of the uses in unfamiliar code to be found. What was fixed after run 6 has not been tried on new code.

  29 of run 5's 46 false positives are one file, a table that names every registered TLS suite. Run 5 has no PHP and no
  labelled C#, Rust or TypeScript lines, so it says nothing about finding uses in those. Lines in a file are not independent, so the intervals are too narrow.
  The code is not the author's, but the labels are. Set 6 is drawn and **sealed** for that reason: someone else has to label it
  ([instructions](../lab/labelling/README.md)), and every run of it is logged. Run 6's misses were mostly constructors and constants of libraries
  that are not in the API table.
- **Automated migration.** Every action the planner attempted passed. The denominator is every vulnerable asset, and most
  are application code, KMS keys and JWTs that the planner hands to a person. New here: NATS curve lists (hybrid, 2.12 or later) and old TLS versions
  and DHE suites in Kafka. Kafka's own key exchange needs JDK 27 and stays manual. OpenSSH 10.7
  has ML-DSA keys combined with Ed25519, so `sshd` algorithm lists are now migrated and proven by live logins with the new and
  the old key types. The key files stay manual: someone must create and distribute the new keys. With an older OpenSSH, as in
  CI, or in pq-only mode, where it could lock people out, the lists stay manual too.

## What a plan depends on

- **The target's versions, not the lab's.** `pipeline.yaml` declares them. A plan only uses algorithms those versions know, records
  both, and is refused if the declaration changes or if this machine is too old to check it. Before this, a lab with OpenSSH 10.7 could
  plan an algorithm name that an older `sshd` would refuse to start with. The declaration can be compared with a running SSH server
  (`pqcmig evidence --ssh HOST`); TLS servers do not say their version.
- **Roles.** Each finding says whether the line uses, selects, defines or only mentions an algorithm. Only uses and selections are
  planned. Roles are accurate only where the parser runs; patterns report everything as a use or a selection.

## Findings worth keeping

- `X25519MLKEM768:X25519` is a silent downgrade in OpenSSL 3.5: a client whose first key share is X25519 gets X25519,
  though both sides support the hybrid. `X25519MLKEM768/X25519` fixes it. A regression test covers this.
- Hybrid key exchange added 1176 bytes from the client and 1074 from the server; FIPS 203 sizes predict 1184 and 1088
  before framing differences. An ML-DSA-65 chain is the larger cost: P1's server flight grew from 3463 to 15855 bytes.

- **SSH differs from TLS: the client's order decides.** A server in hybrid mode gives a classical-first client classical key
  exchange even when both support ML-KEM. Only changing the client or using pq-only mode stops that. Tested live.

## Latency

Median TLS 1.3 handshake on loopback, 300 each, Windows with OpenSSL 3.5.7, one client at a time:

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
  1.26.3 and OpenSSH 10.0 `sshd`. The same tests pass here on nginx 1.31.11 and OpenSSH 10.7. NATS settings are checked on a real
  `nats-server` 2.15.4. Kafka settings are checked on a Java 21 TLS server set up the way Kafka does it, not on a broker. MinIO was not run.
- Without `sshd`, as on the Windows development machine, the SSH server is simulated with asyncssh.
- Client certificates and broker certificates are inventoried but not migrated.
- Approval is an audit record, not authentication.
- Capability entries in `policy.yaml` come from web searches on 2026-12-31, mostly secondary sources; the OpenSSH ones were tested on 2027-01-02. Recheck before citing. NATS support was read from its source, releases 2.11.0 to 2.15.4.

## Next

1. Have someone else label set 6, then run it once.
2. Extend the parser to JavaScript and TypeScript, then C#, Rust and Kotlin. Run 6 supports this.
3. Real Kafka and MinIO in the lab.
4. Human labels for sensitivity and priority ranking.
5. Part 1. This repo was empty, so the closed loop has nothing to connect to yet.
