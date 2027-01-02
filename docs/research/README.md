# Research notes, 2027-01-02

What the literature says about this project. Every paper is listed with a one-line takeaway in [papers.tsv](papers.tsv).

**How deeply each was read.** `P`: selected passages of the full text (results, limits, method). `A`: abstract or opening page
only. No paper was read end to end. Ids like `2025/684` are on ePrint (`https://eprint.iacr.org/2025/684`); that site refused
automated PDF downloads, so only abstracts were read. Most are preprints without peer review, so recheck a figure in the paper before citing it.

To search the full texts, run `python scripts/fetch_papers.py`, then `grep -ri "your term" out/papers/*.txt`.

## What should change here

1. **The SSH check can miss a lost algorithm.** `_ssh_live` in `validate.py` connects with one modern client that offers only the
   first configured algorithm. Shipped clients fall into separate groups: Go's has ML-KEM but not NTRU Prime, and OpenSSH 8.9-9.7
   the reverse ([2609.07849](https://arxiv.org/abs/2609.07849)). Confirmed here with OpenSSH 9.6: a config of
   `sntrup761x25519-sha512@openssh.com,curve25519-sha256` passes all three checks, though an ML-KEM-only client would get classical
   key exchange. The built-in policy lists both, so its plans are not affected; an edited policy could be.
   *Fix: one probe per PQ family, each also offering classical, and fail if a family is missing.*

2. **The extra TLS round trip probably starts below 14.6 KB.** STATUS.md blames the ML-DSA chain's size (about 16 KB). That fits,
   but OpenSSL's writes leave part-filled segments, so in one study a 13,165-byte server flight already stalled
   against a 14,480-byte window ([2612.12600](https://arxiv.org/abs/2612.12600)). Trimming the chain to just under 14.6 KB may not
   help. The exact point depends on the setup.
   *Fix: sweep certificate size in the 40 ms CI job and report where the step falls.*

3. **Signatures need a different clock from secrecy.** The score uses `validity_years` for signatures. Exposure really lasts until
   the last verifier stops accepting the classical key, which in past transitions came years after the replacement or never
   ([2612.11354](https://arxiv.org/abs/2612.11354)). That matters most for P4 (artifact signing).
   *Fix: add an acceptance-window field for signing assets, and report classical trust removed as well as PQ added.*

4. **One `crqc_year` hides too much.** 2035 is one point in a wide range. One forecast gives about 1 in 6 by 2035 and 60% by 2050
   ([2606.14484](https://arxiv.org/abs/2606.14484)). Others plan for 2029, and estimates for elliptic curves have
   fallen faster than for RSA ([2603.28846](https://arxiv.org/abs/2603.28846), [2603.28627](https://arxiv.org/abs/2603.28627)).
   *Fix: score at 2030, 2035 and 2040 and show which rankings change. Consider an earlier date for elliptic curves.*

5. **Say which success rate is meant.** Finding 80 of 100 assets and migrating 76 is 95% of those found but 76% of the total
   ([2612.11211](https://arxiv.org/abs/2612.11211)). STATUS.md already uses the stricter kind for the lab (28/106). It should
   say so, and not carry that figure over to code where recall is 77%.

6. **The scanner stays silent about things it cannot read.** A damaged certificate, a password-protected private key, and an nginx
   config with TLS on but no `ssl_ecdh_curve` all give no finding and are not listed as uncovered (tried here, OpenSSL 3.0.13).
   The same silence hid both ML-DSA certificates from another tool, and that study found library defaults had
   turned on hybrid key exchange with nothing in the config to show it ([2612.35590](https://arxiv.org/abs/2612.35590)).
   *Fix: list unreadable keys and certificates as uncovered, and report "key exchange set by library default" as its own finding.*

## Is the scanner's 77% recall bad?

It is in line with similar tools, but these tests differ in code, labels and counting, so this is not a ranking.

| Tool | Method | Precision | Recall | Tested on |
|---|---|---|---|---|
| This project, held-out run 4 | Text patterns | 86% | 77% | 20 application files |
| Crypsy ([2608.04857](https://arxiv.org/abs/2608.04857)) | Rules | 87% | 66% | Synthetic, per occurrence |
| CBOMkit (same paper) | Rules | 84% | 54% | Go part of the same set |
| Cryptoscope ([2503.19531](https://arxiv.org/abs/2503.19531)) | Data-flow analysis | 97% | 92% (98% with partial matches) | Seven open-source projects, authors' labels |
| Parfait ([2007.06122](https://arxiv.org/abs/2007.06122)) | Data-flow analysis | 87% | 98% | Java misuse benchmark, a different task |

- The tools that follow values between functions do best. This supports the first item under "Next" in STATUS.md, and suggests a
  syntax parser alone is not enough: the misses are names passed through variables and wrappers, which need constant propagation.
- Counting matters. 43 of Crypsy's 67 misses were differences in what counts as one asset, and its recall per component is 96%.
  Report both per line and per component.
- Test sets not labelled by us: the 16-server testbed with 108 known answers ([2612.35590](https://arxiv.org/abs/2612.35590)) is the
  best match. Also CryptoAPI-Bench for Java wrappers ([2112.04037](https://arxiv.org/abs/2112.04037)), and possibly
  Crypsy's set and the 8,443 public nginx configs ([2605.17955](https://arxiv.org/abs/2605.17955)). Availability and licences were not checked.

## Evidence for each lab pipeline

| Pipeline | What the papers add |
|---|---|
| P1 TLS API | Keep SLH-DSA out of the leaf: about 1.4 s per handshake in one test ([2604.06100](https://arxiv.org/abs/2604.06100)). Merkle tree certificates are the main way to shrink the flight ([2604.24869](https://arxiv.org/abs/2604.24869)). On 100 ms links hybrid key exchange added no stall, but larger ML-DSA chains cost 100-200 ms ([2612.48965](https://arxiv.org/abs/2612.48965)) |
| P2 object store | Per-object ML-KEM cost 4-5% throughput, only when the client CPU was full, plus 1,056 bytes an object ([2610.21457](https://arxiv.org/abs/2610.21457)). Old versions and backups stay classical unless handled ([2612.09285](https://arxiv.org/abs/2612.09285)) |
| P3 messaging | No Kafka or NATS measurement found, only small MQTT tests. Measuring either would be new |
| P4 signing | Sigstore-style model signing exists ([2505.22778](https://arxiv.org/abs/2505.22778)). Test signatures against a second implementation: 12 of 160 migrated signers passed only their own check ([2512.12989](https://arxiv.org/abs/2512.12989)). Ours signs and verifies with the same OpenSSL |
| P5 agent tools | 40.55% of 7,973 remote MCP servers had no authentication ([2605.22333](https://arxiv.org/abs/2605.22333)), so check for that before signature algorithms. ML-DSA-65 ID tokens exceed the 4,096-byte cookie limit ([2612.40065](https://arxiv.org/abs/2612.40065)) |
| P6 SSH | 45.2% of scanned SSH hosts support PQ, mostly NTRU Prime ([2611.09703](https://arxiv.org/abs/2611.09703)). Strict key exchange is often wrong ([2509.10895](https://arxiv.org/abs/2509.10895)), and our checks do not test it |

For Part 1's privacy check: aggregate membership scores can mislead, because a text-only baseline reached AUC 0.97 on one common
benchmark ([2608.00144](https://arxiv.org/abs/2608.00144)). Strong canaries ([2503.06808](https://arxiv.org/abs/2503.06808)) plus
direct extraction tests are the better design.

No paper read here reports a break of ML-KEM or ML-DSA at standard parameters. The machine-learning attacks listed work on
small or sparse-secret versions. Implementations are another matter: several papers recover keys through power or timing leaks
(for example [2612.26575](https://arxiv.org/abs/2612.26575) and [2024/1049](https://eprint.iacr.org/2024/1049)), so keep crypto libraries patched.
