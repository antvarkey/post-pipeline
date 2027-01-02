# Research notes, 2027-01-02

What the literature says about this project. Every paper is listed with a one-line takeaway in [papers.tsv](papers.tsv).

**How deeply each was read.** `P`: selected passages of the full text (results, limits, method). `A`: abstract or opening page
only. No paper was read end to end. Ids like `2025/684` are on ePrint (`https://eprint.iacr.org/2025/684`); that site refused
automated PDF downloads, so only abstracts were read. Ids starting `pvldb/` are at
`https://www.vldb.org/<id>.pdf`. Most are preprints without peer review, so recheck a figure in the paper before citing it.

To search the full texts, run `python scripts/fetch_papers.py`, then `grep -ri "your term" out/papers/*.txt`.

## What these papers changed here

All six suggestions from the first round are done. Details and results are in [STATUS.md](../STATUS.md).

| What the papers showed | What was done |
|---|---|
| SSH clients fall into groups: Go's has ML-KEM but not NTRU Prime, OpenSSH 8.9-9.7 the reverse ([2609.07849](https://arxiv.org/abs/2609.07849)) | One live probe per PQ algorithm; losing one fails the check |
| The extra TLS round trip can start below 14.6 KB ([2612.12600](https://arxiv.org/abs/2612.12600)) | Measured in CI: it starts between 12,810 and 13,310 bytes, close to that paper's 13,165 |
| A signature is exposed until the last verifier stops accepting the old key ([2612.11354](https://arxiv.org/abs/2612.11354)) | `acceptance_years` for signing assets. Reporting classical trust *removed* is still open |
| One quantum computer date hides too much: one forecast gives about 1 in 6 by 2035 ([2606.14484](https://arxiv.org/abs/2606.14484)), others plan for 2029 ([2603.28846](https://arxiv.org/abs/2603.28846)) | Scored at 2030, 2035 and 2040; `scan` says if the ranking changes |
| Success can mean "of those found" or "of all" ([2612.11211](https://arxiv.org/abs/2612.11211)) | STATUS.md says 31% is of all lab assets |
| Silence hides unreadable certificates and library defaults ([2612.35590](https://arxiv.org/abs/2612.35590)) | Both are listed as not covered |

## Is the scanner's 69% recall bad?

It is in line with similar tools, but these tests differ in code, labels and counting, so this is not a ranking.

| Tool | Method | Precision | Recall | Tested on |
|---|---|---|---|---|
| This project, held-out run 6 | Text patterns, names followed within a file | 74% | 69% | 71 random files from 24 applications |
| Crypsy ([2608.04857](https://arxiv.org/abs/2608.04857)) | Rules | 87% | 66% | Synthetic, per occurrence |
| CBOMkit (same paper) | Rules | 84% | 54% | Go part of the same set |
| Cryptoscope ([2503.19531](https://arxiv.org/abs/2503.19531)) | Data-flow analysis | 97% | 92% (98% with partial matches) | Seven open-source projects, authors' labels |
| Parfait ([2007.06122](https://arxiv.org/abs/2007.06122)) | Data-flow analysis | 87% | 98% | Java misuse benchmark, a different task |

- The tools that follow values between functions do best. This supports the first item under "Next" in STATUS.md, and suggests a
  syntax parser alone is not enough. Following constants and imported names within a file added about 21 points of recall on unseen code.
- Counting matters. 43 of Crypsy's 67 misses were differences in what counts as one asset, and its recall per component is 96%.
  Report both per line and per component.
- Test sets not labelled by us: the 16-server testbed with 108 known answers ([2612.35590](https://arxiv.org/abs/2612.35590)) is the
  best match. Also CryptoAPI-Bench for Java wrappers ([2112.04037](https://arxiv.org/abs/2112.04037)), and possibly
  Crypsy's set and the 8,443 public nginx configs ([2605.17955](https://arxiv.org/abs/2605.17955)). Availability and licences were not checked.

## Data pipelines: Kafka, Kubernetes, Databricks and Scale AI

Points linked to GitHub or a vendor site come from that vendor's own pages, read on 2027-01-02. The rest are papers, listed in papers.tsv.

**Apache Kafka**

- Delivery is at least once by default. Exactly once holds from Kafka topic to Kafka topic with transactions; writing anywhere else needs
  the other system's help, for example storing the offset with the output
  ([design](https://github.com/apache/kafka/blob/trunk/docs/design/design.md)).
- That guarantee can break across config files. Kafka caps a transaction at 15 minutes by default, so a pipeline that may be down longer
  than about 14 minutes cannot keep it ([2611.31298](https://arxiv.org/abs/2611.31298)). Keep a broker migration's downtime well below that.
- Kafka's documented way to change security is in phases: open a second port, move clients, then close the old one
  ([guide](https://github.com/apache/kafka/blob/trunk/docs/security/incorporating-security-features-in-a-running-cluster.md)). That suits a PQ
  move too, though Java sets the TLS groups for the whole process, so two ports on one broker cannot differ.
- Certificates can be replaced without a restart, but must come from the same authority or clients may fail
  ([broker configs](https://github.com/apache/kafka/blob/trunk/docs/configuration/broker-configs.md)). So moving to an ML-DSA authority
  means adding it to every truststore first.
- Data on disk is not encrypted ([security model](https://github.com/apache/kafka/blob/trunk/docs/security/security-model.md)), so PQ
  TLS does nothing for stored messages.

**Kubernetes**

- Hybrid key exchange has been the default since v1.33, but a v1.32 component talking to a v1.33 one silently drops to classical
  ([blog](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/)). Upgrade both ends, then check what is negotiated.
- TLS groups are set by number (`tlsCurvePreferences`, `--tls-curve-preferences`), and their order is ignored. The scanner now reads these.
- kubeadm can create ML-DSA cluster certificates, and v1.38 kubelets can use them. The API server and etcd must support them too
  ([kubeadm](https://github.com/kubernetes/website/blob/main/content/en/docs/tasks/administer-cluster/kubeadm/kubeadm-certs.md)).
- Secrets are stored unencrypted by default, and base64 is not encryption. The scanner now looks inside them for certificates.
- A CronJob may create two Jobs or none, and a Job may start the same program twice, so the docs ask for idempotent jobs
  ([CronJob](https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/workloads/controllers/cron-jobs.md)). Any scheduled key rotation must be safe to run twice.
- 90% of 287 open-source Helm applications had a network misconfiguration ([2506.21134](https://arxiv.org/abs/2506.21134)), and over 14% of
  the operators studied could be used to reach across namespaces, including to Secrets ([2507.03387](https://arxiv.org/abs/2507.03387)).

**Databricks**

- Enzyme refreshes pipeline tables incrementally and falls back to a full recompute when it cannot prove the shortcut is right. It is tested by
  comparing both results on random queries ([2603.27775](https://arxiv.org/abs/2603.27775)). The scanner's speed-up was checked the same way.
- Undoing a bad pipeline run is a main use of Delta Lake, which keeps old versions of each table for a set period
  ([paper](https://www.vldb.org/pvldb/vol13/p3411-armbrust.pdf)). Those old files also keep their old encryption, so for P2 re-encrypting the current version is not enough.
- Traffic between worker machines in a cluster is not encrypted by default. In the documented script that turns it on, the shared secret is derived from a
  file that anyone with DBFS access can read ([docs](https://docs.databricks.com/aws/en/security/keys/encrypt-otw)). Fix that before worrying about PQ there.
- Data checks have three outcomes: warn, drop the row, or fail the update. The default only warns, and bad rows are still written
  ([docs](https://docs.databricks.com/aws/en/ldp/expectations)). Our migration checks always fail the phase, which is the right choice for security.
- No Databricks statement on post-quantum TLS was found in the pages read. A search there was not exhaustive.
- An access policy can be installed correctly and still decay later, for example when a table is rebuilt
  ([2612.14398](https://arxiv.org/abs/2612.14398), not by Databricks, but tested on it). The same goes for a PQ config: recheck it after upgrades.

**Scale AI**

- Its [list of papers](https://labs.scale.com/papers) has none on building data pipelines. The closest is its "Science of Data" group, about making and checking training data.
- For synthetic data, the best method depends on budget: new answers to existing questions when it is small, new questions when it is larger
  ([2409.19759](https://arxiv.org/abs/2409.19759)).
- The useful lesson is about test data. Models scored up to 8% lower on a fresh copy of a well-known maths benchmark
  ([2405.00332](https://arxiv.org/abs/2405.00332)), and SWE-Bench Pro keeps 12 repositories private to catch overfitting
  ([2509.16941](https://arxiv.org/abs/2509.16941)). Agents that can search the web found the answers to about 3% of some benchmarks' questions
  ([2508.13180](https://arxiv.org/abs/2508.13180)). Our scanner needs the same: a fresh set, labelled by someone else.
- For P5: 63% of diagnosed agent failures on real MCP servers were reasoning errors, not tool-call errors
  ([2602.00933](https://arxiv.org/abs/2602.00933)). Agents are much easier to hijack while asking the user a question: attack success rose from 1.8% to
  34% for one model ([2605.17324](https://arxiv.org/abs/2605.17324)). And models that refuse harmful requests in chat often comply as browser agents
  ([2410.13886](https://arxiv.org/abs/2410.13886)).

## Evidence for each lab pipeline

| Pipeline | What the papers add |
|---|---|
| P1 TLS API | Keep SLH-DSA out of the leaf: about 1.4 s per handshake in one test ([2604.06100](https://arxiv.org/abs/2604.06100)). Merkle tree certificates are the main way to shrink the flight ([2604.24869](https://arxiv.org/abs/2604.24869)). On 100 ms links hybrid key exchange added no stall, but larger ML-DSA chains cost 100-200 ms ([2612.48965](https://arxiv.org/abs/2612.48965)) |
| P2 object store | Per-object ML-KEM cost 4-5% throughput, only when the client CPU was full, plus 1,056 bytes an object ([2610.21457](https://arxiv.org/abs/2610.21457)). Old versions and backups stay classical unless handled ([2612.09285](https://arxiv.org/abs/2612.09285)) |
| P3 messaging | No Kafka or NATS measurement found, only small MQTT tests. Our own, including migrated brokers, is in [STATUS.md](../STATUS.md#brokers) |
| P4 signing | Sigstore-style model signing exists ([2505.22778](https://arxiv.org/abs/2505.22778)). Test signatures against a second implementation: 12 of 160 migrated signers passed only their own check ([2512.12989](https://arxiv.org/abs/2512.12989)). Ours signs and verifies with the same OpenSSL |
| P5 agent tools | 40.55% of 7,973 remote MCP servers had no authentication ([2605.22333](https://arxiv.org/abs/2605.22333)), so check for that before signature algorithms. ML-DSA-65 ID tokens exceed the 4,096-byte cookie limit ([2612.40065](https://arxiv.org/abs/2612.40065)) |
| P6 SSH | 45.2% of scanned SSH hosts support PQ, mostly NTRU Prime ([2611.09703](https://arxiv.org/abs/2611.09703)). Strict key exchange is often wrong ([2509.10895](https://arxiv.org/abs/2509.10895)), and our checks do not test it |

For Part 1's privacy check: aggregate membership scores can mislead, because a text-only baseline reached AUC 0.97 on one common
benchmark ([2608.00144](https://arxiv.org/abs/2608.00144)). Strong canaries ([2503.06808](https://arxiv.org/abs/2503.06808)) plus
direct extraction tests are the better design.

No paper read here reports a break of ML-KEM or ML-DSA at standard parameters. The machine-learning attacks listed work on
small or sparse-secret versions. Implementations are another matter: several papers recover keys through power or timing leaks
(for example [2612.26575](https://arxiv.org/abs/2612.26575) and [2024/1049](https://eprint.iacr.org/2024/1049)), so keep crypto libraries patched.
