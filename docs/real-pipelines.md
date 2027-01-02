# Real pipelines to test on

Researched 2027-01-02. 19 public repositories were cloned and searched by keyword. **The scanner was not run on any of
them**, so they can still serve as a held-out set. Label first, then run once (see [STATUS.md](STATUS.md)).
None of these repositories is in `lab/external-1..3.yaml`.

Large companies rarely publish production configuration. The best real configuration comes from Wikimedia, the UK government
and the Python Software Foundation. The company repositories are mostly products or demos, and are marked as such.

## Use these

| Repository at commit | What it is | Start with | Covers |
|---|---|---|---|
| `wikimedia/operations-puppet` `200d7c35a315f9b37d5a3dd74d513eda1fe621f1` | Production configuration for Wikipedia's servers | `modules/profile/manifests/cache/haproxy.pp`, `modules/wmflib/lib/puppet/parser/functions/ssl_ciphersuite.rb`, `modules/kafkatee/manifests/instance.pp`, `modules/confluent/templates/kafka/server.properties.erb`, `modules/gitlab/manifests/ssh.pp`, `modules/ssh/templates/sshd_config.erb`, `hieradata/common/profile/pki/root_ca.yaml` | P1, P3, P6 |
| `alphagov/govuk-infrastructure` `f788631f0b8834de3ab366662eeaf59afd27702e` | Production Terraform for GOV.UK | `terraform/deployments/ecr/signing-key.tf`, `terraform/deployments/mobile-backend/signing-key.tf`, `terraform/deployments/cloudfront/main.tf`, `terraform/deployments/govuk-publishing-infrastructure/amazonmq.tf`, `.github/workflows/build-and-push-image.yml` | P4, P1 |
| `confluentinc/cp-demo` `13657d7ce5a51a83bfdd3839e14c23bce8218d08` | Confluent's Kafka demo, not production. Runs in Docker Compose | `docker-compose.yml`, `scripts/env.sh`, `scripts/security/certs-create-per-user.sh` | P3 |
| `letsencrypt/boulder` `99f7d7c34c5c78db72b027f7f10468d0cfa9a0df` | The software behind the Let's Encrypt CA | `goodkey/good_key.go`, `cmd/ceremony/rsa.go`, `cmd/ceremony/ecdsa.go`, `cmd/ceremony/key.go`, `test/certs/*-ceremony-*.yaml` | P4 |
| `python/psf-salt` `4ce60d84f1d07fc732d1823b31c2180cf5f7fe97` | Production configuration for python.org services | `pillar/base/tls.sls`, `salt/haproxy/config/haproxy.cfg.jinja`, `salt/hg/config/*.apache.conf.jinja`, `salt/nginx/config/fastly_params.jinja`, `salt/_extensions/pillar/ca.py`, `salt/backup/server/init.sls` | P1, P6 |
| `Netflix/lemur` `3a3c2c201d42db0eed06e79297eb8dc252c39288` | Netflix's certificate manager | `docker/nginx/default-ssl.conf`, `lemur/common/utils.py`, `lemur/auth/service.py` | P1, P5, Python |
| `uber/kraken` `023b8733d761f5c89d68936163a5a489da09e70b` | Uber's container image distributor | `nginx/config/base.go` (nginx config inside Go), `core/infohash.go` | P1 |
| `spiffe/spire` `95d334553298698cdc30d3d96dc0c2d35a329c33` | Workload identity product | `pkg/common/tlspolicy/tlspolicy.go`, `conf/server/server_full.conf` | P5 |

Licences: Apache-2.0 for cp-demo, Lemur, Kraken and SPIRE; MPL-2.0 for Boulder; MIT for psf-salt and
govuk-infrastructure. Wikimedia is mostly Apache-2.0 but marked per file, and `hieradata/` states no licence. As with the existing
sets, fetch by commit and do not copy files into this repo.

## Reference answers for the planner

- **Wikimedia** puts the old and new states in one file. `haproxy.pp` lines 311-319 choose between `X25519, P-256`
  (classical), `SECP384R1, X25519MLKEM768, ...` and `X25519MLKEM768, SECP384R1, ...`. The comment calls it a selective rollout.
- **Wikimedia** `ssl_ciphersuite.rb` line 189 offers `X25519MLKEM768:X25519:prime256v1` for nginx. The colon form is the silent
  downgrade described in STATUS.md, for a client whose first key share is X25519. Inferred from the file, not tested.
- **SPIRE** has a `RequirePQKEM` option, and **Boulder**'s `good_key.go` already handles ML-DSA public keys.

## Scanner gaps to expect

Found with made-up snippets, not with these repositories:

| Input | Result |
|---|---|
| Puppet `$curves = ['X25519', 'P-256']` and `$ciphers = '...'` | Missed |
| Terraform `min_tls_version = "TLS1_0"` | Missed |
| Jinja `ssl_ciphers {{ pillar[...] }};` | No finding, and the file is not listed as uncovered |

The last one matters most: an unresolved template looks clean. `.pp`, `.erb`, `.sls`, `.jinja` and `.tf` files all go through
the generic configuration rules. Fixing these before the next held-out run is fine, as long as nobody tunes on the files above.

`pqcmig migrate` needs a lab directory with rendered configs, so templates must be rendered first.

## Looked at and dropped

| Repository | Why |
|---|---|
| `mozilla/gcp-ingestion`, `GoogleCloudPlatform/microservices-demo`, `airbnb/streamalert`, `linkedin/cruise-control`, `stripe/smokescreen` | Real pipelines or services, but 0 to 4 relevant lines outside dependency files and rule data. Use one as a "should be silent" check |
| `kubernetes/k8s.io` | Large, but almost all matches are audit dumps |
| `cloudflare/cfssl`, `sigstore/fulcio`, `guacsec/guac` | Crypto or signing tools, like sets 1 and 2 |
| `mozilla-services/autopush-rs` | Four files with matches |
| `alphagov/govuk-puppet` | Last commit January 2024, and it contains private key blocks in its Vagrant data |

No good public match was found for P2 (object store) or for NATS.

## Published benchmarks

[Cryben](https://arxiv.org/abs/2608.04857) (August 2026) has 197 labelled occurrences in Go, Ruby and nginx. It is synthetic, so it
complements these repositories rather than replacing them. Its labels were not made by this project, which helps with the
labelling gap in STATUS.md. The paper links the data on OSF; the download and its licence were not checked.
