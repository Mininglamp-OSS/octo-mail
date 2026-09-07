# octo-mail

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25-00ADD8.svg?logo=go&logoColor=white)](go.mod)
[![Protocols](https://img.shields.io/badge/protocols-IMAP4rev2%20%C2%B7%20JMAP%20%C2%B7%20SMTP%20%C2%B7%20REST-informational.svg)](#protocols--surfaces)

**A change-log-centric, multi-tenant, horizontally-scalable mail server kernel, written in Go.**

octo-mail is built around one idea: an **append-only, per-account change-log is the
source of truth**. Mailbox state is a projection of that log; IMAP, JMAP, SMTP, and a
REST API are its consumers; replication and HA simply run the log. Nodes are stateless
and sit on **PostgreSQL + S3**, so the system scales horizontally and isolates tenants
structurally rather than by convention.

Protocol algorithms (DKIM/SPF/DMARC, SMTP/IMAP wire, SASL/SCRAM, DNS) are **reused
unmodified** from [mox](https://github.com/mjl-/mox) as a version-pinned, vendored Go
module — octo-mail contributes the multi-tenant kernel, the storage layer, and the
server surfaces on top.

---

## Table of contents

- [Highlights](#highlights)
- [Protocols & surfaces](#protocols--surfaces)
- [Quick start](#quick-start)
- [Building from source](#building-from-source)
- [Configuration](#configuration)
- [Clients](#clients)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Highlights

- **Change-log spine.** One monotonic per-account sequence drives IMAP
  `MODSEQ`/`CONDSTORE`, JMAP `state`, and `QRESYNC VANISHED` from a single ordered
  source — the same replay renders every surface consistently and powers cross-node
  notification and replication.
- **Structural multi-tenancy.** Tenant isolation is enforced at the type level
  (compile-time object-reachability), not by runtime filters — an account handle can
  only ever reach its own data.
- **Stateless, horizontally scalable.** No node owns state or the queue. Per-account
  `pg_advisory_xact_lock` serializes writes within an account while keeping all
  accounts fully parallel (tables partitioned by `account_id`).
- **PostgreSQL + S3.** Native schema with `account_id` partitioning; message bodies are
  content-addressed in S3-compatible object storage (SigV4, ranged GET).
- **Production mail flow.** Inbound authentication (SPF/DKIM/DMARC/iprev/DNSBL) with
  reputation, greylisting, a deployment-wide Bayesian junk baseline, and
  per-mailbox exact-sender allowlists; an append-only
  outbound queue with leased delivery, exponential backoff, DANE/MTA-STS, RFC 3461
  DSNs, and auto-suppression on hard bounce.
- **Operable by default.** Prometheus metrics, leader election with crash failover,
  DMARC/TLS-RPT report ingestion, ACME/autotls, and privilege-separated port binding.

## Protocols & surfaces

| Surface | Details |
|---|---|
| **IMAP4rev2 / rev1** | CONDSTORE, QRESYNC, REPLACE, COMPRESS, METADATA, BINARY, UIDONLY, QUOTA, IDLE, NOTIFY, ESEARCH, SORT, THREAD, OBJECTID, CATENATE, URLAUTH, and more |
| **JMAP** (RFC 8620/8621) | Email / Mailbox / Thread / Identity / SearchSnippet / EmailSubmission / VacationResponse; multi-mailbox model; EventSource push |
| **SMTP** | SPF/DKIM/DMARC/DNSBL auth, DANE/MTA-STS outbound, SIZE/PIPELINING/8BITMIME/CHUNKING/BURL/DSN/FUTURERELEASE |
| **REST WebAPI** (`/webapi/v0`) | Resource-oriented HTTP/JSON for programmatic mail: messages (list/get/raw/send/reply/reply-all/forward/flag/delete), threads, drafts, mailboxes, suppressions. Account-scoped API-key auth (`Authorization: Bearer omk_…`); message ids (`E<n>`) shared with JMAP |
| **SASL** | SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (TLS channel binding) on IMAP and SMTP submission |
| **Webmail** | Browser client (strict TypeScript → compiled JS → `go:embed`) |

## Quick start

The fastest way to see a full stack — octo-mail + PostgreSQL + MinIO (S3) — is Docker
Compose:

```sh
printf 'OCTO_MAIL_AUTO_REPLY_CHAIN_KEY=%s\n' "$(openssl rand -hex 32)" > .env
docker compose up -d --build
```

The generated key authenticates Agent-to-Agent automatic-reply chain metadata and
must remain stable across restarts and replicas. If an existing `.env` contains other
settings, add the variable instead of overwriting the file. Set
`OCTO_MAIL_AUTO_REPLY_MAX_COUNT=0` only when explicitly disabling this protection.

This publishes SMTP `2525`, submission `5587`, IMAP `1143`, JMAP + webmail `8090`, and
admin + `/metrics` + `/healthz` `8091` on localhost.

Provision a tenant, domain, account, and address through the admin API, then mint an
account API key and drive the REST surface:

```sh
ADMIN=http://localhost:8091
TOKEN=e2e-admin-token   # docker-compose dev token; change for any real deployment

curl -s -XPOST $ADMIN/admin/tenants   -H "Authorization: Bearer $TOKEN" -d '{"name":"acme"}'
curl -s -XPOST $ADMIN/admin/domains   -H "Authorization: Bearer $TOKEN" -d '{"tenant_id":1,"domain":"acme.test"}'
curl -s -XPOST $ADMIN/admin/accounts  -H "Authorization: Bearer $TOKEN" -d '{"tenant_id":1,"name":"alice"}'
curl -s -XPOST $ADMIN/admin/addresses -H "Authorization: Bearer $TOKEN" -d '{"tenant_id":1,"domain":"acme.test","localpart":"alice","account":"alice"}'

# Mint an account-scoped API key (omk_…); the secret is shown once.
KEY=$(docker compose exec -T octo-mail octo-mail apikey create alice@acme.test cli | grep -o 'omk_[a-z0-9_]*')

# Use the REST WebAPI.
curl -H "Authorization: Bearer $KEY" http://localhost:8090/webapi/v0/mailboxes

# Offline model maintenance only. Normal startup does not train from raw
# messages; it imports the bundled aggregate package when the shared model is
# empty.
docker compose cp ./corpus octo-mail:/tmp/junk-corpus
docker compose exec -T octo-mail octo-mail junk train-global ham /tmp/junk-corpus/ham
docker compose exec -T octo-mail octo-mail junk train-global spam /tmp/junk-corpus/spam
```

Evaluate the model against a frozen holdout set through the same read-only path
used in production:

```bash
docker compose exec -T octo-mail octo-mail junk evaluate-global \
  /tmp/junk-corpus/eval/ham /tmp/junk-corpus/eval/spam \
  --json /tmp/junk-evaluation.json --csv /tmp/junk-evaluation.csv

# Export aggregate counters for a custom build.
docker compose exec -T octo-mail octo-mail junk export-global \
  custom-v1 /tmp/shared-junk-v1.csv.gz
```

When the holdout uses `ham/{zh,en,mixed}` and `spam/{zh,en,mixed}`, the report
also groups results by language. It reports per-message probability, Ham false
positives, Spam recall, and a candidate zero-Ham-error threshold. A model with
fewer than 200 samples in either class remains inactive.

The repository includes a default package at
`junkfilter/models/shared-junk-v1.csv.gz`. It contains SHA-256 feature
identifiers and aggregate Ham/Spam counts, not raw messages. At startup, an
empty shared model imports it once; an existing shared model is never
overwritten.

Deployments upgrading with an existing shared model should retrain it from raw
samples in a separate empty database rather than relabel pre-upgrade samples in
place, because deployment-wide identity-header features are no longer used. A
custom package must replace the embedded file before rebuilding the binary.
Keep shared classification disabled during that process when needed. The
offline `junk evaluate-global` command remains available while runtime
classification is disabled and reports that runtime state separately.

`OCTO_MAIL_SHARED_JUNK_ENABLED` defaults to `1`. Set it to `0` to skip default
model import and shared Bayesian content classification without deleting stored
model data. `OCTO_MAIL_SHARED_JUNK_THRESHOLD` defaults to `0.9999`. Shared
content and sender-reputation signals may route accepted mail into Junk, but
never reject or delete it. Before release, calibrate the threshold with
representative holdout mail, especially verification and security notifications.
Invalid shared-junk switch or threshold values fail startup instead of silently
falling back to another routing configuration.

> **Note.** The Compose file ships throwaway development credentials
> (`e2e-admin-token`, `minioadmin`). They are for local evaluation only — never reuse
> them in a real deployment.

## Building from source

Requires **Go 1.25+**. Dependencies are vendored, so the build is offline and
self-contained (`go build` uses `-mod=vendor` automatically).

```sh
make build          # compile the webui, then build ./... (CGO_ENABLED=0 static binary)
make test           # go test -p 1 ./... — needs a PostgreSQL (see below)
make vet && make fmt
```

Run a node directly:

```sh
go run ./cmd/octo-mail serve      # 12-factor env config; see cmd/octo-mail/config.go
```

Tests run against **real** PostgreSQL and MinIO plus the unmodified upstream protocol
clients; use `-p 1` because packages share a single test database (default DSN
`postgres://…@localhost:55432`, override with `OCTO_MAIL_DSN`).

To bump a dependency: `go get <mod>@<ver> && go mod tidy && go mod vendor`.

## Configuration

octo-mail is configured entirely through environment variables (12-factor); there is no
config file. The authoritative list lives in
[`cmd/octo-mail/config.go`](cmd/octo-mail/config.go). The essentials:

| Variable | Purpose |
|---|---|
| `OCTO_MAIL_DSN` | PostgreSQL connection string (**required**) |
| `OCTO_MAIL_HOSTNAME` | Server hostname (HELO / Message-ID / TLS) |
| `OCTO_MAIL_S3_ENDPOINT` / `_REGION` / `_BUCKET` / `_ACCESS` / `_SECRET` | S3-compatible blob store using a pre-provisioned bucket; falls back to `OCTO_MAIL_BLOB_DIR` for local FS |
| `OCTO_MAIL_S3_PREFIX_PATH` | Optional slash-delimited object-key prefix inside the S3 bucket; empty preserves the existing key layout |
| `OCTO_MAIL_S3_FORCE_PATH_STYLE` | S3 addressing mode: `1` (default) keeps the bucket in the path; `0` puts it in the hostname |
| `OCTO_MAIL_SMTP_ADDR` / `_SUBMISSION_ADDR` / `_IMAP_ADDR` / `_JMAP_ADDR` / `_ADMIN_ADDR` | Listen addresses per surface |
| `OCTO_MAIL_OUTBOUND_RELAY_ADDR` / `_USERNAME` / `_PASSWORD` | Optional authenticated outbound SMTP relay; all three are required together and the address must use implicit TLS port `465` |
| `OCTO_MAIL_ADMIN_TOKEN` | Bearer token guarding the admin API |
| `OCTO_MAIL_NODE_ID` | Unique node identity for HA leader election |
| `OCTO_MAIL_GATEWAY_SECRET` | Shared secret used to verify OCTO Gateway identity assertions; at least 32 bytes |
| `OCTO_MAIL_AGENT_MAILBOX_DOMAIN` | Tenant-owned domain assigned to newly registered Agent mailboxes |
| `OCTO_MAIL_AUTHORIZATION_URL` | Public OCTO browser URL for Agent mailbox device authorization |
| `OCTO_MAIL_OUTBOUND_REVIEW_TERMS` | Comma-separated terms that route matching Agent sends to an owner-review Draft; empty disables keyword review |
| `OCTO_MAIL_AUTO_REPLY_MAX_COUNT` | Maximum authenticated Agent automatic replies in one chain; defaults to `4`, `0` disables the limit |
| `OCTO_MAIL_MAX_AGENT_MAILBOXES_PER_OWNER_SPACE` | Total explicitly registered Agent mailboxes per owner in one OCTO Space; the internal gateway default does not count; defaults to `2` |
| `OCTO_MAIL_AUTO_REPLY_CHAIN_KEY` | Deployment-wide HMAC key for automatic-reply chain metadata; at least 32 bytes and required while the limit is enabled |

`OCTO_MAIL_S3_BUCKET` must exist before octo-mail starts. octo-mail does not send
`HeadBucket` or `CreateBucket` requests; bucket creation and bucket-level policy
belong to deployment infrastructure. Its S3 identity only needs object
`s3:GetObject`, `s3:PutObject`, and `s3:DeleteObject` permissions under the
configured prefix (or the bucket's object keys when no prefix is set).
At startup, octo-mail performs a read-only `GetObject` for an absent sentinel
under that prefix. `NoSuchKey` confirms access. AWS S3 can instead return
`AccessDenied` for the absent sentinel when the identity has object permissions
but no `s3:ListBucket`; octo-mail logs a warning and continues in that case so
bucket-level permission is not required. Invalid credentials or signatures, a
missing bucket, and transport failures still stop startup.

Path-style addressing remains the default for compatibility with existing
MinIO deployments. Providers that require virtual-hosted-style requests, such
as Tencent Cloud COS, use the same S3 configuration with path style disabled;
the endpoint remains the provider endpoint and does not include the bucket:

```sh
OCTO_MAIL_S3_ENDPOINT=https://cos.ap-shanghai.myqcloud.com
OCTO_MAIL_S3_REGION=ap-shanghai
OCTO_MAIL_S3_BUCKET=<bucket-appid>
OCTO_MAIL_S3_FORCE_PATH_STYLE=0
```

`OCTO_MAIL_S3_PREFIX_PATH` accepts values such as `mail/prod` or
`/mail/prod/`; each slash-delimited segment may contain only ASCII letters,
digits, `.`, `_`, and `-`. Outer slashes are removed before object keys are
generated.

Changing this value is an offline storage migration; octo-mail does **not** move
existing objects. Stop all octo-mail writers and projection workers before
copying or moving the objects, switch every node to the new prefix together,
and resume traffic only after verifying the new object paths. Do not roll this
change through an HA deployment: old- and new-prefix nodes must never overlap.

If a projection worker runs while the prefix is wrong or mixed, messages whose
summaries have not yet been folded can be marked folded while their subject,
sender, recipients, preview, and search metadata are permanently cleared.
Restoring the old prefix or moving objects back later does not automatically
repair that metadata.

Anti-abuse, queue, ACME, and deliverability knobs (`OCTO_MAIL_REJECT_DMARC`,
`OCTO_MAIL_GREYLIST`, `OCTO_MAIL_QUEUE_BACKOFF`, `OCTO_MAIL_ACME_HOSTS`, …) are
documented alongside their defaults in `config.go`.

### Outbound SMTP relay on TCP 465

By default, octo-mail delivers queued messages directly to each recipient
domain's MX over TCP 25. Cloud environments that block outbound TCP 25 must
configure a third-party SMTP relay. In particular, Tencent Cloud CVM documents
using a third-party mail service on port 465:
<https://cloud.tencent.com/document/product/213/106640>.

Configure the provider's fixed SMTP hostname and client credential on every
octo-mail node:

```sh
OCTO_MAIL_OUTBOUND_RELAY_ADDR=smtp.example.com:465
OCTO_MAIL_OUTBOUND_RELAY_USERNAME=<smtp-account>
OCTO_MAIL_OUTBOUND_RELAY_PASSWORD=<smtp-client-password>
```

All three values are one configuration unit; partial configuration stops
startup. Relay mode connects using implicit TLS before any SMTP bytes, verifies
the provider certificate, and authenticates with PLAIN or LOGIN only inside the
TLS connection. It sends the existing MAIL FROM, RCPT TO, DATA, DKIM, and VERP
values through that relay; recipient MX, MTA-STS, DANE/TLSA, and the local egress
IP pool are not used. `OCTO_MAIL_EGRESS_POOL=1` therefore cannot be combined
with a fixed relay.

The selected provider must authorize the deployment's sender/envelope domains
and addresses (including the configured bounce/VERP domain when enabled).
Removing the relay variables restores direct MX delivery; on Tencent Cloud that
path remains unavailable while outbound TCP 25 is blocked.

### Agent Mail Draft command boundary

An `omb_` Agent credential may prepare a versioned Agent Draft and explicitly
update, send, or delete that Draft. Update and send of an Agent-prepared Draft
require the current positive `draftVersion`; stale versions fail with
`draft_version_conflict`. The credential may also send an ordinary human-authored
Draft that the caller explicitly selected, using its immutable Email id without
`draftVersion`. Explicit selection is a caller-side workflow guarantee: the
client must present the exact current Draft and collect an explicit send request;
the WebAPI does not accept a separate owner-confirmation artifact for this path.
Every Agent-credential Draft send re-evaluates the current outbound policy. These
explicit Draft commands do not depend on the mailbox automation mode;
policy-review Drafts remain owner-only.

The automation mode still controls server-side Agent send intents and background
automation. Deployments must keep the mailbox-scoped `omb_` credential
unavailable to Agent-visible tool inputs, outputs, prompts, and logs; possession
of that credential authorizes the account-scoped Draft operations above.

Browser Gateway assertions remain a separate, single-use identity mechanism.
They bind the browser user, Space, selected mailbox, HTTP method, request URI,
body digest, expiry, and nonce; they do not authorize the Owner-confirmed Draft
automation path.

### Compatibility notes for this release

- Mailbox `TEXT`/`BODY`, JMAP `filter.text`, and WebAPI message search use a
  literal, case-insensitive substring over bounded MIME-decoded search text.
  During the rolling backfill, rows without decoded text retain the previous
  `tsvector` token-search fallback.
- SMTP replies in the 5xx class are treated as permanent delivery failures and
  produce the normal failure result instead of being retried as transient.
- RFC 8620 discovery is available at `/.well-known/jmap` in addition to the
  compatibility `/jmap/session` endpoint.

The `octo-mail` binary also exposes operational subcommands:
`serve`, `passwd`, `apikey`, `gendkim`, `export`, `import`.

## Clients

- **[octo-cli](https://github.com/Mininglamp-OSS/octo-cli)** — the official CLI. Its
  `mail` commands are generated from an OpenAPI spec and target the REST WebAPI, using
  an `omk_…` account key as the bearer credential
  (`octo mail send|list|get|reply|flag|…`).
- **Any JMAP or IMAP client** — standard clients work directly against ports `8090`
  (JMAP) and `143`/`1143` (IMAP) with SCRAM-SHA-256 credentials.
- **Webmail** — the embedded browser client is served under `/webmail`.

## Architecture

The top-level directory tree mirrors the architecture — reading `ls` is reading the
design. See **[docs/architecture.md](docs/architecture.md)** for the full write-up of
the change-log spine, the single-writer concurrency model, and the boundary between
what the log owns (ordering and change notification) and what the projection tables own
(content).

## Project layout

```
cmd/          single stateless node binary (serve + operational subcommands)
core/         source-of-truth interfaces (store) + tenant-isolation contracts (directory)
storage/      core implemented on PostgreSQL (schema, change-log, projections) + S3/FS blobs
projection/   read-only materialized-view workers (FTS, threads), rebuildable from messages
protocol/     one package per surface, bound only to core: imapd · jmapd · smtpd · webapi
mailflow/     inbound pipeline, submission, outbound queue, autoreply, deliverability
security/     auth (argon2id + SCRAM), ACME/autotls, privilege separation
ops/          Prometheus metrics, HA leader election, report ingestion, admin API, mbox tools
webui/        browser webmail (TypeScript → compiled JS → go:embed)
junkfilter/   deployment-wide Bayesian junk baseline + mailbox sender allowlist
docs/         architecture documentation
```

Dependencies flow one way: `protocol → core interfaces → storage implementation →
substrate (PostgreSQL/S3)`. Code above the interface line has no knowledge of Postgres
or S3; the substrate has no knowledge of IMAP.

## Contributing

Contributions are welcome. Please open an issue to discuss substantial changes
before sending a pull request, and see **[CONTRIBUTING.md](CONTRIBUTING.md)** for
the full workflow. Before submitting:

```sh
make fmt && make vet && make test
```

Keep changes consistent with the surrounding code and the architectural
boundaries described above (protocol packages depend on `core` interfaces only,
never on `storage`).

## Security

Please **do not** file public issues for security vulnerabilities. See
**[SECURITY.md](SECURITY.md)** — report privately via
[GitHub security advisories](https://github.com/Mininglamp-OSS/octo-mail/security/advisories/new).

## License

octo-mail is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).

It reuses the [mox](https://github.com/mjl-/mox) protocol libraries under the MIT
License; third-party attributions are recorded in [NOTICE](NOTICE), and each vendored
module retains its upstream license under `vendor/`.
