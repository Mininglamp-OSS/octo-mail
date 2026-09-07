# Verification: Shared Junk Baseline and Sender Allowlist

Date: 2026-09-03

## Scope verified

- A deployment-wide Bayesian model is imported transactionally into an empty
  database and reused by every account and server node.
- Runtime IMAP flag changes do not write account-local Bayesian training data.
- Shared content scores and known-bad sender reputation only route accepted mail
  to Junk; they do not issue SMTP rejection or SubjectPass challenges.
- Restoring a Junk message moves it to Inbox, marks it NotJunk, and adds the
  normalized exact From address to that account's allowlist.
- Allowlist operations are account-scoped and human-owner-only.
- An allowlist match bypasses Junk routing only when the visible From identity
  passes DMARC; an unauthenticated spoof with the same address still goes to
  Junk.

## Bundled model

- Version: `2026-09-03-v5`
- Compressed size: 2.85 MiB
- Training totals: 7,232 Ham / 7,960 Spam
- Features: 83,617 deterministic SHA-256 identifiers
- Package SHA-256:
  `68bccb33d80000055a732b8d79028b8718f31e5d02a824088bff0f94218ebd07`
- Independent holdout at threshold `0.9999`: 0/500 Ham false positives and
  305/707 Spam detected (43.14%).
- Expanded stress panel: 1/920 Ham false positives (0.11%) and 387/993 Spam
  detected (38.97%).
- Short-Chinese regression: 0/20 Ham false positives and 19/20 Spam detected
  (95%).
- Aggregate evaluation: 1/1,440 Ham false positives (0.069%) and 711/1,720 Spam
  detected (41.34%).
- The bundled regression panel keeps representative Chinese and English
  verification, security, billing, HR, IT, collaboration, and delivery mail in
  Inbox while routing the representative Chinese and English Spam cases to
  Junk.
- CJK padding regressions: body signals survive distinct identity-header and
  folded Subject padding. Bounded allocation samples the full source-token set
  under 8, 500, 2,048, and 3,000-token plain-text and hidden-HTML padding.

The model is bundled at `junkfilter/models/shared-junk-v1.csv.gz` and imported
only when deployment-wide model storage is empty.

## Commands

- `make fmt` — passed.
- `make vet` — passed.
- `make build` — passed after supplying the existing local TypeScript compiler
  on `PATH`.
- `go test -p 1 ./mailflow/inbound ./junkfilter ./protocol/imapd ./protocol/smtpd ./protocol/webapi ./cmd/octo-mail` — passed against live PostgreSQL.
- `OCTO_MAIL_S3_SECRET=<local-test-secret> go test -p 1 ./...` — passed against
  live PostgreSQL and MinIO. The environment override matches the credentials
  of the existing local `octo-minio-1` container.
- Octo Web focused Vitest suite — 38 tests passed.
- Octo Web `pnpm i18n:check` and `pnpm --filter @octo/mail typecheck` — passed.
