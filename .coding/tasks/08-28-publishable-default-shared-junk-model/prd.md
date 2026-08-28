# Publishable default shared junk model

## Goal

Ship a default shared junk model whose complete training provenance permits public
redistribution, without changing classification, routing, persistence, startup,
or API behavior beyond supplying the already-designed bootstrap artifact.

## Requirements

- Use only corpus sources with documented public redistribution rights for the
  committed model; exclude private mail and license-pending/audit-only sources.
- Treat deterministic feature hashes as enumerable identifiers, not as a privacy
  boundary, and audit the exact artifact before publication.
- Record the exact model version, training totals, feature count, package digest,
  source attribution, and evaluation results in the repository.
- Preserve the existing `junk export-global <version> <output-file>` interface;
  feature-screening CLI changes from the closed PR are out of scope.
- Preserve classification thresholds, tokenization, routing, schema, startup
  bootstrap behavior, and existing-model precedence.
- Reuse branch `feat/default-shared-junk-model`, but replace its closed-PR history
  with one new commit based on current `main` before opening a new PR.

## Acceptance Criteria

- [ ] Every source used by the bundled artifact has a recorded redistribution
      basis; no private or license-pending source contributes.
- [ ] The committed package's version, totals, row count, and SHA-256 match the
      documented and tested constants.
- [ ] Evaluation is rerun against the exact committed package and recorded.
- [ ] Repository documentation no longer contradicts the public release boundary.
- [ ] The complete diff contains no unrelated CLI, classifier, database, routing,
      API, or frontend behavior change.
- [ ] `make fmt`, `make vet`, `make test`, `make build`, and `git diff --check` pass;
      database-backed tests run against PostgreSQL and MinIO without skips.

## Notes

- Tracking issue: Mininglamp-OSS/octo-mail#82.
- Closed PR: Mininglamp-OSS/octo-mail#81.
- Closed issue: Mininglamp-OSS/octo-mail#80.
- Historical public artifact remediation is tracked separately from this change.
