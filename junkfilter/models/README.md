# Default shared junk model

The repository tracks `shared-junk-v1.csv.gz` in this directory. The Go binary
embeds the package and imports it into an empty shared-model database on first
startup.

The package is generated offline with:

```text
octo-mail junk export-global <version> junkfilter/models/shared-junk-v1.csv.gz <feature-blocklist>
```

Only aggregate, SHA-256-hashed feature counters are included. Raw training
messages are never copied into this directory, the binary, or the runtime image.
