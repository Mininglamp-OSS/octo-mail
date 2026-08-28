# Design

## Boundaries

The runtime design already exists on `main`: `BootstrapDefaultModel` imports an
embedded package only when the shared model is empty. This task supplies a
publishable package and the documentation/tests required to identify it.

No classifier math, tokenization, threshold, delivery routing, schema, API, or
frontend contract changes are permitted.

## Artifact provenance

Select or regenerate the model exclusively from sources whose redistribution
rights are documented. Local filenames such as `public-safe` are not sufficient
evidence by themselves; the source manifest and preparation report must prove the
actual sample composition.

The committed package remains the existing gzip CSV format. Its deterministic
feature hashes are assumed enumerable, so publication safety comes from the input
corpus rights and content policy rather than from hashing or a denylist.

## Compatibility

- Existing deployments with model rows remain unchanged.
- Fresh deployments import the bundled model through the existing path.
- The existing two-argument export command remains compatible.
- The selected artifact is the only generated model admitted by Git and Docker.

## Rollback

Revert the single commit before merge. After a public merge, removing the artifact
does not erase it from Git history, so provenance is a pre-merge gate.
