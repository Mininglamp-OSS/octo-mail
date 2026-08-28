# Implementation plan

1. Audit candidate source manifests and preparation reports without reading or
   publishing private message contents.
2. Select or regenerate a model using only sources cleared for public
   redistribution; stop if that cannot be proven.
3. Add the artifact through the existing embed path and narrow Git/Docker ignore
   exceptions to that exact file.
4. Add exact artifact integrity and bootstrap behavior tests without changing
   runtime behavior.
5. Update model documentation, corpus provenance, attribution, and exact-version
   verification records.
6. Verify the complete diff against the scope boundaries and run the full test,
   vet, build, formatting, artifact, and evaluation gates.
7. Rewrite the reused branch as one commit based on current `main`, push it, then
   create a replacement issue and PR with the verified evidence.
