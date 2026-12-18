### Fixed

- ci(gradle-cache-repin): switch provenance verification from removed GitHub `stage-image.yml` attestations to Cosign root-key + Rekor verification (`bin/gradle-cache-repin verify` using pinned `.github/keys/fosterstack-release-key-root.pub`, validating release-key manifest dates on the release and upstream `main`, OCI image signature, and SLSA v1 provenance digest/tag binding; adds `tests/test_gradle_cache_repin.py` to `moved-tests.yml`) for FosterStack cache `v0.3.2+` (#369)
