# Historical entrypoint coverage

The official upstream installer replaced the previous fork installer and
launcher. Tests for the previous release's exact shell dispatch, SHA pins and
launcher validation still run, using the immutable Git commit
`4d6e80441311d50f0d004b2cc62d2a6060416eec` through `legacy_entrypoints.py`.

Only `install.sh`, `install-controller.sh`, `install-toolchain.sh` and
`xenoid-fleet` reads are redirected. Addon implementations and all other tests
remain on the active tree, including official provisioning, lifecycle, build
archive, clean runner and panel tests. Discovery does not filter or skip these
historical tests. The snapshot is exported locally into a temporary directory;
tests do not fetch, check out, reset or modify Git state. Missing history fails
explicitly. GitHub Actions uses `fetch-depth: 0` for this reason.

`tests/verify_release.py` checks the current official source/image/tool pins.
Its explicit `--legacy` mode runs the exact historical release-integrity
checker against that same frozen snapshot; CI runs both checks separately.
