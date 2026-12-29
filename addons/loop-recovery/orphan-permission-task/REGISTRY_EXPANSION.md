This is a portable, source-only renderer for a separate registry expansion. It neither queries hosts nor publishes, stops, queues or restarts anything. Both built-in proof pins default to `None`; rendering requires explicit publisher and canary-gate hashes plus the matching source/functional evidence files.

The host list comes from an operator-supplied F88 enrollment file. No fleet inventory, run IDs, credentials or private proof files are shipped. The renderer validates the c40d canary gate's typed source/functional claims, three completed full-and-later summaries and linked raw proof hashes. It does not independently rerun the field parser or certify those claims; the operator must first audit the actual gate. The original manual command's uncertain acknowledgement is not reinterpreted, and normal-workflow canary success does not imply the automatic error branch was exercised.

A successful render changes only the appended Next registry validator/plan and adds proof-hash attribution. The original publication engine stays unchanged. Its plan requires an already complete Next installation, all controlled non-registry bytes and modes already correct, unchanged F88 enrollment, and the exact requested target list. A mode repair or source repair is rejected. Publication remains a separate explicit operation with plan hash, quiet-service, archive and metadata checks. The inherited engine preserves every non-registry source inode and changes at most the enrollment registry.

Create a new local review directory:

```
python registry_expansion.py \
  --publisher-source /path/to/reviewed/controller_install.py \
  --expected-publisher-sha256 EXPECTED_PUBLISHER_SHA256 \
  --canary-gate /path/to/audited-canary-gate.json \
  --expected-canary-gate-sha256 EXPECTED_GATE_SHA256 \
  --physical-source-proof /path/to/source-proof.json \
  --functional-proof /path/to/functional-proof.json \
  --enrollment /path/to/validated-f88-enrollment.json \
  --output /path/to/new-review-directory
```

The output is only `registry_expand.py` and `binding.json`. Keep the original nine-file canary release unchanged; a reviewed generated script can be staged beside it. Do not overwrite `controller_install.py` or `source-release.json`. A fresh mixed-fleet source/current-worker preflight and the separately reviewed Stop/drain/queue process remain required before any fleet reload. This renderer does not extend the monitoring window or reset counters.

Run the portable tests after copying these files into the public orphan-permission-task addon, or point `XENOID_ORPHAN_ADDON` at that public addon for standalone testing:

```
XENOID_ORPHAN_ADDON=/path/to/public/orphan-permission-task \
  python -W error -m unittest discover -s /path/to/this/folder -p test_registry.py -v
```

Six synthetic temporary-file tests run without private inputs; one exact operator-proof replay test skips explicitly. For the latter, supply `XENOID_TEST_NEXT_PUBLISHER`, `XENOID_TEST_CANARY_GATE`, `XENOID_TEST_PHYSICAL_SOURCE_PROOF`, `XENOID_TEST_FUNCTIONAL_PROOF` and `XENOID_TEST_F88_ENROLLMENT`. All seven tests pass in Python3.8 and3.14 with actual operator inputs, and they reproduce the reviewed registry-only source byte-for-byte. No live publication is tested or performed.
