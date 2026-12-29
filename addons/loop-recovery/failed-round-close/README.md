This source-only addon closes a verified assigned application at the error boundary when two consecutive rounds have completed unsuccessfully and the application is still in the foreground. It preserves the exact version111 scenario, assigned APK, settings, app data, native SDK and Android runtime. Normal successful rounds keep their existing behavior.

The300-second scenario deadline can interrupt its own cleanup while an earlier UI request still occupies the worker's command queue. Starting another round then returns to the same application process. This addon adds a separate worker-owned check before the next scenario starts. It requires the exact current run/start, two adjacent failed terminals, verified APK/UID, the same process PID/start time and foreground window in two fresh observations, current native ownership and absence of worker children and managed UI readers. License windows and unrelated foreground applications are rejected.

The action is one bounded Android `am force-stop --user 0` for that assigned package. It uses the original reviewed guarded shell, through the owned native context, and confirms that all assigned UID/name processes have disappeared. It never uses `pm clear`, clears caches, reinstalls an APK, grants permissions, changes device identity or restarts Android. The pre-round recovery retains its separate30-second ceiling; original scenario work/recovery remains270+30seconds.

A durable claim is stored before dispatch and remains spent after an uncertain result, including across run or window changes. Existing assigned-app ANR claims also protect the same process lifetime. This is bounded recovery, not a guarantee against every application, driver or network failure.

The process observer also fixes a shell-escape bug: Python previously converted `\000` into a literal NUL inside a subprocess argument. The observation failed before Android received the command. The corrected raw shell string is covered by a test that passes its real argument bytes through the operating system's subprocess boundary.

Build a new local review directory from exact operator-supplied c40d sources:

```sh
python3 build_package.py \
  --controller-directory /path/to/exact-controller-sources \
  --worker-source /path/to/exact-c40d-script_host.py \
  --output /path/to/new-review-directory
```

The controller directory must supply `device_scripts.py`, `worker_distribution.py`, and the matching companion `compatibility.py` and `host.py`. Unknown or mixed preimages are rejected. Raw controller and native SDK sources are not shipped here. The builder emits the new native sources, six controller/companion files and a source-release manifest; it does not connect, install, enroll, stop or queue anything.

The optional `.failed-round-close-config.json` registry selects a positive, duplicate-free subset of the existing c40d enrollment. Missing registry means the existing distribution is retained. The nonsecret registry is root-owned mode0644 so the unprivileged panel service can read it; source code remains root-owned and nonwritable. All previous F88/c40d profiles and aliases remain available. The inspected interim canary publication is retained as an explicit upgrade preimage, with its receipt/archive preserved rather than rewritten.

`publish.py` plans or applies local controller files only. It binds root-owned release links, physical destination directories, complete supplied source guards and staged hashes. It archives preimages, refuses mixed/partial publication, requires quiet controller/recovery units and verifies each write. It never stops services, connects to a host, drains workers, queues a script or performs an Android action. Before enrollment, the operator must separately Stop and verify the actual native worker/reader drain on every selected host. Source publication does not prove a successful app cycle.

Use the reviewed publisher with an explicit source guard inventory; its default invocation reports a plan:

```sh
python3 publish.py --stage /path/to/review-directory \
  --controller /path/to/panel/current --bridge /path/to/loop-recovery \
  --hosts SELECTED_HOST_ID --guard-source /path/to/exact-source-guards.json
```

Applying also requires `--apply --expected-plan-sha256 ACTUAL_PLAN_HASH --archive NEW_PRIVATE_ARCHIVE`. Keep uncertain publication/dispatch records and inspect the actual state before any further action. Restore the controller and recovery timer's prior service states after verification. Start with a canary, verify the installed source/runtime/new worker, then observe an actual recovery, a complete original-scenario cycle and the later app opening before expanding enrollment.

Run the portable synthetic tests:

```sh
python3 -B -W error -m unittest discover -s addons/loop-recovery/failed-round-close -v
```

The optional exact operator-source composition test uses `XENOID_TEST_NEXT_CONTROLLER_DIRECTORY` and `XENOID_TEST_NEXT_WORKER_SOURCE`; without them it skips explicitly. Synthetic Android identities and filesystem fixtures are authored test data. SDK method compatibility, physical source admission and live recovery/cycle evidence are separate operator checks.
