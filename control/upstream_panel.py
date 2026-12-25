"""Panel adapter for hosts provisioned with the official ARM64 CLI."""
import hashlib
import json
import re
from pathlib import Path
from remote import RemoteError

LAUNCHER = "/usr/local/bin/xenoid-fleet"
GRAPHICS_SHA256 = "311aef17df2d13d20d8a1edb5155b3f1caa6565d7206e6fb0c288cf56d8eaefb"
RESERVATIONS_SHA256 = "dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e"
PREFERENCES_SHA256 = "f5c7ec37663677b021c0b7d77c4014f4b2c916fd1b2b2d389d783b7f7d89dd1b"
HOST_VM_SHA256 = "82d2606cded947ce4d9e7d3e57968e20323609e11769dbcd1d6f256958bbde04"
RESOURCE_SHA256 = "b00078798f85f54c9935bf0f9acc4be2a371e1e0f1285ed0a7e60c19d849f7b7"
PROFILE_SHA256 = "e8b2ae1239011a9a406bd7eceb0353fe20b2fad4d807ee8f2787c1d5a59ea526"
UI_READER_SHA256 = 'e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e'
UI_SOURCE_SHA256 = '1ce94227c1069c3eabae92cf6a2470e102c554e9af4261df6a7d9fea79524cf5'
UI_JAR_SHA256 = 'efb325c308c523e4ba01ed8636e78b1d1d97c1c6e7fb12b225b4c0237ebff209'
UI_JAR_GZIP_BASE64 = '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'
SPEC_PIN = "e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f"
MARKER = "/opt/xenoid-fleet/official-upstream.json"
PIN = "0a76ed95c3555cce945873b9591fba7e3ea2eb36"
SCHEMA = "dev.xenoid.fleet.official-upstream/v1"
BASE_IMAGE = "redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee"


def document(result, reason):
    try:
        row = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise RemoteError(reason) from None
    if result.code or not isinstance(row, dict):
        raise RemoteError(reason)
    return row


def _official_memory_mb(ssh):
    """Return the reviewed host limit. Only a verified legacy installation returns None."""
    result = ssh.root(["sh", "-c",
        'if test -L "$1"; then exit 2; elif test -f "$1"; then cat "$1"; '
        'elif test -e "$1" || test -e /opt/xenoid-fleet/upstream-run.py || '
        'test -L /opt/xenoid-fleet/upstream-run.py; then exit 2; '
        'else printf legacy; fi', "fleet", MARKER], timeout=15, capture=8192)
    if result.code == 0 and result.stdout == b"legacy":
        return None
    data = document(result, "Cannot verify the Fleet runtime descriptor")
    expected = {"schema": SCHEMA, "source_commit": PIN, "base_image": BASE_IMAGE,
                "source_repository": "https://github.com/Umiade/xenoid.git",
                "cpus": 2, "archetype": "pixel-6-pro-a15",
                "gpu_mode": "guest", "display_refresh_hz": 60}
    memory_mb = data.get("memory_mb")
    if (type(memory_mb) is not int or memory_mb not in (2048, 4096)
            or not expected.items() <= data.items()):
        raise RemoteError("Official runtime differs from this panel release")
    return memory_mb


def official(ssh):
    return _official_memory_mb(ssh) is not None


def capacity(ssh, count):
    if count == "auto":
        data = document(ssh.root([LAUNCHER, "capacity", "--json"], timeout=30, capture=16384),
                        "Capacity query failed")
        if data.get("schema") != "dev.xenoid.fleet.capacity/v1" or data.get("ok") is not True:
            raise RemoteError("Invalid host capacity")
        count = data.get("recommended_count")
    if type(count) is not int or not 0 <= count <= 100:
        raise RemoteError("Invalid device count")
    return count


def automation_files(ssh, files):
    """Adapt pinned worker infrastructure while preserving the user script SDK."""
    memory_mb = _official_memory_mb(ssh)
    if memory_mb is None:
        return files
    source = files["qa_graphics.py"]
    if hashlib.sha256(source.encode()).hexdigest() != GRAPHICS_SHA256:
        raise RemoteError("Unsupported panel graphics helper. Check the controller version.")
    start = source.index("def worker_boundary(")
    end = source.index("def main(", start)
    boundary = Path(__file__).with_name("upstream_worker.py").read_text(encoding="utf-8")
    # Pin this worker to the same descriptor as the host. A matching pair of
    # changed Docker and native settings must still fail resource validation.
    memory_pin = "_OFFICIAL_MEMORY_MB = 2048"
    if boundary.count(memory_pin) != 1:
        raise RemoteError("Cannot verify the official worker memory limit")
    boundary = boundary.replace(memory_pin, f"_OFFICIAL_MEMORY_MB = {memory_mb}")
    loader = Path(__file__).with_name("upstream_regeneration.py").read_text(encoding="utf-8")
    candidate = source[:start] + boundary + "\n\n" + loader + "\n\n" + source[end:]
    compile(candidate, "qa_graphics.py", "exec")
    worker = files.get("script_host.py", "")
    if hashlib.sha256(worker.encode()).hexdigest() != SPEC_PIN:
        raise RemoteError("Unsupported panel script host. Check the controller version.")
    start = worker.index("    @staticmethod\n    def regeneration_cli():")
    end = worker.index("\n    def regeneration_binding(", start)
    bridge = ("    @staticmethod\n"
              "    def regeneration_cli():\n"
              "        from qa_graphics import load_cli\n"
              "        return load_cli(UPSTREAM)\n")
    worker = worker[:start] + bridge + worker[end:]
    start = worker.index("    def managed_identity_gate(")
    end = worker.index("\n    def _regenerate(", start)
    gate = ("    def managed_identity_gate(self, manager, store, key, receipt, deadline):\n"
            "        from qa_graphics import official_native_gate\n"
            "        return official_native_gate(self.config, store, key, receipt)\n")
    worker = worker[:start] + gate + worker[end:]
    binding_check = ('            if receipt is not None and receipt.get("binding") != binding:\n'
                     '                raise RuntimeIdentityError("The regeneration receipt belongs to a different runtime")\n')
    worker = worker.replace(binding_check, binding_check +
        "            self.managed_identity_gate(manager, store, operation_key, receipt or {}, deadline)\n", 1)
    state_read = "            live_state = native_journal(manager.context).load()\n"
    worker = worker.replace(state_read, state_read +
        "            from qa_graphics import official_operation_id\n"
        "            operation_id = official_operation_id(self.config, operation_key, receipt, live_state)\n", 1)
    worker = worker.replace("                                      dry_run=False, _operation_lock_held=True)",
                            "                                      dry_run=False, json_output=True, _operation_lock_held=True, operation_id=operation_id)", 1)
    worker = worker.replace("cli._write_up_progress = lambda _event: None",
                            "cli._write_up_progress = lambda _event, **_options: None")
    start = worker.index("    def set_frame_rate(self, fps, timeout=None):")
    end = worker.index("\n    def adb(", start)
    worker = (worker[:start] +
              "    def set_frame_rate(self, fps, timeout=None):\n"
              "        from qa_graphics import official_frame_rate\n"
              "        return official_frame_rate(self, fps, timeout=timeout)\n\n" + worker[end:])
    from upstream_input import adapt_native_input
    worker, input_helper = adapt_native_input(worker, files["qa_input_ready.py"])
    # Recovery can precede script execution and switch to an older configuration.
    # Check the requesting workflow before that switch and before any new plan.
    direct = '        if type(timeout) is not int or timeout < 0:\n            raise ValueError("Regeneration timeout must be a nonnegative integer; zero is unlimited")\n'
    replay = "        pinned = regeneration_replay_config(folder, run, binding, receipt)\n"
    for anchor, config in ((direct, "self.config"), (replay, "config")):
        if worker.count(anchor) != 1:
            raise RemoteError("Cannot verify the official regeneration guard location")
        worker = worker.replace(anchor, "        from qa_graphics import require_regeneration_allowed\n"
                                f"        require_regeneration_allowed({config})\n" + anchor, 1)
    compile(worker, "script_host.py", "exec")
    host_vm = files.get("qa_host_memory.py", "")
    if hashlib.sha256(host_vm.encode()).hexdigest() != HOST_VM_SHA256:
        raise RemoteError("Unsupported panel host VM helper. Check the controller version.")
    # This profile pins one Android 15 image. Preserve the producer guard and
    # every backup/readback check, changing only its exact approved original.
    host_vm = host_vm.replace(
        "# Exact stock Android 13 script identified by the deployment source probe.",
        "# Exact stock Android 15 script identified by the deployment source probe.", 1).replace(
        "STOCK_SHA256 = '34f2a6bfe655d913d81434da1aa7bab9ff56ed5685eed791f5f033f6879f28f9'",
        "STOCK_SHA256 = '333225bca070b6a86f0f9ca936466e447537a18409a6ed54f6f6850f70200c3a'", 1)
    compile(host_vm, "qa_host_memory.py", "exec")
    resources = files.get("qa_resource_runtime.py", "")
    if hashlib.sha256(resources.encode()).hexdigest() != RESOURCE_SHA256:
        raise RemoteError("Unsupported panel resource helper. Check the controller version.")
    start = resources.index("def reconcile_owned(")
    end = resources.index("def apply_for_broker(", start)
    resources = (resources[:start] +
                 "def reconcile_owned(name, config, manager, *, force=False, broker=None):\n"
                 "    from qa_graphics import official_resources\n"
                 "    return official_resources(name, config, manager, force=force, broker=broker)\n\n\n" +
                 resources[end:])
    resources = resources.replace(
        '        selected = "generated profile" if "profile_sha256" in result.get("key", {}) else "panel defaults"',
        '        selected = ("native Android 15 runtime" if result.get("native_runtime") is True else\n'
        '                    "generated profile" if "profile_sha256" in result.get("key", {}) else "panel defaults")', 1)
    compile(resources, "qa_resource_runtime.py", "exec")
    profiles = files.get("qa_profile_runtime.py", "")
    if hashlib.sha256(profiles.encode()).hexdigest() != PROFILE_SHA256:
        raise RemoteError("Unsupported panel profile helper. Check the controller version.")
    profile_resource = ('    resource = {**resource, "physical_size": display["physical_size"], '
                        '"physical_density": display["physical_density"]}\n')
    profiles = profiles.replace(profile_resource,
                                profile_resource + '    resource = {**resource, "render_fps": None}\n', 1)
    # Some earlier templates list empty fields that the official A15
    # profile does not expose. Never discard an actual value or change
    # the stored policy. Preserve the strict validator for all other paths.
    compatibility = """    optional_fields = {
        'build.baseband', 'build.date_utc', 'build.host', 'build.user',
        'provenance.aospBoardConfig', 'provenance.aospProduct',
        'provenance.cameraGeometryConfidence', 'provenance.factoryImage',
        'provenance.officialSpecs', 'provenance.retainedImageHardware',
        'provenance.sensorRegistry',
    }
    fields = raw.get('fields')
    if isinstance(fields, dict):
        available = {item['path'] for item in field_catalog(actual)}
        raw = dict(raw, fields={
            name: row for name, row in fields.items()
            if not (name in optional_fields and name not in available
                    and isinstance(row, dict) and set(row) == {'enabled', 'values'}
                    and type(row['enabled']) is bool and row['values'] == [])
        })
    try:
        policy = validate_policy(raw, [actual])
    except ValueError as exc:
        raise ProfilePending('profile_policy_incompatible') from exc
"""
    validate = '    policy = validate_policy(raw, [actual])\n'
    if profiles.count(validate) != 1:
        raise RemoteError("Unsupported profile validation entry point")
    profiles = profiles.replace(validate, compatibility, 1)
    compile(profiles, "qa_profile_runtime.py", "exec")
    ui_reader = files.get("qa_ui_reader.py", "")
    if hashlib.sha256(ui_reader.encode()).hexdigest() != UI_READER_SHA256:
        raise RemoteError("Unsupported panel UI reader. Check the controller version.")
    # Keep the host ownership, protocol and cleanup implementation intact.
    # Only the official image receives the Android15-aware guest JVM artifact.
    lines = ui_reader.splitlines(keepends=True)
    for key, value in (("JAR_SHA256", UI_JAR_SHA256), ("JAR_GZIP_BASE64", UI_JAR_GZIP_BASE64)):
        indices = [n for n, line in enumerate(lines) if line.startswith(key + " = ")]
        if len(indices) != 1:
            raise RemoteError("Unsupported panel UI reader artifact binding")
        lines[indices[0]] = key + " = " + repr(value) + "\n"
    ui_reader = "".join(lines)
    compile(ui_reader, "qa_ui_reader.py", "exec")
    preferences = files.get("qa_ui_preferences.py", "")
    if hashlib.sha256(preferences.encode()).hexdigest() != PREFERENCES_SHA256:
        raise RemoteError("Unsupported panel preferences helper. Check the controller version.")
    preferences = preferences.replace("_OVERLAY_NOTICES = {\n",
                                      '_OVERLAY_NOTICES = {\n    "kernel_telemetry", "telemetry",\n', 1)
    compile(preferences, "qa_ui_preferences.py", "exec")
    # On a fresh stock guest, net.hostname may be empty and Android can
    # withhold its Bluetooth address. Only the iteration-start hook differs.
    # Inventory, profile changes, reservations and recovery keep the full
    # original readback and cannot accept a runtime check as a profile.
    reservations = files.get("identity_reservations.py", "")
    if hashlib.sha256(reservations.encode()).hexdigest() != RESERVATIONS_SHA256:
        raise RemoteError("Unsupported panel identity helper. Check the controller version.")
    start = reservations.index("def publish_observation(")
    hook = ("def publish_observation(folder, config, manager):\n"
            "    from qa_graphics import verify_official_start\n"
            "    return verify_official_start(folder, config, manager)\n\n\n")
    # Keep NativeGate.finalize routed to the original profile writer. Only
    # script_host's import at iteration start should resolve to the new hook.
    profile = reservations[start:].replace("publish_observation(", "publish_profile_observation(")
    adapted = reservations[:start] + hook + profile
    compile(adapted, "identity_reservations.py", "exec")
    return {**files, "qa_graphics.py": candidate, "identity_reservations.py": adapted,
            "script_host.py": worker, "qa_input_ready.py": input_helper,
            "qa_ui_preferences.py": preferences,
            "qa_host_memory.py": host_vm, "qa_resource_runtime.py": resources,
            "qa_profile_runtime.py": profiles, "qa_ui_reader.py": ui_reader}


# Provision before the first native reconciliation can release the startup guard.
PROXY_BOOTSTRAP_SHA256 = "4fdeae2f1bfc0df405a8f223f4cfdf57390e5f259cdf982ed06986ee749e1985"


def stage_proxy_default(jobs, ssh, profile, log):
    if profile is None:
        return
    log.check()
    path = "/opt/xenoid-fleet/upstream/src/xenoid/proxy_controller.py"
    proof = ssh.root(["sha256sum", "--", path], timeout=15, capture=512)
    if proof.code or proof.stdout.split() != [PROXY_BOOTSTRAP_SHA256.encode(), path.encode()]:
        raise RemoteError("Upgrade the official host before provisioning a managed proxy default")
    jobs._configure_proxy_default(ssh, profile, log)


def _install_state(ssh):
    # A previous build can fail after writing upstream-run.py. Permit resuming
    # only the pinned installer, with no runtime descriptor, launcher or leases.
    script = """set -eu
p=/opt/xenoid-fleet
for f in "$p/official-upstream.json" "$p/xenoid-fleet" /usr/local/bin/xenoid-fleet /root/.xenoid; do
    if test -e "$f" || test -L "$f"; then exit 2; fi
done
test ! -L "$p"
if ! test -e "$p"; then echo fresh; exit 0; fi
test -d "$p"
test "$(stat -c '%u:%g:%a' "$p")" = 0:0:755
f="$p/.official-install-revision"
test -f "$f" && test ! -L "$f" || exit 2
test "$(stat -c '%u:%g:%a' "$f")" = 0:0:644
test "$(cat "$f")" = "$1"
echo resume
"""
    result = ssh.root(["sh", "-c", script, "fleet", PIN], timeout=15, capture=512)
    state = result.stdout.strip()
    if result.code or state not in (b"fresh", b"resume"):
        raise RemoteError("Existing installation is not an empty pinned build")
    return state


class _CreationLog:
    """Observe only a whitelisted failure, without retaining native logs."""
    marker = b"convergence_image_input_unavailable"

    def __init__(self, sink):
        self.sink = sink
        self.retryable = False

    def ring(self):
        downstream = self.sink.ring()
        tail = b""

        def observe(chunk):
            nonlocal tail
            fragment = tail + chunk
            self.retryable |= self.marker in fragment
            tail = fragment[-len(self.marker):]
            downstream(chunk)
        return observe

    def __getattr__(self, name):
        return getattr(self.sink, name)


def _cold_allocations(ssh, devices, ids):
    """Match even the committed interval before the first container exists."""
    selected = {}
    missing = []
    for i in ids:
        device = devices.get(i)
        if device is None:
            continue
        tag = device.get("resource_tag")
        if not tag:
            raise RemoteError("No committed resource tag before retry")
        if device.get("instance_id") and device.get("container_id"):
            selected[i] = (device["instance_id"], tag, device["container_id"])
        elif (device.get("status") == "stopped" and not device.get("instance_id")
              and not device.get("container_id")
              and device.get("detail") == "No owned runtime container is present."):
            missing.append(i)
        else:
            raise RemoteError("Android runtime ownership is unavailable before retry")
    if missing:
        from jobs import native_registry, owned_containers
        registry = native_registry(ssh)
        owners = owned_containers(ssh)
        for i in missing:
            name, tag = "phone-" + str(i), devices[i]["resource_tag"]
            claims = [r for r in registry if r.get("instanceName") == name or r.get("resourceTag") == tag]
            if len(claims) != 1 or any(c[4] == name or c[6] == tag for c in owners):
                raise RemoteError("Android runtime claims changed before retry")
            row = claims[0]
            prefix = row.get("instanceId", "")
            if (row.get("state") != "committed" or row.get("ok") is False
                    or row.get("instanceName") != name or row.get("resourceTag") != tag
                    or not re.fullmatch("[0-9a-f]{12}", tag)
                    or not isinstance(prefix, str) or not re.fullmatch("[0-9a-f]{8}", prefix)):
                raise RemoteError("Android registry entry changed before retry")
            selected[i] = (prefix, tag, None)
    return selected


def _enroll(jobs, host, ssh, requested, existing, devices, log):
    if getattr(jobs.on_inventory, "__self__", None) is not None:
        from device_enrollment import enroll_created
        enroll_created(jobs, host, ssh, requested, existing, devices, log, enabled=True)


def _create(jobs, host, ssh, ids, existing, arguments, log):
    import time
    for attempt in range(3):
        trace = _CreationLog(log)
        try:
            jobs._fleet(ssh, arguments, trace, launcher=LAUNCHER, timeout=14_400)
            return
        except RemoteError as error:
            log.check()
            if (not trace.retryable or attempt == 2 or set(ids) & existing
                    or str(error) != "xenoid-fleet exited with status 1"):
                raise
            # Reuse the already committed instance. Never delete or reinitialize
            # it to recover from cold image convergence.
            found = {row["id"]: row for row in jobs._inventory(host, ssh, log)}
            committed = _cold_allocations(ssh, found, ids)
            if not committed:
                raise
            log.write("Cold Android image is pending. Rechecking committed instances.\n", force=True)
            for _ in range(5 * (attempt + 1)):
                log.check()
                time.sleep(1)
            again = {row["id"]: row for row in jobs._inventory(host, ssh, log)}
            if _cold_allocations(ssh, again, ids) != committed:
                raise RemoteError("Instance changed before Android image retry") from error


def dispatch(jobs, host, ssh, action, ids, parameters, log):
    """Keep the original inventory owner checks and job cancellation machinery."""
    try:
        recognized = official(ssh)
    except RemoteError:
        if action != "install" or host.get("devices") or host.get("installed"):
            raise
        if _install_state(ssh) != b"resume":
            raise
        recognized = False
    if not recognized:
        if action != "install" or jobs._present(host, ssh, log):
            return False
        if host.get("devices"):
            raise RemoteError("Restore the existing launcher before installing on a populated host")
        from first_boot import prepare
        fresh = _install_state(ssh) == b"fresh"
        payload = Path(__file__).with_name("official-host.tar.gz").read_bytes()
        ssh = prepare(ssh, log, payload, fresh=fresh, pool=jobs.pool, host_id=host["id"])
        install(ssh, log)
        if not official(ssh):
            raise RemoteError("Host has no official runtime after installation")
    log.check()
    if action in ("list", "check", "install"):
        jobs._host_details(host, ssh, log)
        jobs.storage.update_host(host["id"], installed=True, install_retry=False)
    if action in ("list", "check"):
        jobs._inventory(host, ssh, log)
        return True
    if action == "apk_install":
        jobs._install_apk(host, ssh, ids, parameters, log, official_runtime=True)
        return True
    if action in ("proxy_status", "proxy_set", "proxy_off", "proxy_on"):
        if action == "proxy_set":
            stage_proxy_default(jobs, ssh, parameters.get("global_default"), log)
        jobs._proxy(ssh, action, ids, parameters, log)
        return True
    if action in ("create", "install"):
        if parameters.get("profile"):
            raise RemoteError("Select the default Android 15 profile on official hosts")
        before = jobs._inventory(host, ssh, log)
        existing = {d["id"] for d in before}
        requested = ids
        if action == "install" or "count" in parameters:
            count = capacity(ssh, parameters.get("count", "auto"))
            requested = list(range(1, count + 1))
            ids = sorted(set(requested) - existing)
            if not ids:
                _enroll(jobs, host, ssh, requested, existing, before, log)
                log.write("No missing device IDs.\n", force=True)
                return True
        if not ids:
            raise RemoteError("Select at least one device")
    if ids and any(type(i) is not int or not 1 <= i < 10**26 for i in ids):
        raise RemoteError("Invalid device IDs")
    selector = ",".join(map(str, ids)) if ids else "all"
    if action in ("create", "install"):
        stage_proxy_default(jobs, ssh, parameters.get("proxy_default"), log)
        arguments = ["create", selector]
    elif action == "delete":
        arguments = ["delete", selector, "--dry-run" if parameters["dry_run"] else "--yes"]
    elif action in ("start", "stop", "command"):
        cmd = parameters["command"] if action == "command" else ["up" if action == "start" else "stop"]
        arguments = ["run", selector, "--", *cmd]
    elif action == "ssh_loop":
        jobs._loop(ssh, parameters, log)
        return True
    else:
        raise RemoteError("This legacy host policy is unavailable on the official runtime")
    if action in ("install", "create"):
        _create(jobs, host, ssh, ids, existing, arguments, log)
        devices = jobs._inventory(host, ssh, log)
        _enroll(jobs, host, ssh, requested, existing, devices, log)
        return True
    jobs._fleet(ssh, arguments, log, launcher=LAUNCHER, timeout=14_400)
    if not parameters.get("dry_run") and action != "command":
        jobs._inventory(host, ssh, log)
    return True


def install_apk(ssh, device_id, identity, target, expected, inventory):
    """A local Android install. Record only a verified package on the same runtime."""
    def bound():
        rows = [row for row in inventory() if row["id"] == device_id]
        current = rows[0] if len(rows) == 1 else None
        if (not current or current.get("status") != "running" or
                any(not identity.get(k) or current.get(k) != identity[k]
                    for k in ("instance_id", "resource_tag", "container_id"))):
            raise RemoteError("Runtime changed during APK deployment")
    bound()
    result = ssh.root([LAUNCHER, "run", str(device_id), "--", "app", "install", target],
                      timeout=300, capture=65536)
    receipt = document(result, "Official installer did not confirm the APK")
    pkg = receipt.get("packageName")
    if (receipt.get("schema") != "dev.xenoid.research-app/v1" or receipt.get("action") != "install"
            or receipt.get("ok") is not True or receipt.get("sha256") != expected["sha256"]
            or receipt.get("sizeBytes") != expected["size"] or receipt.get("apkCount") != 1
            or not isinstance(pkg, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.]+", pkg)):
        raise RemoteError("Official APK receipt mismatch")
    cid = identity["container_id"]
    paths = ssh.root(["docker", "exec", cid, "pm", "path", pkg], timeout=30, capture=4096)
    path = paths.stdout.decode(errors="replace").strip().removeprefix("package:")
    if paths.code or not re.fullmatch(r"/data/app/[a-zA-Z0-9~_=./+-]+/base\.apk", path) or ".." in path:
        raise RemoteError("Cannot verify installed package path")
    digest = ssh.root(["docker", "exec", cid, "sha256sum", path], timeout=40, capture=4096)
    if digest.code or digest.stdout.partition(b" ")[0] != expected["sha256"].encode("ascii"):
        raise RemoteError("Installed APK differs from the uploaded file")
    bound()
    return receipt, True


def install(ssh, log):
    payload = Path(__file__).with_name("official-host.tar.gz").read_bytes()
    if not payload or len(payload) > 16 * 1024 * 1024:
        raise RemoteError("Invalid host release")
    script = """import hashlib,io,os,subprocess,sys,tarfile,tempfile
os.umask(0o077)
data=sys.stdin.buffer.read(16777217)
if hashlib.sha256(data).hexdigest()!=sys.argv[1]: raise SystemExit(2)
with tempfile.TemporaryDirectory(prefix='fleet-official-') as root:
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        if not all(x.isfile() for x in archive.getmembers()): raise SystemExit(3)
        archive.extractall(root,filter='data')
    os.umask(0o022)
    options = ['--build-seed', *sys.argv[2:]] if len(sys.argv) > 2 else []
    raise SystemExit(subprocess.call(['bash','install.sh','--accept-android-licenses','--install-only',
                                      '--panel-prebuilt', *options],cwd=root))
"""
    log.check()
    log.write("Installing Android 15 from the pinned ARM64 build archive.\n", force=True)
    stream = log.ring()
    try:
        import build_seed
        with build_seed.stage(ssh, log) as seed:
            result = ssh.root(["python3", "-IB", "-c", script, hashlib.sha256(payload).hexdigest(), *seed],
                              stdin=payload, log=stream, timeout=14400, capture=None)
    finally:
        stream(b"")
    log.check()
    if result.code:
        raise RemoteError("Official ARM64 provisioning failed. Check host prerequisites and the job log.")
