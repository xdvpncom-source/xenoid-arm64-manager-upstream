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


def official(ssh):
    result = ssh.root(["sh", "-c",
        'if test -L "$1"; then exit 2; elif test -f "$1"; then cat "$1"; '
        'elif test -e "$1" || test -e /opt/xenoid-fleet/upstream-run.py || '
        'test -L /opt/xenoid-fleet/upstream-run.py; then exit 2; '
        'else printf legacy; fi', "fleet", MARKER], timeout=15, capture=8192)
    if result.code == 0 and result.stdout == b"legacy":
        return False
    data = document(result, "Cannot verify the Fleet runtime descriptor")
    expected = {"schema": SCHEMA, "source_commit": PIN, "base_image": BASE_IMAGE,
                "source_repository": "https://github.com/Umiade/xenoid.git",
                "cpus": 2, "memory_mb": 2048, "archetype": "pixel-6-pro-a15",
                "gpu_mode": "guest", "display_refresh_hz": 60}
    if not expected.items() <= data.items():
        raise RemoteError("Official runtime differs from this panel release")
    return True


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
    if not official(ssh):
        return files
    source = files["qa_graphics.py"]
    if hashlib.sha256(source.encode()).hexdigest() != GRAPHICS_SHA256:
        raise RemoteError("Unsupported panel graphics helper. Check the controller version.")
    start = source.index("def worker_boundary(")
    end = source.index("def main(", start)
    boundary = Path(__file__).with_name("upstream_worker.py").read_text(encoding="utf-8")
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
    compile(profiles, "qa_profile_runtime.py", "exec")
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
            "script_host.py": worker, "qa_ui_preferences.py": preferences,
            "qa_host_memory.py": host_vm, "qa_resource_runtime.py": resources,
            "qa_profile_runtime.py": profiles}


def dispatch(jobs, host, ssh, action, ids, parameters, log):
    """Keep the original inventory owner checks and job cancellation machinery."""
    if not official(ssh):
        if action != "install" or jobs._present(host, ssh, log):
            return False
        if host.get("devices"):
            raise RemoteError("Restore the existing launcher before installing on a populated host")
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
        jobs._proxy(ssh, action, ids, parameters, log)
        return True
    if action in ("create", "install"):
        if parameters.get("profile"):
            raise RemoteError("Select the default Android 15 profile on official hosts")
        if action == "install" or "count" in parameters:
            count = capacity(ssh, parameters.get("count", "auto"))
            existing = {d["id"] for d in jobs._inventory(host, ssh, log)}
            ids = sorted(set(range(1, count + 1)) - existing)
            if not ids:
                log.write("No missing device IDs.\n", force=True)
                return True
        if not ids:
            raise RemoteError("Select at least one device")
    if ids and any(type(i) is not int or not 1 <= i < 10**26 for i in ids):
        raise RemoteError("Invalid device IDs")
    selector = ",".join(map(str, ids)) if ids else "all"
    if action in ("create", "install"):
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
    raise SystemExit(subprocess.call(['bash','install.sh','--accept-android-licenses','--install-only'],cwd=root))
"""
    log.check()
    log.write("Building the pinned Android 15 runtime on the new ARM64 host.\n", force=True)
    stream = log.ring()
    try:
        result = ssh.root(["python3", "-IB", "-c", script, hashlib.sha256(payload).hexdigest()],
                          stdin=payload, log=stream, timeout=14400, capture=None)
    finally:
        stream(b"")
    log.check()
    if result.code:
        raise RemoteError("Official ARM64 provisioning failed. Check host prerequisites and the job log.")
