"""Panel adapter for hosts provisioned with the official ARM64 CLI."""
import hashlib
import json
import re
from pathlib import Path
from remote import RemoteError

LAUNCHER = "/usr/local/bin/xenoid-fleet"
GRAPHICS_SHA256 = "311aef17df2d13d20d8a1edb5155b3f1caa6565d7206e6fb0c288cf56d8eaefb"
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
    """Keep the controller's original script host, SDK, scheduler and payload."""
    if not official(ssh):
        return files
    source = files["qa_graphics.py"]
    if hashlib.sha256(source.encode()).hexdigest() != GRAPHICS_SHA256:
        raise RemoteError("Unsupported panel graphics helper. Check the controller version.")
    start = source.index("def worker_boundary(")
    end = source.index("def main(", start)
    boundary = Path(__file__).with_name("upstream_worker.py").read_text(encoding="utf-8")
    candidate = source[:start] + boundary + "\n\n" + source[end:]
    compile(candidate, "qa_graphics.py", "exec")
    return {**files, "qa_graphics.py": candidate}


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
