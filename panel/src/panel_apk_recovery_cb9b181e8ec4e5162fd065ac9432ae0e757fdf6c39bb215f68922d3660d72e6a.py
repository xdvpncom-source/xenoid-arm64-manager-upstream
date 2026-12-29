"""APK transfer hook. The installer appends the immutable device helper as DEVICE_SOURCE."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from apk_replacement import replace_step
from apks import ApkLibrary
from remote import Cancelled, RemoteError

PENDING = "Superseded APK cleanup is pending: superseded_apk_regeneration_pending"
FLEET = "/usr/local/bin/xenoid-fleet"


def manifest_name(path, digest):
    """Match the exact artifact that the operator selected, never its filename."""
    try:
        with Path(path).open("rb") as stream:
            checksum = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(chunk)
        if checksum.hexdigest() != digest:
            raise RemoteError("APK content changed")
        result = subprocess.run(["/usr/bin/aapt", "dump", "badging", str(path)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=15, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RemoteError("Could not check the APK manifest") from exc
    package = re.match(rb"package: name='([a-zA-Z_][a-zA-Z_0-9]*(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+)' ",
                       result.stdout)
    if not package:
        raise RemoteError("Invalid APK package name")
    return package[1].decode("ascii")


class InstallAttempt:
    """Observe the one CLI result without replaying it or inspecting shared log text."""
    def __init__(self, ssh, target):
        self.ssh = ssh
        self.target = target
        self.timed_out = False

    def root(self, *args, **kwargs):
        result = self.ssh.root(*args, **kwargs)
        if result.code == 1:
            try:
                payload = json.loads(result.stdout)
            except ValueError:
                return result
            self.timed_out = (isinstance(payload, dict) and payload.get("ok") is False
                              and payload.get("source") == self.target
                              and payload.get("errorCode") == "rootd_command_timeout"
                              and payload.get("error") == "rootd_command_timeout")
        return result


def idle(storage, host_id, device_id):
    with storage.connection() as db:
        return not db.execute("""
            SELECT EXISTS(SELECT 1 FROM device_script_shared WHERE enabled IS NOT 0)
                OR EXISTS(SELECT 1 FROM device_script_runs
                          WHERE host_id=? AND device_id=? AND phase IS NOT 'done')
        """, (host_id, device_id)).fetchone()[0]


def check_slot(storage, host_id, device_id, previous, log):
    log.check()
    if not idle(storage, host_id, device_id):
        raise RemoteError("APK recovery requires an idle device and disabled shared startup")
    if storage.installed_apk_binding(host_id, device_id) != previous:
        raise RemoteError("APK binding changed during recovery")


def verify_or_install(ssh, request):
    result = ssh.root(["python3", "-B", "-c", DEVICE_SOURCE],
                      stdin=json.dumps(request).encode(), timeout=480, capture=16384)
    try:
        response = json.loads(result.stdout)
    except ValueError as exc:
        raise RemoteError("Invalid APK recovery response") from exc
    if not isinstance(response, dict) or result.code or response.get("ok") is not True:
        reason = response.get("error") if isinstance(response, dict) else None
        if not isinstance(reason, str) or not re.fullmatch("[a-zA-Z0-9_]{1,70}", reason):
            reason = "unverified"
        raise RemoteError("APK recovery deferred: " + reason)
    if (response.get("result") not in ("already_installed", "installed")
            or any(response.get(key) != request[key] for key in
                   ("device_id", "binding", "package", "sha256"))):
        raise RemoteError("APK recovery verification failed")
    return response["result"]


def install(jobs, ssh, host_id, device_id, identity, previous, old_apk, new_apk, parameters, target, log):
    """Return normal retirement evidence, or a full, verified fresh-install receipt."""
    storage = jobs.storage
    proof, mode = None, None
    if old_apk is not None:
        try:
            proof = replace_step(ssh, device_id, identity, old_apk, new_apk)
        except Cancelled:
            raise
        except RemoteError as exc:
            if str(exc) != PENDING:
                raise
            mode = "pending"
        else:
            if (proof.get("ok") is True and "previous_package" in proof
                    and proof["previous_package"] is None and proof.get("user") == 0
                    and idle(storage, host_id, device_id)):
                # For a removed build, avoid starting a second asynchronous installer.
                mode = "fresh"

    if mode is None:
        attempt = InstallAttempt(ssh, target)
        try:
            jobs._fleet(attempt, ["run", str(device_id), "--", "app", "install", target], log,
                        launcher=FLEET)
            return proof, False
        except Cancelled:
            raise
        except RemoteError:
            if not attempt.timed_out:
                raise
            mode = "timeout"

    check_slot(storage, host_id, device_id, previous, log)
    package = manifest_name(parameters["source"], new_apk["sha256"])
    old_package = None
    if old_apk is not None:
        prior = storage.get_apk(previous["apk_id"], private=True)
        if not prior or prior["sha256"] != old_apk["sha256"]:
            raise RemoteError("Prior APK metadata changed")
        old_package = manifest_name(ApkLibrary(storage).path(prior["blob"]), old_apk["sha256"])
    request = {
        "mode": mode, "device_id": device_id, "target": target,
        "package": package, "old_package": old_package,
        "old_sha256": old_apk["sha256"] if old_apk else None,
        "sha256": new_apk["sha256"], "size": new_apk["size"],
        "binding": {key: identity[key] for key in ("instance_id", "resource_tag", "container_id")},
    }
    check_slot(storage, host_id, device_id, previous, log)
    log.write(f"phone-{device_id}: checking APK ({mode})\n", force=True)
    result = verify_or_install(ssh, request)
    check_slot(storage, host_id, device_id, previous, log)
    log.write(f"phone-{device_id}: APK {result}, SHA-256 verified\n", force=True)
    return proof, True

DEVICE_SOURCE = '"""Short-lived, locked APK verification and fresh-install helper for the fleet controller."""\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport re\nimport sqlite3\nimport stat\nimport subprocess\nimport sys\nimport time\n\n\ndef require(ok, reason):\n    if not ok:\n        raise RuntimeError(reason)\n\n\ndef recover(guest, request, sleep=time.sleep):\n    """Issue at most one install. Only a readback counts as success."""\n    target, old = request["package"], request["old_package"]\n    mode = request["mode"]\n    require(mode in ("fresh", "pending", "timeout", "verify"), "invalid_mode")\n\n    def confirmed():\n        guest.guard()\n        packages = guest.packages()\n        require(not old or old == target or old not in packages, "previous_package_present")\n        if target not in packages:\n            return False\n        path = packages[target]\n        require(path, "retained_package")\n        actual = guest.hash(path)\n        if (mode == "pending" and old == target and actual == request.get("old_sha256")\n                and actual and actual != request["sha256"]):\n            return False\n        require(actual == request["sha256"], "other_package_version")\n        guest.verify_installer(target)\n        guest.guard()\n        return True\n\n    if confirmed():\n        return "already_installed"\n    require(mode != "verify", "not_installed")\n    # A timeout can precede the Android commit. Give pending sessions time to settle.\n    if mode == "timeout" or guest.active():\n        for delay in (1, 2, 4, 8):\n            sleep(delay)\n            if confirmed():\n                return "already_installed"\n    require(not guest.active(), "installer_busy")\n    if confirmed():\n        return "already_installed"\n    guest.guard()\n    try:\n        guest.install()\n    except TimeoutError:\n        # Never resend an uncertain write, even if the command lost its response.\n        pass\n    for wait in (0, 1, 2, 4):\n        if wait:\n            sleep(wait)\n        if confirmed():\n            return "installed"\n    raise RuntimeError("install_unconfirmed")\n\n\nPACKAGE = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*(?:\\.[a-zA-Z_][a-zA-Z_0-9]*)*")\nSTAGE = re.compile(r"/tmp/xenoid-fleet-apk\\.[a-zA-Z0-9]{10}/package\\.apk")\nTEMP = re.compile(r"/data/local/tmp/xenoid-recovery\\.[a-zA-Z0-9]{10}")\nINSTALLER = "com.android.vending"\n\n\nclass Guest:\n    def __init__(self, manager, req):\n        self.m = manager\n        self.req = req\n        self.binding = req["binding"]\n        self.cid = self.binding["container_id"]\n        self.pid = None\n        self.root = manager.context.state_root\n        self.initial = self.journal()\n\n    def journal(self):\n        for name in ("convergence-v1.json", "device-regenerate.json", "device-regenerate-v2.json"):\n            require(not os.path.lexists(self.root / name), "other_maintenance")\n        path = self.root / "device-regenerate-v3.json"\n        if not os.path.lexists(path):\n            return None\n        info = path.lstat()\n        require(stat.S_ISREG(info.st_mode) and info.st_size < 4 * 1024**2, "invalid_journal")\n        raw = path.read_bytes()\n        data = json.loads(raw)\n        require(data.get("schema") == "dev.xenoid.device-regenerate/v3"\n                and data.get("instanceId") == self.binding["instance_id"]\n                and data.get("phase") in ("storage_identity_committed", "verified"),\n                "maintenance_not_quiescent")\n        return info.st_ino, info.st_mtime_ns, hashlib.sha256(raw).digest()\n\n    def guard(self):\n        ctx = self.m.context\n        require(ctx.instance_id == self.binding["instance_id"] and\n                ctx.resource_tag == self.binding["resource_tag"], "instance_changed")\n        value, _ = self.m._owned_container_record(timeout=5)\n        require(value and value["Id"] == self.cid and value["State"]["Running"] is True,\n                "container_changed")\n        pid = value["State"]["Pid"]\n        require(type(pid) is int and pid > 0 and self.pid in (None, pid), "runtime_changed")\n        self.pid = pid\n        unit = "xenoid-panel-script@%d.service" % self.req["device_id"]\n        status = subprocess.run(["systemctl", "is-active", unit], capture_output=True,\n                                text=True, timeout=6)\n        require(status.returncode == 3 and status.stdout.strip() in ("inactive", "failed"),\n                "worker_not_idle")\n        require(self.journal() == self.initial, "maintenance_changed")\n        if self.initial:\n            self.terminal_worker()\n\n    def terminal_worker(self):\n        path = Path("/var/lib/xenoid-panel-scripts") / str(self.req["device_id"]) / "runs.db"\n        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)\n        try:\n            rows = db.execute("SELECT state, config FROM runs WHERE current=1").fetchall()\n        finally:\n            db.close()\n        require(len(rows) == 1 and rows[0][0] in ("stopped", "completed", "failed"),\n                "worker_not_terminal")\n        cfg = json.loads(rows[0][1])\n        require(cfg.get("expected_container_id") == self.cid and\n                cfg.get("resource_tag") == self.binding["resource_tag"], "worker_changed")\n\n    def android(self, *args, timeout=15):\n        result = subprocess.run(["docker", "exec", self.cid, *args],\n                                capture_output=True, timeout=timeout)\n        require(not result.returncode, "android_command_failed")\n        return result.stdout.decode().strip()\n\n    def packages(self):\n        require(self.android("getprop", "sys.boot_completed") == "1"\n                and self.android("am", "get-current-user") == "0", "android_not_ready")\n        users = self.android("pm", "list", "users").splitlines()\n        require(len(users) == 2 and users[0] == "Users:" and\n                re.fullmatch(r"\\s*UserInfo\\{0:.*\\} running", users[1]), "unsupported_users")\n        listing = self.android("pm", "list", "packages", "-f", "-u", "--user", "0")\n        packages = {}\n        for line in listing.splitlines():\n            path, sep, package = line.removeprefix("package:").rpartition("=")\n            require(line.startswith("package:") and sep and PACKAGE.fullmatch(package)\n                    and package not in packages, "invalid_package_listing")\n            packages[package] = path if path.startswith("/") else None\n        require(packages.get("android"), "incomplete_package_listing")\n        name = self.req["package"]\n        if name in packages:\n            expected = packages[name]\n            require(expected and expected.startswith("/data/app/") and\n                    ("/" + name + "-") in expected and expected.endswith("/base.apk")\n                    and ".." not in expected and\n                    self.android("pm", "path", "--user", "0", name) == "package:" + expected,\n                    "ambiguous_package")\n        return packages\n\n    def hash(self, path):\n        output = self.android("sha256sum", path, timeout=45).split()\n        require(len(output) == 2 and output[1] == path, "invalid_digest")\n        return output[0]\n\n    def verify_installer(self, package):\n        listing = self.android("pm", "list", "packages", "-i", "--user", "0", package)\n        # The package filter is a substring search. Accept exactly one record\n        # for the requested package, never a similarly named application.\n        records = [fields for line in listing.splitlines()\n                   if (fields := line.split()) and fields[0] == "package:" + package]\n        require(records == [["package:" + package, "installer=" + INSTALLER]],\n                "installer_mismatch")\n\n    def active(self):\n        listing = self.android("dumpsys", "package", "installs")\n        _, sep, tail = listing.partition("Active install sessions:")\n        active, end, _ = tail.partition("Finalized install sessions:")\n        require(sep and end, "unknown_installer_state")\n        if not active.strip():\n            return False\n        # Android can retain abandoned sessions in the active section until\n        # its pending callbacks drain. Unknown session formats remain busy.\n        parts = re.split(r"(?m)^[ \\t]*Active Session [0-9]+:[ \\t]*$", active)\n        if len(parts) < 2 or parts[0].strip():\n            return True\n        return any(re.findall(r"\\bmDestroyed=(\\w+)", item) != ["true"]\n                   or set(re.findall(r"\\bisStaged=(\\w+)", item)) != {"false"}\n                   for item in parts[1:])\n\n    def install(self):\n        # The panel already verified its upload. Stream from a single open fd and\n        # independently verify the guest copy before invoking PackageManager.\n        path = self.req["target"]\n        require(STAGE.fullmatch(path), "invalid_upload")\n        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:\n            info = os.fstat(stream.fileno())\n            require(stat.S_ISREG(info.st_mode) and info.st_size == self.req["size"] > 0,\n                    "invalid_upload_size")\n            temp = self.android("mktemp", "/data/local/tmp/xenoid-recovery.XXXXXXXXXX")\n            require(TEMP.fullmatch(temp), "invalid_temporary_path")\n            try:\n                # stdin is a host file, never passed to the guest shell as code.\n                with subprocess.Popen(["docker", "exec", "-i", self.cid, "sh", "-c",\n                                       \'cat > "$1" && chmod 644 "$1"\', "sh", temp],\n                                      stdin=stream, stdout=subprocess.DEVNULL,\n                                      stderr=subprocess.DEVNULL) as writer:\n                    try:\n                        require(writer.wait(timeout=90) == 0, "guest_transfer_failed")\n                    except subprocess.TimeoutExpired:\n                        writer.kill()\n                        raise\n                require(self.hash(temp) == self.req["sha256"], "guest_digest_mismatch")\n                self.guard()\n                require(not self.active(), "installer_busy")\n                packages = self.packages()\n                name, old = self.req["package"], self.req["old_package"]\n                flag = "-R"\n                if name in packages:\n                    require(self.req["mode"] == "pending" and old == name and packages[name]\n                            and self.hash(packages[name]) == self.req.get("old_sha256"),\n                            "package_appeared")\n                    flag = "-r"  # Android enforces signature and version checks.\n                else:\n                    require(old not in packages, "previous_package_appeared")\n                self.guard()\n                try:\n                    output = self.android("pm", "install", flag, "-i", INSTALLER,\n                                          "--user", "0", temp, timeout=120)\n                except subprocess.TimeoutExpired as exc:\n                    raise TimeoutError("pm_timeout") from exc\n                require(output == "Success", "package_manager_failed")\n            finally:\n                self.android("rm", "-f", temp)\n\n\ndef run(req):\n    sys.path.insert(0, "/opt/xenoid-fleet/panel-scripts")\n    import script_host as host\n    host.adopt_native_environment()\n    sys.path.insert(0, str(host.UPSTREAM / "src"))\n    from xenoid.config import resolve_instance\n    from xenoid.backend import RuntimeManager\n\n    i = req["device_id"]\n    require(type(i) is int and i > 0 and PACKAGE.fullmatch(req["package"])\n            and (req["old_package"] is None or PACKAGE.fullmatch(req["old_package"]))\n            and re.fullmatch("[0-9a-f]{64}", req["sha256"])\n            and re.fullmatch("[0-9a-f]{64}", req["binding"]["container_id"]), "invalid_request")\n    context, cfg, lease = resolve_instance("phone-%d" % i, project_root=host.UPSTREAM,\n                                           migrate_legacy=False)\n    m = RuntimeManager(context, cfg, lease)\n    with m.instance_operation_lock(timeout_seconds=15):\n        guest = Guest(m, req)\n        if guest.initial:\n            guest.guard()\n            if time.time() - guest.initial[1] / 1e9 < 240:\n                time.sleep(5)\n                guest.guard()\n        result = recover(guest, req)\n        return {key: req[key] for key in ("device_id", "binding", "sha256", "package")} | {\n            "result": result, "ok": True}\n\n\nif __name__ == "__main__":\n    try:\n        answer = run(json.load(sys.stdin))\n    except Exception as exc:\n        reason = str(exc) if type(exc) is RuntimeError else type(exc).__name__\n        answer = {"ok": False, "error": reason if re.fullmatch("[a-zA-Z0-9_]{1,70}", reason)\n                  else "device_check_failed"}\n    print(json.dumps(answer, separators=(",", ":")))\n'
