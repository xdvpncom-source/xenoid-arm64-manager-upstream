"""Remove only a user APK proven to match one library upload on selected phones."""
import re
import secrets
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from jobs import (MAX_DEVICE, InputError, basic_device, integer, native_registry, owned_containers)
from remote import Cancelled, RemoteError

IDENTITY = ("instance_id", "resource_tag", "container_id")
PROTECTED = {"com.android.vending", "com.google.android.gms", "com.google.android.gsf",
             "com.android.packageinstaller", "com.google.android.packageinstaller"}
PACKAGE = re.compile(r"package:(/data/app/[A-Za-z0-9~_=./+-]+/base\.apk)="
                     r"([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+) versionCode:(\d+)")
EXPIRED = "وضعیت نصب تغییر کرده یا مهلت انتخاب تمام شده است. فهرست را دوباره بررسی کن."


def verify_runtime(ssh, device):
    name = "phone-" + str(device["id"])
    rows = [r for r in native_registry(ssh) if r["instanceName"] == name]
    if len(rows) == 1:
        live = basic_device(rows[0], owned_containers(ssh), device)
        if live["status"] == "running" and all(live.get(k) and live[k] == device.get(k) for k in IDENTITY):
            return
    raise RemoteError("هویت دستگاه یا وضعیت اجرای آن تغییر کرده است.")


def android(ssh, device, *args, timeout=15):
    result = ssh.root(["docker", "exec", device["container_id"], *args], timeout=timeout, capture=262144)
    if result.code or len(result.stdout) >= 262144:
        raise RemoteError("دستور مدیریت برنامه در اندروید کامل نشد.")
    return result.stdout.decode(errors="replace").strip()


def installed(ssh, device, apk):
    """Android package names come exclusively from verified live package-manager output."""
    verify_runtime(ssh, device)
    if android(ssh, device, "am", "get-current-user") != "0":
        raise RemoteError("کاربر اصلی دستگاه فعال نیست.")
    listing = android(ssh, device, "pm", "list", "packages", "-3", "-f", "--show-versioncode", "--user", "0")
    matches = []
    for line in listing.splitlines():
        m = PACKAGE.fullmatch(line.strip())
        if not m or ".." in m[1] or m[2] in PROTECTED:
            continue
        path, package, version = m.groups()
        if android(ssh, device, "stat", "-c", "%s", path) != str(apk["size"]):
            continue
        digest = android(ssh, device, "sha256sum", path, timeout=40)
        if digest.partition(" ")[0] == apk["sha256"]:
            if android(ssh, device, "pm", "path", "--user", "0", package) != "package:" + path:
                raise RemoteError("مسیر نصب برنامه تغییر کرده است یا چند فایل دارد.")
            matches.append({"package": package, "path": path, "version_code": int(version)})
    if len(matches) > 1:
        raise RemoteError("تطبیق نسخهٔ نصب‌شده قطعی نیست.")
    return matches[0] if matches else None


class Uninstaller:
    """Short-lived server-side snapshots bind the confirmation to an exact installation."""

    def __init__(self, jobs):
        self.jobs = jobs
        self.storage = jobs.storage
        self.proofs = {}
        self.scanner = ThreadPoolExecutor(max_workers=8, thread_name_prefix="apk-preview")
        self.scanning = threading.Lock()

    def _apk(self, data):
        apk = self.storage.get_apk(integer(data.get("apk_id"), "apk_id", 1, MAX_DEVICE))
        if apk is None:
            raise InputError("فایل برنامه در کتابخانه پیدا نشد.", 404)
        return {key: apk[key] for key in ("id", "size", "sha256")}

    def _scan(self, host, apk, deadline):
        hid = host["id"]
        lock = self.jobs.host_lock(hid)
        found = {}
        if time.monotonic() >= deadline or not lock.acquire(timeout=1):
            return found
        try:
            current = self.storage.get_host(hid, private=True)
            if not current:
                return found
            ssh = self.jobs.pool.get(current)
            for device in host["devices"]:
                did = device["id"]
                if time.monotonic() >= deadline:
                    break
                try:
                    match = installed(ssh, device, apk)
                    if match is None:
                        found[did] = None
                        continue
                    binding = self.storage.installed_apk_binding(hid, did)
                    found[did] = {"apk": apk, "host_id": hid, "device_id": did, "install": match,
                                  "identity": {k: device[k] for k in IDENTITY}, "binding": binding}
                except (RemoteError, OSError):
                    continue
        except (RemoteError, OSError):
            pass
        finally:
            lock.release()
        return found

    def preview(self, data):
        apk = self._apk(data)
        if not self.scanning.acquire(blocking=False):
            raise InputError("بررسی برنامه در حال انجام است. چند لحظه بعد دوباره تلاش کن.", 409)
        try:
            hosts = [h for h in self.storage.hosts() if h["devices"]]
            deadline = time.monotonic() + 30
            scans = {h["id"]: self.scanner.submit(self._scan, h, apk, deadline) for h in hosts}
            done, pending = wait(scans.values(), timeout=30)
            for future in pending:
                future.cancel()
            devices = []
            with self.jobs.guard:
                now = time.monotonic()
                self.proofs = {k: v for k, v in self.proofs.items() if v["expires"] > now}
                for host in hosts:
                    hid = host["id"]
                    future = scans[hid]
                    results = future.result() if future in done else {}
                    for device in host["devices"]:
                        did = device["id"]
                        row = {"host_id": hid, "device_id": did, "host_name": host["name"] or host["hostname"],
                               "device_name": "phone-" + str(did), "status": "unavailable"}
                        if did in results:
                            row["status"] = "absent"
                            snapshot = results[did]
                            if snapshot:
                                token = secrets.token_urlsafe(24)
                                self.proofs[token] = dict(snapshot, expires=now + 300)
                                info = snapshot["install"]
                                row.update(status="installed", package=info["package"],
                                           version_code=info["version_code"], proof=token)
                        devices.append(row)
                while len(self.proofs) > 10000:
                    self.proofs.pop(next(iter(self.proofs)))
            return {"apk_id": apk["id"], "sha256": apk["sha256"], "devices": devices}
        finally:
            self.scanning.release()

    def submit(self, data):
        apk = self._apk(data)
        devices = data.get("devices")
        if (set(data) != {"apk_id", "sha256", "confirm", "devices"} or data.get("confirm") is not True
                or data.get("sha256") != apk["sha256"] or not isinstance(devices, list) or not devices):
            raise InputError("حذف را برای دستگاه‌های انتخاب‌شده تأیید کن.")
        selected, targets = {}, {}
        with self.jobs.guard:
            for item in devices:
                if not isinstance(item, dict) or set(item) != {"host_id", "device_id", "proof"}:
                    raise InputError("انتخاب دستگاه معتبر نیست.")
                hid = integer(item["host_id"], "host_id", 1, MAX_DEVICE)
                did = integer(item["device_id"], "device_id", 1, MAX_DEVICE)
                token = item["proof"]
                snapshot = self.proofs.get(token) if isinstance(token, str) else None
                if (not snapshot or snapshot["expires"] <= time.monotonic() or snapshot["apk"] != apk
                        or snapshot["host_id"] != hid or snapshot["device_id"] != did or (hid, did) in selected):
                    raise InputError(EXPIRED, 409)
                selected[hid, did] = snapshot
                targets.setdefault(hid, []).append(did)
            job = self.jobs._submit("apk_uninstall", targets, {"selected": selected})
            for item in devices:
                del self.proofs[item["proof"]]
        return {"job": job, "selected_count": len(selected)}


def clear_binding(storage, snapshot):
    binding = snapshot["binding"]
    if (not binding or binding["sha256"] != snapshot["apk"]["sha256"]
            or any(binding[k] != snapshot["identity"][k] for k in ("instance_id", "resource_tag"))):
        return
    with storage.connection() as db:
        db.execute("""DELETE FROM device_apk_bindings
                      WHERE host_id=:host_id AND device_id=:device_id AND instance_id=:instance_id
                      AND resource_tag=:resource_tag AND apk_id=:apk_id AND install_job_id=:install_job_id""",
                   binding)


def remove_one(storage, ssh, snapshot, log):
    hid, did = snapshot["host_id"], snapshot["device_id"]
    device = {"id": did, **snapshot["identity"]}
    info = snapshot["install"]
    if (installed(ssh, device, snapshot["apk"]) != info
            or storage.installed_apk_binding(hid, did) != snapshot["binding"]):
        raise RemoteError(EXPIRED)
    verify_runtime(ssh, device)
    log.check()
    result = android(ssh, device, "pm", "uninstall", "--user", "0", "--versionCode",
                     str(info["version_code"]), info["package"], timeout=90)
    if result != "Success":
        raise RemoteError("اندروید حذف برنامه را تأیید نکرد.")
    packages = android(ssh, device, "pm", "list", "packages", "--user", "0").splitlines()
    if "package:android" not in packages or "package:" + info["package"] in packages:
        raise RemoteError("حذف برنامه در فهرست اندروید تأیید نشد.")
    verify_runtime(ssh, device)
    try:
        clear_binding(storage, snapshot)
    except sqlite3.Error as error:
        raise RemoteError("برنامه حذف شد اما ثبت نتیجه در پنل کامل نشد.") from error


def uninstall(storage, host, ssh, ids, parameters, log):
    for did in ids:
        log.check()
        snapshot = parameters["selected"][host["id"], did]
        info = snapshot["install"]
        log.write(f"phone-{did}: uninstall {info['package']} (v{info['version_code']}, APK #{snapshot['apk']['id']})\n",
                  force=True)
        try:
            remove_one(storage, ssh, snapshot, log)
        except Cancelled:
            raise
        except (RemoteError, OSError, sqlite3.Error) as failure:
            error = log.redact(str(failure))
            log.device_results[did] = {"status": "failed", "error": error}
            log.write(f"phone-{did}: uninstall failed ({error})\n", force=True)
        else:
            log.device_results[did] = {"status": "succeeded", "error": None}
            log.write(f"phone-{did}: uninstalled and verified\n", force=True)
    failed = sum(r["status"] == "failed" for r in log.device_results.values())
    if failed:
        raise RemoteError(f"حذف برنامه روی {failed} دستگاه از {len(ids)} دستگاه تأیید نشد.")
