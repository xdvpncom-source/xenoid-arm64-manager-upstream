"""Private APK library and reproducible fleet-wide deployment selection."""

import hashlib
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import BadZipFile, ZipFile

from control_wire import APK_LIMIT, STREAM_CHUNK, ControlError


def upload_metadata(name, size):
    if (not isinstance(name, str) or not 5 <= len(name) <= 200
            or not name.lower().endswith(".apk") or name != name.strip()
            or not name.isprintable() or "/" in name or "\\" in name):
        raise ControlError("Choose an APK filename ending in .apk", 400)
    if type(size) is not int or size <= 0:
        raise ControlError("APK upload size must be a positive integer", 400)
    if size > APK_LIMIT:
        raise ControlError("APK upload exceeds 250 MiB", 413)
    return name, size


def verify_package(path):
    try:
        with ZipFile(path) as package:
            entry = package.getinfo("AndroidManifest.xml")
            if not entry.file_size or entry.flag_bits & 1:
                raise BadZipFile("Invalid Android manifest")
    except (BadZipFile, KeyError, ValueError) as error:
        raise ControlError("File is not an APK with an Android manifest", 400) from error


def select_targets(hosts, package_sha256, percent):
    def selected_identity(row):
        host_id, device = row
        token = f"{package_sha256}:{host_id}:{device['id']}:{device.get('resource_tag')}".encode()
        return hashlib.sha256(token).digest()

    available = [(host["id"], device) for host in hosts for device in host["devices"]]
    available.sort(key=selected_identity)
    target_count = (len(available) * percent + 50) // 100
    selected = {}
    for host_id, device in available[:target_count]:
        selected.setdefault(host_id, {})[device["id"]] = {
            key: device.get(key) for key in ("instance_id", "resource_tag")
        }
    return selected, target_count, len(available)


class ApkLibrary:
    def __init__(self, storage):
        self.storage = storage
        self.directory = storage.directory / "apks"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_mode & 0o077:
            raise RuntimeError("APK library directory must be private")
        self.upload_slots = threading.BoundedSemaphore(2)

    @contextmanager
    def receive_slot(self):
        if not self.upload_slots.acquire(blocking=False):
            raise ControlError("The APK library is receiving two uploads. Retry after one finishes.", 409)
        try:
            yield
        finally:
            self.upload_slots.release()

    def receive(self, name, size, connection):
        temporary = None
        try:
            with NamedTemporaryFile(dir=self.directory, prefix=".incoming-", delete=False) as target:
                temporary = Path(target.name)
                digest = hashlib.sha256()
                deadline = time.monotonic() + 300
                remaining = size
                while remaining:
                    if time.monotonic() >= deadline:
                        raise ControlError("APK upload to the controller timed out", 408)
                    chunk = connection.recv(min(remaining, STREAM_CHUNK))
                    if not chunk:
                        raise ControlError("APK data ended before its declared size", 400)
                    digest.update(chunk)
                    target.write(chunk)
                    remaining -= len(chunk)
                target.flush()
                os.fsync(target.fileno())
            verify_package(temporary)
            blob = uuid.uuid4().hex
            destination = self.path(blob)
            temporary.replace(destination)
            temporary = destination
            apk_id = self.storage.put_apk(name, size, digest.hexdigest(), blob)
            temporary = None
            return {"apk": self.storage.get_apk(apk_id)}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def path(self, blob):
        if not isinstance(blob, str) or not re.fullmatch(r"[0-9a-f]{32}", blob):
            raise RuntimeError("Invalid APK library record")
        return self.directory / f"{blob}.apk"
