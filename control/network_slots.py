"""Select the exact bound devices eligible for the network profile scanner."""
import hashlib
import json
from pathlib import Path
import re
import time


MAX_SLOTS = 2048
MAX_HOST = 2147483647
MAX_DEVICE = 100
CACHE = Path("/var/lib/xenoid-foxi-network/cache.json")
_INSTANCE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_TAG = re.compile(r"[0-9a-f]{12}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _published_slots():
    """Only previously acknowledged, still fresh entries can survive an outage."""
    try:
        if CACHE.is_symlink() or not CACHE.is_file():
            return set()
        data = json.loads(CACHE.read_bytes())
    except (OSError, ValueError, RecursionError):
        return set()
    if (not isinstance(data, dict) or not isinstance(data.get("published"), dict)
            or not isinstance(data.get("devices"), dict)):
        return set()
    now = int(time.time())
    return {slot for slot, row in data["devices"].items()
            if isinstance(row, dict) and type(row.get("seen")) is int
            and 0 <= now - row["seen"] < 900
            and _matches(_DIGEST, row.get("checked")) and _matches(_DIGEST, row.get("digest"))
            and data["published"].get(slot) == row["digest"]}


def _missing_runtime(device):
    # basic_device() returns these two exact results only for committed registry
    # entries. An ambiguous claim or failed ownership check has a different detail.
    return (device.get("name") == f"phone-{device['id']}"
            and "instance_id" in device and device["instance_id"] is None
            and "container_id" in device and device["container_id"] is None
            and "assigned_apk" in device and device["assigned_apk"] is None
            and _matches(_TAG, device.get("resource_tag"))
            and (device.get("status"), device.get("detail")) in (
                ("unknown", "Docker runtime status unavailable."),
                ("stopped", "No owned runtime container is present.")))


def _bound_to_tag(storage, builds, hid, did, tag):
    row = storage.installed_apk_binding(hid, did)
    if (not isinstance(row, dict) or type(row.get("host_id")) is not int or row["host_id"] != hid
            or type(row.get("device_id")) is not int or row["device_id"] != did
            or row.get("resource_tag") != tag or not _matches(_INSTANCE, row.get("instance_id"))
            or not _matches(_DIGEST, row.get("sha256")) or builds.get(row["sha256"]) is None):
        return False
    return hashlib.sha256(b"xenoid-instance/v1\0" + row["instance_id"].encode("ascii")).hexdigest()[:12] == tag


def slots_from_hosts(hosts, builds, *, storage=None):
    """Keep approved bindings through outages, but never invent a missing slot.

    The panel resolves assigned_apk by host, device, instance and resource tag.
    Runtime ownership, APK files and proxy state still need checking on the host.
    """
    slots = {}
    published = None
    seen_hosts = set()
    count = 0
    for host in hosts:
        hid = host.get("id")
        if type(hid) is not int or not 1 <= hid <= MAX_HOST:
            continue
        if hid in seen_hosts:
            raise ValueError("Duplicate network host")
        seen_hosts.add(hid)
        if not host.get("host_key_fingerprint"):
            continue
        approved = []
        seen_devices = set()
        for device in host["devices"]:
            did = device.get("id")
            if type(did) is not int or not 1 <= did <= MAX_DEVICE:
                continue
            if did in seen_devices:
                raise ValueError("Duplicate network device")
            seen_devices.add(did)
            apk = device.get("assigned_apk")
            if (not isinstance(apk, dict) or not _matches(_DIGEST, apk.get("sha256"))
                    or builds.get(apk["sha256"]) is None
                    or not _matches(_INSTANCE, device.get("instance_id"))
                    or not _matches(_TAG, device.get("resource_tag"))):
                if storage is None or not _missing_runtime(device):
                    continue
                if published is None:
                    published = _published_slots()
                if (f"{hid}:{did}" not in published or
                        not _bound_to_tag(storage, builds, hid, did, device["resource_tag"])):
                    continue
                # Keep only the pair for sync.reconcile's existing cache window.
                # Never supply a UUID, APK or container to a live scan.
            approved.append(did)
            count += 1
            if count > MAX_SLOTS:
                raise ValueError("Network profile capacity exceeded")
        if approved:
            slots[hid] = tuple(sorted(approved))
    return dict(sorted(slots.items()))


def approved_slots(storage, builds):
    """Use the panel's own current binding lookup, including transiently offline hosts."""
    return slots_from_hosts(storage.hosts(), builds, storage=storage)
