"""One passive scan of the paired network service's inventory. Does not publish profiles."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from vpn_health import REPORT, observation_key, public_observation

BASE = Path("/opt/xenoid-foxi-network")
HERE = Path(__file__).resolve().parent
DEBUG_APK_SHA256 = "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a"
PINS = {
    "host.py": "040c9c802ed1abe7b5765acc529038b84c3b8bdab21cf24fc3deb3be2a89c186",
    "inventory.py": "277be0b22553ead87d963881fca539f2943f8ed077bfd775bc6cdf0a456ddc59",
    "network_slots.py": "73d100118ed116c1c38badb5fe19bdb7c9e6670adcad5b4d5f53c4b7ba171861",
}


def host_code(base=BASE):
    for name, digest in PINS.items():
        if hashlib.sha256((base / name).read_bytes()).hexdigest() != digest:
            raise RuntimeError("Unrecognized network service revision")
    # Only the existing input validation, constants and container lease checks.
    # Exclude profile reads and all network selection code.
    header, separator, _ = (base / "host.py").read_text().partition("\ndef path_fd(")
    if not separator or "def lease(d):" not in header:
        raise RuntimeError("Missing lease reader")
    return "\n".join([header, (HERE / "routes.py").read_text(), (HERE / "observe.py").read_text()])


def active(service, hosts):
    slots = {}
    for h in hosts:
        for device in service.inventory(service.s.get_host(h)):
            slots[h, device["id"]] = device
    with service.s.connection() as db:
        records = db.execute("""SELECT host_id,device_id,instance_id,resource_tag,
                                run_id,iteration,state,assigned_apk FROM device_script_runs
                                WHERE is_current=1 AND state='running' AND desired='run'""")
        entries = {}
        for record in records:
            row = dict(record)
            slot = row["host_id"], row["device_id"]
            device = slots.get(slot)
            if not device or not device.get("bound") or not device.get("container_id"):
                continue
            if any(row[k] != device[k] for k in ("instance_id", "resource_tag")):
                continue
            row["assigned_apk"] = json.loads(row["assigned_apk"] or "null")
            key = observation_key(row)
            if key and service.BUILDS.get(row["assigned_apk"]["sha256"]) == device["bound"]:
                entries[slot] = (key, device["bound"], device["container_id"])
    return entries


def correlate(before, after, samples, started, now):
    snapshot = {}
    for host, result in samples.items():
        items = result.get("items") if isinstance(result, dict) else None
        if not isinstance(items, list) or not all(isinstance(item, dict)
                                                  and type(item.get("id")) is int for item in items):
            continue
        if len(set(item["id"] for item in items)) != len(items):
            continue
        for item in items:
            slot = host, item["id"]
            observed = public_observation(item, now)
            if not observed or observed["observed"] < started - 2:
                continue
            if slot in before and before[slot] == after.get(slot):
                key, version, _ = before[slot]
                if item.get("version") == version:
                    snapshot[key] = observed
    return snapshot


def publish(snapshot, report=REPORT):
    with tempfile.NamedTemporaryFile("w", dir=report.parent, delete=False) as out:
        try:
            json.dump(snapshot, out, separators=(",", ":"))
            out.flush()
            os.fchmod(out.fileno(), 0o640)
            os.replace(out.name, report)
        finally:
            Path(out.name).unlink(missing_ok=True)


def main():
    code = host_code()
    sys.path.insert(0, str(BASE))
    import inventory as service
    # This process is a read-only observer. Do not enroll a debug APK in
    # the network profile service or replace the release mapping there.
    service.BUILDS = {**service.BUILDS, DEBUG_APK_SHA256: 45}
    hosts = list(service.SLOTS)
    before = active(service, hosts)
    started = int(time.time())
    samples = service.scan(hosts, code)
    after = active(service, hosts)
    snapshot = correlate(before, after, samples, started, time.time())
    publish(snapshot)
    print("Hosts sampled %d, stable Android VPN observations %d" %
          (sum("items" in r for r in samples.values()), len(snapshot)))


if __name__ == "__main__":
    main()
