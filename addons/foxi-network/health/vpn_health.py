"""Read a minimal per-attempt observation. No access to control data or SSH from the web worker."""
import hashlib
import json
import re
import time
from pathlib import Path


REPORT = Path("/run/xenoid-vpn-health/observations.json")
TTL = 75
FAMILIES = ("routed", "missing", "unknown", "blocked")
PERMISSIONS = ("allow", "ignore", "deny", "default", "unknown")


def observation_key(row):
    run, iteration = row["run_id"], row["iteration"]
    if (row["state"] != "running" or type(iteration) is not int or iteration <= 0
            or not isinstance(run, str) or not re.fullmatch("[0-9a-f]{32}", run)):
        return None
    apk = (row["assigned_apk"] or {}).get("sha256")
    if not isinstance(apk, str) or not re.fullmatch("[0-9a-f]{64}", apk):
        return None
    data = [row["host_id"], row["device_id"], run, iteration, apk]
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()


def public_observation(item, now):
    if (not isinstance(item, dict) or type(item.get("observed")) is not int
            or not 0 <= now - item["observed"] < TTL
            or item.get("v4") not in FAMILIES or item.get("v6") not in FAMILIES
            or type(item.get("validated")) is not bool or item.get("permission") not in PERMISSIONS):
        return None
    return {k: item[k] for k in ("observed", "v4", "v6", "permission", "validated")}


def attach_observations(result, report=REPORT):
    """Enrich only the authenticated assignment response, never the loop or its receipts."""
    try:
        with report.open("rb") as stream:
            snapshot = json.loads(stream.read(65537))
        if not isinstance(snapshot, dict):
            return result
        now = time.time()
        for row in result["assignments"]:
            item = public_observation(snapshot.get(observation_key(row)), now)
            if item is not None:
                row["android_vpn"] = item
    except (OSError, ValueError, AttributeError, KeyError, TypeError, RecursionError):
        pass
    return result
