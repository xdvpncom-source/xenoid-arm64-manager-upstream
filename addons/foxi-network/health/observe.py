"""Read the current VPN state. The paired collector supplies lease(), rd() and vpn_snapshot()."""
import re
import time
from pathlib import Path


def permission_mode(output):
    rows = [line.strip() for line in output.strip().splitlines() if line.strip()]
    if len(rows) == 1:
        match = re.fullmatch(r"ACTIVATE_VPN\s*:\s*(allow|ignore|deny|default)(?:\s*;.*)?", rows[0], re.I)
        if match:
            return match[1].lower()
    return "unknown"


def inspect_vpn(android, package, version):
    def owner():
        if android("am", "get-current-user") != "0":
            return None
        text = android("cmd", "package", "list", "packages", "-U", "--show-versioncode",
                       "--user", "0", package)
        m = re.fullmatch(r"package:" + re.escape(package) + " versionCode:" + str(version)
                         + r" uid:(\d+)", text)
        if m and 10000 <= int(m[1]) < 100000:
            return int(m[1])

    uid = owner()
    if uid is None:
        return None
    first = vpn_snapshot(android("dumpsys", "connectivity"), uid)
    if first is None:
        return None
    grant = permission_mode(android("cmd", "appops", "get", "--user", "0", package, "ACTIVATE_VPN"))
    second = vpn_snapshot(android("dumpsys", "connectivity"), uid)
    if second != first or owner() != uid:
        return None
    _, _, v4, v6, validated = first
    return dict(v4=v4, v6=v6, validated=validated, permission=grant)


def observe_network(device):
    item = {"id": device["id"], "observed": int(time.time())}
    try:
        version = device.get("bound")
        if version not in builds:
            return item
        identity = lease(device)
        container, pid = identity[:2]
        if not re.search(r"(?m)^\s*tun\d+:", Path("/proc", str(pid), "net/dev").read_text()):
            return item

        def android(*args):
            return rd(["docker", "exec", container, *args], t=4)

        result = inspect_vpn(android, pkg, version)
        if result is not None and lease(device) == identity:
            item.update(result, version=version)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        pass
    return item


if __name__ == "__main__":
    with ThreadPoolExecutor(2) as pool:
        items = list(pool.map(observe_network, cfg["devices"]))
    print(json.dumps({"items": items}))
