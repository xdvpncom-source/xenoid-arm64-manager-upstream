"""Passive observations from Android dumpsys connectivity, without network probes."""

import ipaddress
import re


def _vpn_default_kind(action, family, iface):
    action = re.sub(r"\s+mtu\s+[0-9]+$", "", action, flags=re.I)
    if action.lower() in ("unreachable", "prohibit", "blackhole"):
        return "blocked"
    via = re.fullmatch(r"->\s+(\S+)\s+(\S+)", action)
    if not via or via[2] != iface:
        return "unknown"
    try:
        gateway = ipaddress.ip_address(via[1])
    except ValueError:
        return "unknown"
    if gateway.version != family or gateway.is_multicast or gateway.is_loopback:
        return "unknown"
    return "routed"


def _vpn_route_families(link, iface):
    # Stacked links have their own route lists. Only the primary link counts.
    primary = re.split(r"\b(?:Stacked|InterfaceName):|\}\}", link, maxsplit=1)[0]
    routes = re.findall(r"\bRoutes:\s*\[([^\[\]]*)\]", primary)
    if len(routes) != 1:
        return "unknown", "unknown"
    kinds = {4: set(), 6: set()}
    if routes[0].strip():
        for route in routes[0].split(","):
            fields = route.split(maxsplit=1)
            if not fields:
                return "unknown", "unknown"
            prefix = fields[0]
            try:
                subnet = ipaddress.ip_network(prefix)
            except ValueError:
                if ":" in prefix:
                    kinds[6].add("unknown")
                elif "." in prefix:
                    kinds[4].add("unknown")
                else:
                    return "unknown", "unknown"
                continue
            if subnet.prefixlen == 0:
                action = fields[1].strip() if len(fields) == 2 else ""
                kinds[subnet.version].add(_vpn_default_kind(action, subnet.version, iface))

    def status(values):
        if not values:
            return "missing"
        return next(iter(values)) if len(values) == 1 else "unknown"

    return status(kinds[4]), status(kinds[6])


def vpn_snapshot(dump, uid):
    """Return (handle, tun, IPv4, IPv6, validated) for a unique connected VPN."""
    if not isinstance(dump, str) or not re.fullmatch(r"[0-9]+", str(uid)):
        return None
    sections = re.split(r"(?m)^Current Networks:[ \t]*\r?$", dump)
    if len(sections) != 2:
        return None
    current = re.split(r"(?m)^\S", sections[1], maxsplit=1)[0]
    active = []
    for line in current.splitlines():
        if not line.lstrip().startswith("NetworkAgentInfo{network{"):
            continue
        state = re.search(r"\bni\{VPN\b([^}]*)\}", line)
        transports = re.search(r"\bTransports:\s*([^\]]*?)\s+Capabilities:", line)
        vpn = bool(transports and re.search(r"\bVPN\b", transports[1]))
        if not state and not vpn:
            continue
        if state and re.search(r"\bDISCONNECTED\b", state[1]):
            continue
        if not state or not vpn or not re.search(r"\bCONNECTED\b", state[1]):
            return None
        active.append(line)
    if len(active) != 1:
        return None
    line = active[0]
    owners = re.findall(r"\bOwnerUid:\s*([0-9]+)\b", line)
    handles = re.findall(r"\bhandle\{([1-9][0-9]{0,19})\}", line)
    link = re.search(r"\blp\{\{InterfaceName:\s*(tun[0-9]{1,12})\s+", line)
    if owners != [str(uid)] or len(handles) != 1 or not link:
        return None
    ipv4, ipv6 = _vpn_route_families(line[link.end():], link[1])
    caps = re.search(r"\bCapabilities:\s*([A-Z0-9_&|]+)", line)
    validated = bool(caps and re.search(r"\bVALIDATED\b", caps[1]))
    return int(handles[0]), link[1], ipv4, ipv6, validated
