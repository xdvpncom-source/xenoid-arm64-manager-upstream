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


def _network_signals(line):
    """Keep the live network state and capability tokens in their own fields."""
    record = re.fullmatch(r"NetworkAgentInfo\{network\{[0-9]+\}\s+(.+)\}", line)
    if not record or line.count("{") != line.count("}"):
        return None
    body = record[1]
    for marker in (r"\bni\{", r"\bnc\{", r"\bTransports:", r"\bCapabilities:"):
        if len(re.findall(marker, body)) != 1:
            return None
    state = re.search(r"\bni\{([^}]*)\}", body)
    network = re.search(r"\bnc\{\[(.*?)\]\}", body)
    if not state or not network:
        return None
    # Match the entire value. Historical policy flags elsewhere in the record
    # and incomplete capability names must not count as current validation.
    tokens = r"([A-Z0-9_]+(?:[&|][A-Z0-9_]+)*)"
    fields = re.search(r"\bTransports:\s*" + tokens + r"\s+Capabilities:\s*" + tokens
                       + r"(?=\s|$)", network[1])
    if not fields:
        return None
    transports, capabilities = (re.split(r"[&|]", field) for field in fields.groups())
    if (len(transports) != len(set(transports)) or len(capabilities) != len(set(capabilities))
            or {"VALIDATED", "NOT_VALIDATED"}.issubset(capabilities)):
        return None
    return state[1], transports, capabilities, network[1]


def vpn_snapshot(dump, uid):
    """Return (handle, tun, IPv4, IPv6, validated) for a unique connected VPN."""
    if not isinstance(dump, str) or not re.fullmatch(r"[0-9]+", str(uid)):
        return None
    sections = re.split(r"(?m)^Current Networks:[ \t]*\r?$", dump)
    if len(sections) != 2:
        return None
    # Reaching EOF after one complete record does not rule out a second VPN.
    boundary = re.search(r"(?m)^\S[^\r\n]*", sections[1])
    if not boundary or not re.fullmatch(r"[^:{}]+:(?:[ \t].*)?", boundary[0]):
        return None
    current = sections[1][:boundary.start()]
    active = []
    for line in current.splitlines():
        line = line.strip()
        if not line.startswith("NetworkAgentInfo"):
            continue
        signals = _network_signals(line)
        if signals is None:
            return None
        info, transports, capabilities, network = signals
        is_vpn = re.match(r"VPN\b", info)
        vpn = "VPN" in transports
        if not is_vpn and not vpn:
            continue
        # A description in "extra:" may contain status-like words.
        state = re.match(r"VPN(?:\[[^\]]*\])?\s+(CONNECTED|DISCONNECTED)(?=\s|$)", info)
        if not state or not vpn or len(re.findall(r"\b(?:CONNECTED|DISCONNECTED)\b", info)) != 1:
            return None
        if state[1] == "DISCONNECTED":
            continue
        active.append((line, network, capabilities))
    if len(active) != 1:
        return None
    line, network, capabilities = active[0]
    for marker in (r"\bOwnerUid:", r"\bhandle\{", r"\blp\{"):
        if len(re.findall(marker, line)) != 1:
            return None
    owner = re.search(r"\bOwnerUid:\s*([0-9]+)(?=\s|$)", network)
    handle = re.search(r"\bhandle\{([1-9][0-9]{0,19})\}", line)
    link = re.search(r"\blp\{\{InterfaceName:\s*(tun[0-9]{1,12})\s+", line)
    if not owner or owner[1] != str(uid) or not handle or not link:
        return None
    ipv4, ipv6 = _vpn_route_families(line[link.end():], link[1])
    return int(handle[1]), link[1], ipv4, ipv6, "VALIDATED" in capabilities
