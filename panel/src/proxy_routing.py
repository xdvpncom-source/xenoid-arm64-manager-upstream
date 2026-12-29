"""Panel-owned domain exceptions for the transparent host proxy."""

import ipaddress
import re
import unicodedata

PROXY_ROUTING_SCHEMA = "dev.xenoid.qa.proxy-routing/v1"
PROXY_FAILURE_SCHEMA = "dev.xenoid.proxy-failure-policy/v1"
DEFAULT_PROXY_FAILURE = {
    "schema": PROXY_FAILURE_SCHEMA,
    "mode": "retry_proxy",
    "retry_delays_seconds": [5, 15, 60],
}
DEFAULT_PROXY_ROUTING = {
    "schema": PROXY_ROUTING_SCHEMA,
    "failure_policy": DEFAULT_PROXY_FAILURE,
    "exceptions": [
        {"domain": domain, "include_subdomains": True}
        for domain in ("us.xdvpn.com", "xdvpn.com", "ir.xdgram.com", "xdgram.com", "github.com")
    ],
}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def normalize_domain(value):
    if not isinstance(value, str) or not value or any(c.isspace() or unicodedata.category(c).startswith("C") for c in value):
        raise ValueError("Enter a DNS domain without whitespace or control characters")
    candidate = value[:-1] if value.endswith(".") else value
    try:
        domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Enter a valid DNS domain") from error
    if not domain or len(domain) > 253 or not all(LABEL.fullmatch(label) for label in domain.split(".")):
        raise ValueError("Enter a DNS domain without wildcard, URL, path or port")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("Use a DNS domain rather than an IP address")
    return domain


def validate_proxy_failure(value):
    if (not isinstance(value, dict)
            or set(value) != {"schema", "mode", "retry_delays_seconds"}
            or value.get("schema") != PROXY_FAILURE_SCHEMA
            or value.get("mode") != "retry_proxy"):
        raise ValueError("Provide a versioned retry_proxy failure policy")
    delays = value["retry_delays_seconds"]
    if (not isinstance(delays, list) or not 1 <= len(delays) <= 8
            or any(type(delay) is not int or not 1 <= delay <= 2**31 - 1 for delay in delays)):
        raise ValueError("Provide 1 to 8 positive integer retry delays in seconds")
    return {"schema": PROXY_FAILURE_SCHEMA, "mode": "retry_proxy",
            "retry_delays_seconds": list(delays)}


def validate_proxy_routing(value):
    if not isinstance(value, dict) or set(value) - {"schema", "exceptions", "failure_policy"}:
        raise ValueError("Provide a proxy routing policy with domain exceptions")
    if value.get("schema", PROXY_ROUTING_SCHEMA) != PROXY_ROUTING_SCHEMA:
        raise ValueError("Unsupported proxy routing schema")
    entries = value.get("exceptions")
    if not isinstance(entries, list):
        raise ValueError("Domain exceptions must be a list; use an empty list to remove all exceptions")
    normalized = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"domain", "include_subdomains"}:
            raise ValueError("Each exception needs a domain and include_subdomains flag")
        if type(entry["include_subdomains"]) is not bool:
            raise ValueError("include_subdomains must be true or false")
        domain = normalize_domain(entry["domain"])
        identity = (domain, entry["include_subdomains"])
        if identity not in seen:
            normalized.append({"domain": domain, "include_subdomains": identity[1]})
            seen.add(identity)
    result = {"schema": PROXY_ROUTING_SCHEMA, "exceptions": normalized}
    if "failure_policy" in value:
        result["failure_policy"] = validate_proxy_failure(value["failure_policy"])
    return result
