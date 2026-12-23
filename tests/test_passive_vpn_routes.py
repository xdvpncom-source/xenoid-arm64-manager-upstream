"""Synthetic connectivity snapshots. No device or network access required."""

from pathlib import Path
import runpy
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "addons/foxi-network/health/routes.py"
vpn_snapshot = runpy.run_path(str(SOURCE))["vpn_snapshot"]
V4 = "0.0.0.0/0 -> 0.0.0.0 tun0 mtu 0"
V6 = "::/0 -> :: tun0 mtu 0"
LOCAL = "192.0.2.0/30 -> 0.0.0.0 tun0 mtu 0"
BLOCK = "::/0 unreachable mtu 0"


def record(*routes):
    return (
        "  NetworkAgentInfo{network{123} handle{123456789} ni{VPN CONNECTED extra} "
        "lp{{InterfaceName: tun0 LinkAddresses: [192.0.2.1/30] "
        "Routes: [ " + ",".join(routes) + " ]}} "
        "nc{[ Transports: VPN Capabilities: INTERNET&VALIDATED OwnerUid: 10123 ]}}"
    )


def dump(*lines):
    return "Current Networks:\n" + "\n".join(lines) + "\nNetwork Requests:\n"


class PassiveVpnRoutes(unittest.TestCase):
    def test_android_blocked_v6_is_distinct_from_ipv4(self):
        sample = record(V4, BLOCK, LOCAL)
        self.assertEqual(vpn_snapshot(dump(sample), 10123),
                         (123456789, "tun0", "routed", "blocked", True))

    def test_family_statuses_are_independent(self):
        for routes, expected in [
            ((), ("missing", "missing")),
            ((LOCAL,), ("missing", "missing")),
            ((V4,), ("routed", "missing")),
            ((V6,), ("missing", "routed")),
            ((V4, V6), ("routed", "routed")),
            ((V4, V6, BLOCK), ("routed", "unknown")),
            (("0.0.0.0/0 prohibit", "::/0 blackhole"), ("blocked", "blocked")),
            ((V4, "::/0 throw mtu 0"), ("routed", "unknown")),
            ((V4, "::/0"), ("routed", "unknown")),
            ((V4, "::/bad -> :: tun0"), ("routed", "unknown")),
            ((V4, "::/0 -> :: tun1"), ("routed", "unknown")),
            ((V4, "::/0 -> 0.0.0.0 tun0"), ("routed", "unknown")),
            ((V4, "::/0 -> nonsense tun0"), ("routed", "unknown")),
            ((V4, "::/0 -> :: tun0 mtu invalid"), ("routed", "unknown")),
        ]:
            with self.subTest(routes=routes):
                self.assertEqual(vpn_snapshot(dump(record(*routes)), "10123")[2:4], expected)

    def test_other_networks_and_history_do_not_contribute(self):
        current = record(V4).replace("&VALIDATED", "&NOT_VALIDATED")
        mobile = record(V6).replace("VPN", "MOBILE").replace("tun0", "rmnet_data0")
        old = record(V6).replace("CONNECTED", "DISCONNECTED")
        sample = dump(mobile, current, old) + record(V6)
        self.assertEqual(vpn_snapshot(sample, 10123),
                         (123456789, "tun0", "routed", "missing", False))

    def test_android_format_variants_and_current_capabilities(self):
        line = (record(V4, "0:0:0:0:0:0:0:0/0 -> :: tun0 mtu 0")
                .replace("ni{VPN CONNECTED extra}", "ni{VPN[] CONNECTED extra: }")
                .replace("lp{{", "Score(60) everValidated lp{{")
                .replace("Transports: VPN", "Transports: WIFI|VPN")
                .replace("10123 ]}}", "10123 AdminUids: [10123] ]} factorySerialNumber{1}}"))
        for token, expected in [("VALIDATED", True), ("EVER_VALIDATED", False),
                                ("NOT_VALIDATED", False), ("VALIDATED_OTHER", False)]:
            with self.subTest(token=token):
                sample = dump(line.replace("VALIDATED", token)).replace("\n", "\r\n")
                self.assertEqual(vpn_snapshot(sample, 10123),
                                 (123456789, "tun0", "routed", "routed", expected))

    def test_incomplete_section_or_record_is_not_a_unique_vpn(self):
        line = record(V4, V6)
        with_serial = line[:-1] + " factorySerialNumber{1}}"
        for sample in [
            dump(line).split("Network Requests:")[0],
            dump(line).replace("Network Requests:", "Network Req"),
            dump(line[:-1]), dump(line[:-2]), dump(line[:-10]),
            dump(with_serial[:-1]),
            dump(line, "  NetworkAgentInfo{truncated"),
            dump(line, "  NetworkAgentInfo{network{124} ni{VPN CONNECTED}}"),
            dump(line, line[:-1]), dump(line + line),
        ]:
            with self.subTest(sample=sample):
                self.assertIsNone(vpn_snapshot(sample, 10123))

    def test_malformed_or_contradictory_signals_are_not_a_receipt(self):
        line = record(V4)
        for field, replacement in [
            ("VALIDATED", "VALIDATEDxyz"),
            ("VALIDATED", "VALIDATED-OLD"),
            ("VALIDATED", "VALIDATED&NOT_VALIDATED"),
            ("VALIDATED", "VALIDATED&VALIDATED"),
            ("Transports: VPN", "Transports: VPN Transports: WIFI"),
            ("OwnerUid:", "Transports: WIFI Capabilities: INTERNET OwnerUid:"),
            ("OwnerUid:", "Capabilities: INTERNET OwnerUid:"),
            ("OwnerUid:", "OwnerUid: malformed OwnerUid:"),
            ("handle{", "handle{0} handle{"),
            ("ni{VPN", "ni{VPN DISCONNECTED} ni{VPN"),
            ("CONNECTED", "CONNECTED DISCONNECTED"),
            ("CONNECTED", "CONNECTING extra: CONNECTED"),
            ("lp{{", "lp{{InterfaceName: tun1 }} lp{{"),
            ("nc{[", "nc{[ ]} nc{["),
        ]:
            with self.subTest(replacement=replacement):
                self.assertIsNone(vpn_snapshot(dump(line.replace(field, replacement)), 10123))

    def test_missing_primary_routes_cannot_borrow_a_stacked_route(self):
        line = record(V6).replace("Routes:", "Stacked: [ {InterfaceName: tun1 Routes:")
        line = line.replace("]}} nc{", "]} ]}} nc{")
        self.assertEqual(vpn_snapshot(dump(line), 10123)[2:4], ("unknown", "unknown"))

    def test_untrusted_or_ambiguous_network(self):
        line = record(V4, V6)
        for sample in [
            None, "", line, dump(), dump(line) + dump(line), dump(line, line),
            dump(line, line.replace("10123", "10124")),
            dump(line.replace("CONNECTED", "DISCONNECTED")),
            dump(line.replace("Transports: VPN", "Transports: WIFI")),
            dump(line.replace("ni{VPN", "ni{WIFI")),
            dump(line.replace("OwnerUid: 10123", "OwnerUid: 101234")),
            dump(line.replace("OwnerUid: 10123", "")),
            dump(line.replace("handle{123456789}", "")),
            dump(line.replace("handle{123456789}", "handle{0}")),
            dump(line.replace("tun0", "rmnet_data0")),
        ]:
            with self.subTest(sample=sample):
                self.assertIsNone(vpn_snapshot(sample, 10123))


if __name__ == "__main__":
    unittest.main()
