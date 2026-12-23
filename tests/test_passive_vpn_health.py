"""The panel must never turn a stale or unrelated sample into a VPN receipt."""
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1] / "addons/foxi-network/health"


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


health = module("vpn_health")
with patch.dict(sys.modules, {"vpn_health": health}):
    collect = module("collect")
observe = module("observe")
observe.vpn_snapshot = module("routes").vpn_snapshot


def sample(**changes):
    base = dict(observed=100, v4="routed", v6="blocked", validated=True, permission="allow")
    return dict(base, **changes)


def row(**changes):
    return dict(dict(host_id=1, device_id=2, iteration=3, run_id="a"*32, state="running",
                     assigned_apk={"sha256": "f"*64}), **changes)


class HealthTests(unittest.TestCase):
    def test_single_explicit_permission(self):
        for text in ("", "No operations.", "ACTIVATE_VPN: allowOnce", "ACTIVATE_VPN: allow\nACTIVATE_VPN: allow",
                     "Uid mode: ACTIVATE_VPN: ignore\nACTIVATE_VPN: allow", "ACTIVATE_VPN: allowed"):
            self.assertEqual(observe.permission_mode(text), "unknown")
        self.assertEqual(observe.permission_mode("ACTIVATE_VPN: allow; time=+1m"), "allow")

    def test_age_and_schema(self):
        self.assertEqual(health.public_observation(sample(private="omitted"), 174), sample())
        for data in [None, sample(observed=180), sample(observed=99), sample(v6="routed?"),
                     sample(validated=1), sample(permission="OK"), sample(observed=100.25)]:
            self.assertIsNone(health.public_observation(data, 174))

    def test_unstable_android_state(self):
        def probe(second=42, uid=10111, user="0", mode="ACTIVATE_VPN: allow", validated="VALIDATED"):
            ids = iter([10111, uid])
            users = iter(["0", user])
            handles = iter([(42, "VALIDATED"), (second, validated)])

            def android(*command):
                if command[0] == "am":
                    return next(users)
                if command[0] == "dumpsys":
                    h, flag = next(handles)
                    return ("Current Networks:\n  NetworkAgentInfo{network{123} handle{" + str(h)
                            + "} ni{VPN CONNECTED} lp{{InterfaceName: tun0 Routes: [ 0.0.0.0/0 -> "
                            "0.0.0.0 tun0 mtu 0,::/0 unreachable mtu 0 ]}} nc{[ Transports: VPN "
                            "Capabilities: INTERNET&" + flag + " OwnerUid: 10111 ]}}\nOther:\n")
                if command[1] == "package":
                    return "package:test.app versionCode:45 uid:" + str(next(ids))
                self.assertEqual(command[1], "appops")
                return mode

            return observe.inspect_vpn(android, "test.app", 45)

        self.assertEqual(probe(), dict(v4="routed", v6="blocked", permission="allow", validated=True))
        self.assertEqual(probe(mode="")["permission"], "unknown")
        for changed in [dict(second=13), dict(user="1"), dict(uid=10112), dict(validated="EVER_VALIDATED")]:
            self.assertIsNone(probe(**changed))

    def test_slot_binding(self):
        good = {(1, 2): ("abc", 45, "cid")}
        item = sample(version=45, id=2)

        def correlate(after=good, items=None, start=99):
            return collect.correlate(good, after, {1: {"items": [item] if items is None else items}}, start, 110)

        self.assertEqual(correlate(), {"abc": sample()})
        self.assertEqual(correlate(start=105), {})
        for items in ([], [item, item], [dict(item, version=32)], [dict(item, id=1)], [None]):
            self.assertEqual(correlate(items=items), {})
        for after in ({}, {(1, 2): ("abc", 45, "other")}, {(1, 2): ("def", 45, "cid")}):
            self.assertEqual(correlate(after), {})

    def test_authenticated_response_only_current_round(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)/"snapshot"
            result = {"assignments": [row(), row(state="stopped"), row(iteration=4), row(run_id="b"*32),
                                      row(run_id=None), row(host_id=2), row(device_id=5), row(assigned_apk=None)]}
            health.attach_observations(result, out)
            self.assertTrue(all("android_vpn" not in a for a in result["assignments"]))
            out.write_text("not JSON")
            health.attach_observations(result, out)
            self.assertTrue(all("android_vpn" not in a for a in result["assignments"]))
            now = int(time.time())
            collect.publish({health.observation_key(row()): sample(observed=now)}, out)
            self.assertEqual(out.stat().st_mode & 0o777, 0o640)
            self.assertNotIn("a"*32, out.read_text())
            self.assertEqual(len(json.loads(out.read_text())), 1)
            health.attach_observations(result, out)
            self.assertEqual(result["assignments"][0].pop("android_vpn"), sample(observed=now))
            self.assertTrue(all("android_vpn" not in a for a in result["assignments"]))


if __name__ == "__main__":
    unittest.main()
