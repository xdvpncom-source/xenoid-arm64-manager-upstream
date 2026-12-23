#!/usr/bin/env python3
"""Exercise the native proxy agent's recovery loop without Docker or a network."""
import copy
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

CORE = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(CORE / "src"))
from xenoid.proxy_source import compile_source

SOURCE = CORE / "runtime" / "engine" / "xenoid-proxy-agent.py"
SPEC = importlib.util.spec_from_file_location("proxy_recovery_agent", SOURCE)
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)

MANIFEST = dict(instanceId="12345678-1234-4234-8234-123456789abc", resourceTag="123456789abc",
                runtimeEpoch="a" * 64, manifestDigest="b" * 64, generation=1,
                engine={"binarySha256": "c" * 64})
CAPS = {key: "Udp" not in key for key in agent.CAPABILITY_KEYS}


class Fixture:
    """Keep the real desired-state, engine-status, report and data-plane validators."""

    def __init__(self, *outcomes):
        self.now = 0
        self.polls = 0
        self.closed = False
        self.outcomes = iter(outcomes)
        self.events = {}
        self.actions = []
        self.probes = []
        self.reports = []
        self.health = []
        self.desired = dict(
            schemaVersion=2, instanceId=MANIFEST["instanceId"], generation=7, checkId=1,
            enabled=True, source=dict(kind="endpoint", value="socks5://proxy.example.net:1080#node",
                                      selectedNode="node", udpAllowed=False,
                                      allowInsecureHttp=False, ipv6Allowed=True))
        self.live = {key: MANIFEST[key] for key in
                     ("instanceId", "resourceTag", "runtimeEpoch", "manifestDigest")}
        self.live.update(ok=True, generation=7, phase="quarantined", structuralApplied=False,
                         dataPlaneVerified=False, selectedNode="", nodeCount=0,
                         capabilities={key: False for key in CAPS},
                         counters={key[:-5] + stage: 0 for key in CAPS
                                   for stage in ("Ingress", "Uplink", "Egress")})
        self.engine = SimpleNamespace(generation=7, call=self.engine_call,
                                      write_config=self.write_config)

    def monotonic(self):
        return 1000 + self.now

    def sleep(self, seconds):
        if seconds <= 0:
            raise AssertionError("agent entered a busy loop")
        self.now += seconds
        if self.now >= self.end:
            agent._STOP = True

    def write_config(self, value):
        if (value["generation"] != self.desired["generation"]
                or value["config"]["rules"] != ["MATCH,GLOBAL"]
                or [p["type"] for p in value["config"]["proxies"]] != ["socks5"]):
            raise AssertionError("unexpected route or generation")
        self.actions.append((self.now, "write"))

    def engine_call(self, action, body, *, timeout=None):
        if action == "status":
            return copy.deepcopy(self.live), None
        if action == "apply":
            if body["target"] == "previous":
                action = "rollback"
            elif body["commit"]:
                action = "commit"
        self.actions.append((self.now, action))
        if action == "apply":
            self.live.update(generation=self.engine.generation, phase="active",
                             structuralApplied=True, dataPlaneVerified=False)
        elif action in ("quarantine", "rollback", "prepare"):
            self.live.update(phase="quarantined", structuralApplied=False, dataPlaneVerified=False)
        elif action == "off":
            if self.desired["enabled"]:
                raise AssertionError("agent released direct traffic on its own")
            self.live.update(generation=self.engine.generation, phase="off",
                             structuralApplied=True, dataPlaneVerified=True)
        elif action != "commit":
            raise AssertionError(action)
        return {"ok": True}, None

    def call(self, operation, body):
        if operation == "desired":
            self.polls += 1
            if self.polls > 1000:
                raise AssertionError("agent stopped advancing the clock")
            for when in sorted(self.events):
                if when <= self.now:
                    self.events.pop(when)()
            return copy.deepcopy(self.desired)
        if operation == "report":
            self.reports.append((self.now, copy.deepcopy(body)))
            return {}
        if operation != "probe":
            raise AssertionError(operation)
        outcome = next(self.outcomes, "ok")
        self.probes.append((self.now, self.desired["generation"], body["checkId"], outcome))
        if outcome == "bad_reply":
            return {}
        if outcome == "ok":
            for name in self.live["counters"]:
                if not name.endswith("UdpEgress"):
                    self.live["counters"][name] += 1
        error = "" if outcome in ("ok", "stale_counters") else outcome
        caps = CAPS.copy() if not error else {key: False for key in CAPS}
        if outcome == "blocked_udp_replied":
            caps["v4UdpProxy"] = True
            error = "probe_timeout"
        if outcome == "route_lost_during_probe":
            self.live["structuralApplied"] = False
            error = "probe_timeout"
        return dict(checkId=body["checkId"], elapsedMs=50, capabilities=caps, errorCode=error)

    def close(self):
        self.closed = True

    def write_health(self, manifest, phase, generation, code=""):
        self.health.append((self.now, phase, generation, code))

    @staticmethod
    def compile(manifest, source, metadata):
        compiled = compile_source(source["kind"], source["value"], source["selectedNode"],
                                  source["udpAllowed"], source["allowInsecureHttp"],
                                  source["ipv6Allowed"])
        return {"config": compiled.config, "nodeNames": list(compiled.node_names)}

    def request(self, when, **changes):
        self.events[when] = lambda: self.desired.update(changes)

    def run(self, seconds):
        self.end = seconds
        with patch.multiple(agent, time=self, _STOP=False, _ENGINE=self.engine,
                            DaemonChannel=lambda *_: self, _validate_binary=lambda *_: None,
                            _write_health=self.write_health, _compile_source=self.compile):
            return agent._run(MANIFEST, Path("fixture.json"), bytearray(), bytearray(),
                              copy.deepcopy(self.live))


class RecoveryTests(unittest.TestCase):
    def test_outage_retains_route_and_only_real_probe_restores_success(self):
        for error in ("probe_timeout", "probe_failed", "proxy_outbound_unavailable"):
            with self.subTest(error=error):
                f = Fixture("ok", error, error, error, error, "ok")
                f.request(3, checkId=2)
                self.assertEqual(f.run(156), 0)
                self.assertTrue(f.closed)
                self.assertEqual(f.actions, [(0, "write"), (0, "apply"), (0, "commit")])
                self.assertEqual([(g, c, r) for _, g, c, r in f.probes],
                                 [(7, 1, "ok")] + [(7, 2, error)] * 4 + [(7, 2, "ok")])
                times = [t for t, *_ in f.probes[1:]]
                for a, b, delay in zip(times, times[1:], (5, 15, 60, 60)):
                    self.assertGreaterEqual(b - a, delay)
                    self.assertLess(b - a, delay + agent.POLL_SECONDS)
                pending = [r for t, r in f.reports if times[0] <= t < times[-1]]
                self.assertTrue(pending)
                for report in pending:
                    self.assertEqual(report["phase"], "error")
                    self.assertEqual(report["errorCode"], error)
                    self.assertFalse(report["dataPlaneVerified"])
                self.assertFalse(any(phase == "ready" for t, phase, *_ in f.health
                                     if times[0] < t < times[-1]))
                when, proof = f.reports[-1]
                self.assertEqual((when, proof["generation"], proof["checkId"]), (times[-1], 7, 2))
                self.assertTrue(proof["structuralApplied"] and proof["dataPlaneVerified"])
                self.assertEqual(proof["capabilities"], CAPS)
                self.assertEqual(proof["counters"]["v4TcpEgress"], 2)

    def test_digest_refresh_cannot_turn_a_long_outage_into_success(self):
        f = Fixture("ok", *(["probe_timeout"] * 20))
        f.request(3, checkId=2)
        self.assertEqual(f.run(366), 0)
        self.assertGreater(f.probes[-1][0], agent.REFRESH_SECONDS)
        self.assertEqual(f.actions, [(0, "write"), (0, "apply"), (0, "commit")])
        self.assertFalse(any(r["dataPlaneVerified"] for t, r in f.reports if t >= 3))
        self.assertFalse(any(phase == "ready" for t, phase, *_ in f.health if t > 3))
        self.assertEqual(f.live["phase"], "active")

    def test_initial_failure_cannot_claim_a_previous_proof(self):
        f = Fixture("probe_timeout", "ok")
        self.assertEqual(f.run(15), 0)
        self.assertIn((0, "rollback"), f.actions)
        self.assertFalse(any(r["dataPlaneVerified"] for t, r in f.reports if t == 0))
        self.assertGreaterEqual(f.probes[1][0], 5)
        self.assertTrue(f.reports[-1][1]["dataPlaneVerified"])

    def test_successful_socket_result_with_stale_counters_is_not_proof(self):
        f = Fixture("ok", "probe_timeout", "stale_counters")
        f.request(3, checkId=2)
        self.assertEqual(f.run(11), 0)
        self.assertEqual(f.probes[-1][3], "stale_counters")
        self.assertFalse(any(r["dataPlaneVerified"] for t, r in f.reports if t >= 3))

    def test_timeout_cannot_hide_a_response_on_blocked_udp(self):
        f = Fixture("ok", "blocked_udp_replied")
        f.request(3, checkId=2)
        self.assertEqual(f.run(5), 0)
        self.assertEqual(f.reports[-1][1]["errorCode"], "data_plane_unverified")
        self.assertEqual(f.reports[-1][1]["phase"], "quarantined")
        self.assertFalse(f.reports[-1][1]["dataPlaneVerified"])

    def test_outage_cannot_retain_a_route_that_broke_during_the_probe(self):
        f = Fixture("ok", "route_lost_during_probe", "ok")
        f.request(3, checkId=2)
        self.assertEqual(f.run(18), 0)
        self.assertIn((3, "quarantine"), f.actions)
        self.assertEqual(sum(a == "commit" for _, a in f.actions), 2)
        self.assertEqual([r["errorCode"] for _, r in f.reports if "errorCode" in r],
                         ["engine_process_failed"])
        self.assertTrue(f.reports[-1][1]["dataPlaneVerified"])

    def test_periodic_audit_repairs_a_broken_or_stale_route(self):
        for broken in (dict(phase="quarantined", structuralApplied=False),
                       dict(structuralApplied=False), dict(generation=6)):
            with self.subTest(broken=broken):
                f = Fixture("ok", "ok")
                f.events[3] = lambda: f.live.update(broken)
                self.assertEqual(f.run(48), 0)
                self.assertEqual([a for _, a in f.actions if a in ("write", "apply", "commit")],
                                 ["write", "apply", "commit"] * 2)
                self.assertEqual(len(f.probes), 2)
                self.assertEqual((f.live["generation"], f.live["phase"]), (7, "active"))
                self.assertTrue(f.reports[-1][1]["dataPlaneVerified"])

    def test_new_generation_or_check_interrupts_backoff(self):
        for generation in (7, 8):
            with self.subTest(generation=generation):
                f = Fixture("ok", "probe_timeout", "ok")
                f.request(3, checkId=2)
                f.request(6, generation=generation, checkId=3)
                self.assertEqual(f.run(18), 0)
                self.assertEqual(f.probes, [(0, 7, 1, "ok"), (3, 7, 2, "probe_timeout"),
                                            (6, generation, 3, "ok")])
                self.assertEqual(sum(a == "commit" for _, a in f.actions), 1 if generation == 7 else 2)
                self.assertEqual(f.reports[-1][1]["checkId"], 3)

    def test_explicit_off_interrupts_backoff_without_reactivation(self):
        f = Fixture("ok", "probe_failed")
        f.request(3, checkId=2)
        f.request(6, generation=8, enabled=False)
        self.assertEqual(f.run(36), 0)
        self.assertEqual(len(f.probes), 2)
        self.assertEqual([(t, a) for t, a in f.actions if t > 0], [(6, "off")])
        self.assertEqual(f.reports[-1][1]["phase"], "off")

    def test_invalid_probe_channel_is_fatal_even_after_a_timeout(self):
        f = Fixture("ok", "probe_timeout", "bad_reply")
        f.request(3, checkId=2)
        with self.assertRaises(agent.ChannelAuthenticationFailure) as caught:
            f.run(120)
        self.assertEqual(caught.exception.code, "agent_channel_auth_failed")
        self.assertTrue(f.closed)
        self.assertEqual(len(f.probes), 3)
        self.assertFalse(any(r["dataPlaneVerified"] for t, r in f.reports if t >= 3))

    def test_changed_device_or_replayed_desired_state_is_fatal_during_backoff(self):
        for change in (dict(generation=6), dict(checkId=1), dict(instanceId="other")):
            with self.subTest(change=change):
                f = Fixture("ok", "probe_timeout")
                f.request(3, checkId=2)
                f.request(6, **change)
                with self.assertRaises(agent.ChannelAuthenticationFailure):
                    f.run(18)
                self.assertTrue(f.closed)
                self.assertEqual(len(f.probes), 2)
                self.assertFalse(any(t >= 6 for t, _ in f.actions))


if __name__ == "__main__":
    unittest.main()
