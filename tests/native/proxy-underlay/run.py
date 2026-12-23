#!/usr/bin/env python3
"""Runtime-free regression tests for the manifest-owned proxy underlay."""
from argparse import Namespace
from contextlib import ExitStack, contextmanager
import copy
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

CORE = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(CORE / "src"))
from xenoid.backend.proxy import ProxyMixin
from xenoid.backend.observe import _active_proxy_matches
from xenoid import cli, daemon_client
from xenoid.cli import parser as cli_parser
from xenoid.config import InstanceError
from xenoid.daemon_client import DaemonClient, wait_for_proxy_check
from xenoid.operation_lock import OPERATION_LOCK_TIMEOUT_ENV, operation_lock_is_held
from xenoid.proxy_controller import ProxyController

SOURCE = CORE / "runtime" / "engine" / "xenoid-proxy-engine.py"
SPEC = importlib.util.spec_from_file_location("proxy_underlay_engine", SOURCE)
engine = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(engine)

MANIFEST = {"android": {"ipv4": "172.31.0.74", "ipv6": "fd78:656e:6f69:4::10",
                        "mac": "02:42:ac:1f:00:4a"}}
BASE = ["nsenter", "--target", "123", "--net", "ip"]


class NetworkSnapshot:
    def __init__(self, vpn=False):
        self.links = [{"ifindex": 12, "ifname": "rmnet_data0",
                       "address": MANIFEST["android"]["mac"], "addr_info": [
                           {"family": "inet", "scope": "global",
                            "local": MANIFEST["android"]["ipv4"], "prefixlen": 28}]}]
        if vpn:
            self.links.append({"ifindex": 13, "ifname": "tun0", "address": "",
                               "addr_info": [{"family": "inet", "scope": "global",
                                              "local": "10.8.0.2", "prefixlen": 24}]})
        self.calls = []
        self.raw = None
        self.missing_ipv6_address = False
        self.missing_ipv6_route = False

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[:len(BASE)] != BASE:
            raise AssertionError("Unexpected namespace or command: " + repr(argv))
        args = argv[len(BASE):]
        address = MANIFEST["android"]["ipv6"]
        network = ipaddress.ip_network(address + "/64", strict=False)
        gateway = str(network.network_address + 1)
        if args in (["-j", "address", "show", "dev", "rmnet_data0", "scope", "global"],
                    ["-j", "-4", "address", "show", "dev", "rmnet_data0", "scope", "global"]):
            selected = copy.deepcopy([link for link in self.links if link.get("ifname") == "rmnet_data0"])
            # Observed host iproute2 behavior: -4 retains addr_info but omits MAC.
            if "-4" in args:
                for link in selected:
                    link.pop("address", None)
            out = self.raw if self.raw is not None else json.dumps(selected).encode()
        elif args == ["-o", "link", "show", "dev", "rmnet_data0"]:
            out = b"12: rmnet_data0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
        elif args == ["-6", "address", "show", "dev", "rmnet_data0", "to", address + "/128"]:
            out = b"" if self.missing_ipv6_address else ("inet6 " + address + "/64 scope global\n").encode()
        elif args == ["-6", "route", "show", "table", "1012"]:
            out = (str(network) + " dev rmnet_data0 proto static\n").encode()
            if not self.missing_ipv6_route:
                out += ("default via " + gateway + " dev rmnet_data0 proto static\n").encode()
        elif args in [
            ["-6", "address", "replace", address + "/64", "dev", "rmnet_data0", "nodad"],
            ["-6", "route", "replace", "table", "1012", str(network), "dev", "rmnet_data0", "proto", "static"],
            ["-6", "route", "replace", "table", "1012", "default", "via", gateway, "dev", "rmnet_data0", "proto", "static"],
        ]:
            out = b""
        else:
            raise AssertionError("Unexpected network operation: " + repr(args))
        return subprocess.CompletedProcess(argv, 0, out, b"")


class UnderlayTests(unittest.TestCase):
    def check_interface(self, snapshot):
        with patch.object(engine, "run", snapshot.run):
            return engine.android_data_interface(BASE, MANIFEST)

    def rejected(self, snapshot):
        with self.assertRaises(engine.Error) as caught:
            self.check_interface(snapshot)
        self.assertEqual(caught.exception.code, "ipv6_unsupported")

    def test_owned_underlay(self):
        self.assertEqual(self.check_interface(NetworkSnapshot()), "rmnet_data0")

    def test_active_vpn_does_not_replace_owned_underlay(self):
        snap = NetworkSnapshot(vpn=True)
        vpn_before = copy.deepcopy(snap.links[1])
        self.assertEqual(self.check_interface(snap), "rmnet_data0")
        self.assertEqual(snap.calls, [BASE + ["-j", "address", "show", "dev", "rmnet_data0", "scope", "global"]])
        self.assertEqual(snap.links[1], vpn_before)

    def test_observed_iproute_mixed_family_shape(self):
        snap = NetworkSnapshot()
        snap.links[0]["addr_info"].extend([
            {"family": "inet6", "local": MANIFEST["android"]["ipv6"],
             "prefixlen": 64, "scope": "global", "nodad": True},
            {},  # iproute2 can emit a filtered link-local entry as an empty object.
        ])
        self.assertEqual(self.check_interface(snap), "rmnet_data0")

    def test_vpn_only_is_not_an_underlay(self):
        snap = NetworkSnapshot(vpn=True)
        snap.links.pop(0)
        self.rejected(snap)

    def test_wrong_owned_ipv4(self):
        snap = NetworkSnapshot(vpn=True)
        snap.links[0]["addr_info"][0]["local"] = "192.0.2.99"
        self.rejected(snap)

    def test_missing_owned_ipv4(self):
        snap = NetworkSnapshot()
        snap.links[0]["addr_info"] = []
        self.rejected(snap)

    def test_wrong_owned_prefix(self):
        snap = NetworkSnapshot()
        snap.links[0]["addr_info"][0]["prefixlen"] = 24
        self.rejected(snap)

    def test_wrong_owned_mac(self):
        snap = NetworkSnapshot()
        snap.links[0]["address"] = "02:42:ac:1f:00:4b"
        self.rejected(snap)

    def test_missing_owned_mac(self):
        snap = NetworkSnapshot()
        del snap.links[0]["address"]
        self.rejected(snap)

    def test_wrong_returned_ifname(self):
        snap = NetworkSnapshot()
        record = copy.deepcopy(snap.links[0]); record["ifname"] = "tun0"
        snap.raw = json.dumps([record]).encode()
        self.rejected(snap)

    def test_invalid_ifindex(self):
        for value in [None, True, 0, -1, "12", 1 << 31]:
            with self.subTest(value=value):
                snap = NetworkSnapshot(); snap.links[0]["ifindex"] = value
                self.rejected(snap)

    def test_duplicate_owned_address(self):
        snap = NetworkSnapshot()
        snap.links[0]["addr_info"] *= 2
        self.rejected(snap)

    def test_secondary_global_ipv4_on_underlay_is_ambiguous(self):
        snap = NetworkSnapshot(vpn=True)
        addresses = snap.links[0]["addr_info"]
        addresses.append(dict(addresses[0], local="192.0.2.99"))
        self.rejected(snap)

    def test_unrelated_interface_cannot_substitute_for_invalid_underlay(self):
        snap = NetworkSnapshot(vpn=True)
        snap.links[1] = dict(snap.links[0], ifname="wlan0")
        snap.links.pop(0)
        self.rejected(snap)

    def test_malformed_json_and_schema(self):
        for raw in [b"{", b"{}", b"null", b"[null]", b"[{},{}]", b"\xff", b" " * 65537]:
            with self.subTest(raw=raw[:30]):
                snap = NetworkSnapshot(); snap.raw = raw
                self.rejected(snap)

    def test_bad_address_schema(self):
        for value in [None, {}, [None], ["inet"]]:
            with self.subTest(value=value):
                snap = NetworkSnapshot(); snap.links[0]["addr_info"] = value
                self.rejected(snap)

    def check_ipv6(self, snapshot, repair=False):
        with patch.object(engine, "run", snapshot.run), patch.object(engine, "tool", lambda name: name):
            engine.android_ipv6(MANIFEST, 123, repair=repair)

    def test_existing_ipv6_checks_with_active_vpn(self):
        snap = NetworkSnapshot(vpn=True)
        self.check_ipv6(snap)
        self.assertFalse(any("replace" in args for args in snap.calls))

    def test_missing_ipv6_address_still_rejected(self):
        snap = NetworkSnapshot(vpn=True); snap.missing_ipv6_address = True
        with self.assertRaises(engine.Error) as caught:
            self.check_ipv6(snap)
        self.assertEqual(caught.exception.code, "ipv6_unsupported")

    def test_missing_ipv6_route_still_rejected(self):
        snap = NetworkSnapshot(vpn=True); snap.missing_ipv6_route = True
        with self.assertRaises(engine.Error) as caught:
            self.check_ipv6(snap)
        self.assertEqual(caught.exception.code, "ipv6_unsupported")

    def test_ipv6_repair_only_touches_owned_link_and_table(self):
        snap = NetworkSnapshot(vpn=True); vpn_before = copy.deepcopy(snap.links[1])
        self.check_ipv6(snap, repair=True)
        writes = [args for args in snap.calls if "replace" in args]
        self.assertEqual(len(writes), 3)
        self.assertTrue(all("rmnet_data0" in args and "tun0" not in args for args in writes))
        self.assertEqual(snap.links[1], vpn_before)

    def test_bad_underlay_rejected_before_ipv6_repair(self):
        snap = NetworkSnapshot(vpn=True); snap.links[0]["address"] = "00:00:00:00:00:00"
        with self.assertRaises(engine.Error):
            self.check_ipv6(snap, repair=True)
        self.assertEqual(len(snap.calls), 1)


class UpgradeTests(unittest.TestCase):
    helper = "/var/lib/xenoid/proxy/control-new/xenoid-proxy-engine.py"

    def manager(self, staged):
        manager = Mock()
        manager._proxy_live_identity.return_value = ("cid", "nid")
        manager._proxy_read_manifest.return_value = {"containerId": "cid", "networkId": "nid"}
        manager._proxy_local_control_digest.return_value = "new"
        manager._proxy_remote_exists.return_value = True
        manager._proxy_stage_control_bundle.return_value = {self.helper: "verified"}
        manager._proxy_remote_sha256.return_value = "verified"
        manager._proxy_stop_agent.return_value = True
        manager._proxy_root_json.side_effect = [
            {"ok": True, "controlDigest": "old"},
            {"ok": False, "code": "ipv6_unsupported"},
            staged,
            {"ok": True},
            {"ok": True, "controlDigest": "new"},
        ]
        return manager

    def test_old_helper_can_upgrade_only_after_verified_quarantine(self):
        manager = self.manager({"ok": True})
        self.assertEqual(ProxyMixin.proxy_prerequisite(manager), {"ok": True})
        self.assertEqual(manager._proxy_root_json.call_args_list, [
            call("check-control"), call("quarantine"),
            call("quarantine", helper=self.helper, timeout=180),
            call("install-control", helper=self.helper, timeout=900),
            call("check-control"),
        ])

    def test_rejected_link_cannot_install_or_stop_agent(self):
        failure = {"ok": False, "code": "ipv6_unsupported"}
        manager = self.manager(failure)
        self.assertEqual(ProxyMixin.proxy_prerequisite(manager), failure)
        manager._proxy_stop_agent.assert_not_called()
        self.assertEqual(manager._proxy_root_json.call_count, 3)
        manager._proxy_root_json.assert_called_with("quarantine", helper=self.helper, timeout=180)


class CommittedProxyTests(unittest.TestCase):
    def setUp(self):
        self.epoch = "a" * 64
        self.manager = Mock()
        self.manager.context.instance_id = "instance"
        self.manager.context.resource_tag = "tag"
        self.client = Mock()
        self.controller = ProxyController.__new__(ProxyController)
        self.controller._context = self.manager.context
        self.controller._manager = self.manager
        self.controller._daemon = self.client
        capabilities = {f"v{version}{kind}Proxy": kind != "Udp"
                        for version in (4, 6) for kind in ("Dns", "Tcp", "Udp")}
        self.host = dict(ok=True, instanceId="instance", resourceTag="tag", phase="active",
                         structuralApplied=True, dataPlaneVerified=False,
                         generation=1, runtimeEpoch=self.epoch, counters={"v6TcpEgress": 4})
        self.manager.proxy_engine_status.return_value = self.host
        self.boot = dict(ok=True, runtimeEpoch=self.epoch, components={"proxy": {"ok": True}})
        self.client.bootstrap_status.return_value = self.boot
        self.status = dict(
            ok=True, stateReadable=True, enabled=True, configured=True, instanceId="instance",
            runtimeEpoch=self.epoch, generation=1, checkId=1, udpAllowed=False,
            ipv6Allowed=True, quarantined=False,
            report=dict(checkId=1, generation=1, phase="active", dataPlaneVerified=True,
                        structuralApplied=True, counters={"v6TcpEgress": 4}, capabilities=capabilities),
            probe=dict(checkId=1, errorCode="", capabilities=capabilities.copy()))

    def matches(self):
        return _active_proxy_matches(self.manager, self.host, self.status, self.boot)

    def confirm(self):
        return self.controller._confirm_committed(self.status, 1, self.epoch)

    def test_active_requires_consistent_daemon_and_engine_proof(self):
        self.assertTrue(self.matches())
        self.assertTrue(self.confirm()["ok"])
        for item, key, value in (
            (self.status, "quarantined", True), (self.status, "stateReadable", False),
            (self.host, "phase", "quarantined"), (self.host, "structuralApplied", False),
            (self.host, "resourceTag", "other"), (self.host, "instanceId", "other"),
            (self.host, "generation", 2), (self.host, "runtimeEpoch", "b" * 64),
            (self.host, "counters", {}), (self.status["probe"], "checkId", 2),
            (self.status["report"], "dataPlaneVerified", False),
            (self.status["probe"]["capabilities"], "v6TcpProxy", False),
        ):
            with self.subTest(key=key), patch.dict(item, {key: value}):
                self.assertFalse(self.matches())

    def fresh(self):
        result = copy.deepcopy(self.status)
        for field in (result, result["probe"], result["report"]):
            field["checkId"] = 2
        return result

    @patch("xenoid.proxy_controller.wait_for_proxy_check")
    def test_counter_reset_requires_fresh_probe_on_same_generation(self, wait):
        reset = dict(self.host, counters={"v6TcpEgress": 0})
        self.manager.proxy_engine_status.side_effect = [reset, self.host]
        wait.return_value = self.fresh()
        self.assertEqual(self.confirm()["checkId"], 2)
        wait.assert_called_once_with(self.client)

    @patch("xenoid.proxy_controller.wait_for_proxy_check")
    def test_reset_cannot_disguise_a_replay_or_second_reset(self, wait):
        self.host["counters"]["v6TcpEgress"] = 0
        self.assertFalse(self.matches())
        for result in (self.status, self.fresh(), dict(self.fresh(), generation=2),
                       {"ok": False, "code": "probe_failed"}):
            wait.reset_mock()
            wait.return_value = result
            self.assertFalse(self.confirm()["ok"])
            wait.assert_called_once_with(self.client)

    def running_check(self, outcome, *, current=None, host=None, previous=None, check=None,
                      observation=None):
        self.manager.reset_mock()
        self.manager._proxy_failure = ProxyMixin._proxy_failure
        self.manager.proxy_engine_status.side_effect = [self.host, host or self.host]
        self.client.reset_mock()
        self.client.proxy_status.side_effect = [previous or self.status, current or self.fresh()]
        self.client.proxy_check.return_value = check or dict(ok=True, generation=1, checkId=2)
        with patch("xenoid.proxy_controller.operation_lock_is_held", return_value=True), \
                patch("xenoid.daemon_client.wait_for_proxy_check", return_value=outcome) as wait:
            result = ProxyMixin.check_running_proxy(self.manager, self.client, self.controller,
                                                    observation=observation)
        if wait.called:
            wait.assert_called_once_with(self.client, expected_check_id=2, expected_generation=1,
                                         expected_runtime_epoch=self.epoch)
        self.client.proxy_source.assert_not_called()
        self.client.proxy_enabled.assert_not_called()
        self.client.proxy_clear.assert_not_called()
        self.manager.proxy_off.assert_not_called()
        return result

    def outage(self, code="probe_failed"):
        status = self.fresh()
        status["report"].update(phase="error", dataPlaneVerified=False,
                                structuralApplied=False, errorCode=code)
        status["probe"]["errorCode"] = code
        return status

    def test_running_proxy_accepts_fresh_proof_without_reinstalling(self):
        result = self.running_check(self.fresh())
        self.assertEqual(result, self.fresh())
        self.client.proxy_check.assert_called_once_with()
        self.assertEqual(self.manager.proxy_engine_status.call_count, 2)
        self.manager.proxy_quarantine.assert_not_called()

    @contextmanager
    def observe_check(self):
        self.client.proxy_check.assert_called_once_with()
        self.assertEqual(self.client.proxy_status.call_count, 1)
        daemon_client.wait_for_proxy_check.assert_not_called()
        yield
        daemon_client.wait_for_proxy_check.assert_called_once()
        self.assertEqual(self.client.proxy_status.call_count, 1)
        self.manager.proxy_quarantine.assert_not_called()

    def test_observed_proxy_revalidates_current_check_before_acting(self):
        for outcome in (self.fresh(), dict(ok=False, code="data_plane_unverified")):
            for change in (dict(generation=2), dict(checkId=3), dict(runtimeEpoch="b" * 64),
                           dict(enabled=False), dict(configured=False), dict(instanceId="other")):
                with self.subTest(change=change, success=outcome["ok"]):
                    observation = Mock(side_effect=self.observe_check)
                    result = self.running_check(outcome, current=dict(self.fresh(), **change),
                                                observation=observation)
                    self.assertEqual(result["code"], "agent_stale")
                    observation.assert_called_once_with()
                    self.assertEqual(self.client.proxy_status.call_count, 2)
                    self.manager.proxy_quarantine.assert_not_called()

    def test_observed_proxy_checks_unchanged_route_after_reacquiring(self):
        result = self.running_check(self.fresh(), observation=self.observe_check)
        self.assertEqual(result, dict(self.fresh(), checkCompleted=True))
        self.assertEqual(self.client.proxy_status.call_count, 2)
        self.manager.proxy_quarantine.assert_not_called()
        transient = dict(ok=False, code="probe_failed")
        self.assertEqual(self.running_check(transient, current=self.outage(),
                                            observation=self.observe_check), transient)
        self.assertEqual(self.client.proxy_status.call_count, 2)
        self.manager.proxy_quarantine.assert_not_called()
        failure = dict(ok=False, code="data_plane_unverified")
        self.assertEqual(self.running_check(failure, observation=self.observe_check), failure)
        self.manager.proxy_quarantine.assert_called_once_with(1)

    def test_observed_success_cannot_replace_missing_or_regressed_live_evidence(self):
        incomplete = dict(self.fresh(), report=None)
        result = self.running_check(self.fresh(), current=incomplete, observation=self.observe_check)
        self.assertEqual(result["code"], "agent_stale")
        self.manager.proxy_quarantine.assert_not_called()
        reset = dict(self.host, counters={"v6TcpEgress": 0})
        result = self.running_check(self.fresh(), host=reset, observation=self.observe_check)
        self.assertEqual(result["code"], "data_plane_unverified")
        self.manager.proxy_quarantine.assert_called_once_with(1)

    def test_running_proxy_needs_previous_proof_before_recheck(self):
        for previous in (dict(self.status, report=None), dict(self.status, quarantined=True),
                         dict(self.status, runtimeEpoch="b" * 64)):
            with self.subTest(previous=previous):
                self.assertIsNone(self.running_check(self.fresh(), previous=previous))
                self.client.proxy_check.assert_not_called()
                self.manager.proxy_quarantine.assert_not_called()

    def test_running_proxy_retains_proven_route_but_reports_outage(self):
        for code in ("probe_timeout", "probe_failed", "proxy_outbound_unavailable"):
            with self.subTest(code=code):
                failure = dict(ok=False, code=code)
                result = self.running_check(failure, current=self.outage(code))
                self.assertEqual(result, failure)
                self.client.proxy_check.assert_called_once_with()
                self.assertEqual(self.manager.proxy_engine_status.call_count, 2)
                self.manager.proxy_quarantine.assert_not_called()

    def test_running_proxy_outage_requires_bound_host_and_monotonic_counters(self):
        failure = dict(ok=False, code="probe_failed")
        for change in (dict(counters={}), dict(counters={"v6TcpEgress": 3}),
                       dict(structuralApplied=False), dict(phase="quarantined"),
                       dict(resourceTag="other"), dict(instanceId="other"),
                       dict(generation=2), dict(runtimeEpoch="b" * 64)):
            with self.subTest(change=change):
                result = self.running_check(failure, current=self.outage(), host=dict(self.host, **change))
                self.assertEqual(result, failure)
                self.manager.proxy_quarantine.assert_called_once_with(1)

    def test_running_proxy_outage_requires_current_matching_error_report(self):
        failure = dict(ok=False, code="probe_failed")
        for field, change in (
            (None, dict(enabled=False)), (None, dict(stateReadable=False)),
            (None, dict(instanceId="other")), (None, dict(runtimeEpoch="b" * 64)),
            (None, dict(checkId=3)), (None, dict(generation=2)), (None, dict(report=None)),
            ("report", dict(checkId=1)), ("report", dict(generation=2)),
            ("report", dict(phase="active")), ("report", dict(dataPlaneVerified=True)),
            ("report", dict(errorCode="agent_channel_auth_failed")),
            ("report", dict(errorCode=["probe_timeout"])),
        ):
            with self.subTest(field=field, change=change):
                current = self.outage()
                (current[field] if field else current).update(change)
                self.assertEqual(self.running_check(failure, current=current), failure)
                self.manager.proxy_quarantine.assert_called_once_with(1)

    def test_running_proxy_hard_failure_quarantines_only_the_checked_route(self):
        for code in ("data_plane_unverified", "agent_channel_auth_failed", "engine_quarantined",
                     "agent_stale", "runtime_epoch_mismatch", "proxy_disabled"):
            with self.subTest(code=code):
                failure = dict(ok=False, code=code)
                self.assertEqual(self.running_check(failure), failure)
                if code in ("agent_stale", "runtime_epoch_mismatch", "proxy_disabled"):
                    self.manager.proxy_quarantine.assert_not_called()
                else:
                    self.manager.proxy_quarantine.assert_called_once_with(1)
        for check in (dict(ok=True, generation=2, checkId=2), dict(ok=True, generation=1, checkId=1)):
            with self.subTest(check=check):
                self.assertEqual(self.running_check(self.fresh(), check=check)["code"], "agent_stale")
                self.manager.proxy_quarantine.assert_not_called()


class ProxyObservationTests(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        root = Path(resources.enter_context(tempfile.TemporaryDirectory())) / "instance"
        self.args = Namespace(context=Namespace(instance_id=root.name, state_root=root),
                              lease={"version": 1}, config={"profile": "one"}, _operation_lock_held=True)
        resources.enter_context(patch.dict(os.environ, {OPERATION_LOCK_TIMEOUT_ENV: "0"}))
        self.locks = resources.enter_context(ExitStack())
        self.locks.enter_context(cli.cli_operation_lock(self.args))
        self.refresh = resources.enter_context(patch.object(cli, "_refresh_instance_under_lock"))
        self.guard = resources.enter_context(
            patch.object(cli, "_reject_unrelated_regeneration_mutation", return_value=None))
        self.runtime = resources.enter_context(patch.object(cli, "runtime"))
        self.snapshot = resources.enter_context(
            patch.object(cli.SnapshotStore, "assert_runtime_mutation_allowed"))

    def assert_locked(self, held):
        self.assertIs(self.args._operation_lock_held, held)
        self.assertIs(operation_lock_is_held("instance"), held)

    def test_wait_releases_lock_then_rechecks_guards_under_lock_even_on_timeout(self):
        self.refresh.side_effect = lambda args: self.assert_locked(True)
        self.assert_locked(True)
        with self.assertRaises(TimeoutError):
            with cli_parser._proxy_observation(self.args, self.locks):
                self.assert_locked(False)
                self.refresh.assert_not_called()
                raise TimeoutError("probe timed out")
        self.assert_locked(True)
        self.refresh.assert_called_once_with(self.args)
        self.guard.assert_called_once_with(self.args)
        self.snapshot.assert_called_once_with(self.runtime.return_value)
        self.locks.close()
        self.assertFalse(operation_lock_is_held("instance"))

    def test_busy_reacquisition_does_not_refresh_or_continue_unlocked(self):
        # A separate open file description simulates a lifecycle command
        # acquiring the same kernel lock while the read-only poll runs.
        with (self.args.context.state_root / "operation.lock").open("r+") as other:
            with self.assertRaises(InstanceError) as error:
                with cli_parser._proxy_observation(self.args, self.locks):
                    self.assert_locked(False)
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(error.exception.code, "instance_busy")
            self.assert_locked(False)
            self.refresh.assert_not_called()
            self.snapshot.assert_not_called()

    def test_changed_context_lease_or_config_refuses_to_resume(self):
        for field in ("context", "lease", "config"):
            with self.subTest(field=field):
                before = getattr(self.args, field)
                self.refresh.side_effect = lambda args: setattr(args, field, object())
                with self.assertRaises(InstanceError) as error:
                    with cli_parser._proxy_observation(self.args, self.locks):
                        self.assert_locked(False)
                self.assertEqual(error.exception.code, "instance_identity_mismatch")
                setattr(self.args, field, before)
                self.assert_locked(True)
                self.guard.assert_not_called()

    def test_pending_regeneration_or_snapshot_refuses_to_resume(self):
        for code in ("device_regeneration_pending", "snapshot_recovery_required"):
            with self.subTest(code=code):
                self.guard.return_value = {"error": code} if code == "device_regeneration_pending" else None
                self.snapshot.side_effect = InstanceError("snapshot_recovery_required")
                with self.assertRaises(InstanceError) as error:
                    with cli_parser._proxy_observation(self.args, self.locks):
                        self.assert_locked(False)
                self.assertEqual(error.exception.code, code)
                self.assert_locked(True)


class FleetDefaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "proxy-default"
        self.manifest = self.directory / "manifest.json"
        self.source = self.directory / "source.conf"
        self.data = b"socks5://192.0.2.10:1080#node"
        self.profile = dict(schema="dev.xenoid.fleet.proxy-default/v1", kind="uri_list",
                            selectedNode="node", enabled=True, udpAllowed=False,
                            ipv6Allowed=True, allowInsecureHttp=False,
                            sha256=hashlib.sha256(self.data).hexdigest())
        self.manager = Mock()
        self.manager.context.project_root = self.root / "upstream"
        self.manager.context.instance_id = self.manager.lease.instance_id = "instance"
        self.manager.context.resource_tag = self.manager.lease.resource_tag = "tag"
        self.manager.proxy_prerequisite.return_value = {"ok": True}
        self.manager.proxy_quarantine.return_value = {"ok": True}
        self.client = Mock()
        self.client.proxy_status.return_value = dict(
            ok=True, configured=False, enabled=False, generation=0, stateReadable=True,
            instanceId="instance", runtimeEpoch="a" * 64)
        self.client.proxy_source.return_value = dict(ok=True, generation=1, checkId=1)
        self.controller = ProxyController(self.manager.context, self.manager.cfg,
                                          self.manager.lease, self.manager, self.client)
        self.controller._converge = Mock(return_value={"ok": True, "phase": "active"})
        self.controller._release_direct = Mock(return_value={"ok": True, "phase": "off"})
        self.calls = Mock()
        self.calls.attach_mock(self.manager.proxy_quarantine, "quarantine")
        self.calls.attach_mock(self.client.proxy_source, "publish")
        self.calls.attach_mock(self.controller._converge, "verify")
        self.calls.attach_mock(self.controller._release_direct, "direct")

    def write_profile(self, **changes):
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.source.write_bytes(self.data)
        self.source.chmod(0o600)
        self.manifest.write_text(json.dumps(dict(self.profile, **changes)))
        self.manifest.chmod(0o600)

    def reconcile(self, uid=0, gid=0):
        # Keep the actual open, mode, size and link checks, even on non-root CI.
        original = os.fstat

        def owned(fd):
            st = original(fd)
            return os.stat_result(st[:4] + (uid, gid) + st[6:])

        with patch("xenoid.proxy_controller._FLEET_ROOT", self.root), \
                patch("xenoid.proxy_controller.operation_lock_is_held", return_value=True), \
                patch("xenoid.proxy_controller.os.fstat", owned):
            return self.controller.reconcile_desired()

    def rejected(self, code="proxy_default_invalid", **ownership):
        self.calls.reset_mock()
        result = self.reconcile(**ownership)
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], code)
        self.assertEqual(self.calls.mock_calls, [call.quarantine(0)])

    def test_initial_publish_is_guarded_and_requires_verification(self):
        self.write_profile()
        for proof in (dict(ok=True, phase="active"), dict(ok=False, code="probe_failed")):
            with self.subTest(proof=proof):
                self.calls.reset_mock()
                self.controller._converge.return_value = proof
                self.assertEqual(self.reconcile(), proof)
                self.assertEqual(self.calls.mock_calls, [
                    call.quarantine(),
                    call.publish("uri_list", self.data.decode(), True, selected_node="node",
                                 udp_allowed=False, allow_insecure_http=False, ipv6_allowed=True),
                    call.verify(self.client.proxy_source.return_value, fresh_check=True),
                ])

    def test_failed_guard_never_publishes_or_releases(self):
        self.write_profile()
        self.manager.proxy_quarantine.return_value = {"ok": False, "code": "engine_unavailable"}
        self.assertEqual(self.reconcile()["code"], "engine_unavailable")
        self.assertEqual(self.calls.mock_calls, [call.quarantine()])

    def test_explicit_disabled_default_is_saved_before_off(self):
        self.write_profile(enabled=False)
        self.assertEqual(self.reconcile()["phase"], "off")
        self.assertEqual(self.calls.mock_calls, [
            call.quarantine(),
            call.publish("uri_list", self.data.decode(), False, selected_node="node",
                         udp_allowed=False, allow_insecure_http=False, ipv6_allowed=True),
            call.direct(self.client.proxy_source.return_value, configured=True),
        ])

    def test_absent_policy_or_unmanaged_project_keeps_native_behavior(self):
        self.assertEqual(self.reconcile()["phase"], "off")
        self.write_profile()
        self.manager.context.project_root = self.root / "other"
        self.assertEqual(self.reconcile()["phase"], "off")
        self.assertEqual(self.calls.mock_calls,
                         [call.direct({"ok": True, "generation": 0}, configured=False)] * 2)

    def test_existing_enabled_off_or_cleared_instances_keep_their_choice(self):
        self.write_profile(schema="invalid")  # None of these should read the default.
        for configured, enabled in ((True, True), (True, False), (False, False)):
            with self.subTest(configured=configured, enabled=enabled):
                self.calls.reset_mock()
                self.client.proxy_status.return_value.update(
                    generation=5, checkId=7, configured=configured, enabled=enabled)
                self.assertTrue(self.reconcile()["ok"])
                expected = (call.verify(dict(ok=True, generation=5, checkId=7, enabled=True),
                                        fresh_check=True) if enabled else
                            call.direct(dict(ok=True, generation=5), configured=configured))
                self.assertEqual(self.calls.mock_calls, [expected])

    def test_unbound_initial_state_cannot_inherit(self):
        self.write_profile()
        for changes in (dict(instanceId="other"), dict(runtimeEpoch=""), dict(stateReadable=False)):
            with self.subTest(changes=changes), patch.dict(self.client.proxy_status.return_value, changes):
                self.rejected("proxy_default_unbound")

    def test_malformed_or_changed_profile_stays_quarantined(self):
        for changes in (dict(enabled=1), dict(extra=True), dict(sha256="0" * 64),
                        dict(kind="unknown"), dict(selectedNode="bad\nname"),
                        dict(schema="other"), dict(udpAllowed="false")):
            with self.subTest(changes=changes):
                self.write_profile(**changes)
                self.rejected()
        self.manifest.write_bytes(b"{")
        self.rejected()
        for data in (b"\xff", b"\x00bad", b"  ", b"a" * 65537):
            with self.subTest(length=len(data)):
                self.data = data
                self.write_profile(sha256=hashlib.sha256(data).hexdigest())
                self.rejected()

    def test_unsafe_ownership_permissions_or_file_type_stays_quarantined(self):
        self.write_profile()
        self.rejected(uid=1000)
        self.rejected(gid=1000)
        for path, mode in ((self.directory, 0o700), (self.manifest, 0o600), (self.source, 0o600)):
            with self.subTest(path=path.name):
                path.chmod(mode | 0o040)
                self.rejected()
                path.chmod(mode)
        link = self.root / "extra"
        os.link(self.source, link)
        self.rejected()
        self.source.unlink()
        self.rejected()
        self.source.symlink_to(link)
        self.rejected()


class ProxyCheckRetryTests(unittest.TestCase):
    def setUp(self):
        caps = {f"v{v}{kind}Proxy": kind != "Udp"
                for v in (4, 6) for kind in ("Dns", "Tcp", "Udp")}
        self.ready = dict(
            ok=True, schemaVersion=2, stateReadable=True, stateError=None,
            enabled=True, configured=True, instanceId="instance", runtimeEpoch="a" * 64,
            generation=3, checkId=7, sourceKind="endpoint", selectedNode="",
            udpAllowed=False, ipv6Allowed=True, allowInsecureHttp=False, quarantined=False,
            report=dict(checkId=7, generation=3, phase="active", dataPlaneVerified=True,
                        structuralApplied=True, capabilities=caps, errorCode=""),
            probe=dict(checkId=7, elapsedMs=50, errorCode="", capabilities=caps.copy()))
        self.pending = dict(self.ready, report=None, probe=None)

    def error(self, field, code):
        return dict(self.pending, **{field: dict(self.ready[field], errorCode=code)})

    def wait(self, *polls, timeout=5.0, allocate=False):
        # Use the real daemon response validators and a virtual clock. Exhausted
        # fixtures repeat the last response, as a stalled agent would.
        client = DaemonClient.__new__(DaemonClient)
        client._context = Mock(instance_id="instance")
        client.proxy_check = Mock(return_value=dict(ok=True, generation=3, checkId=7))
        statuses = iter(([dict(self.pending, checkId=6)] if allocate else [])
                        + [self.pending, *polls])
        client._proxy_request = Mock(side_effect=lambda *a, **k: next(statuses, polls[-1]))
        self.elapsed = 0.0

        def sleep(seconds):
            self.assertGreater(seconds, 0)
            self.elapsed += seconds
            self.assertLessEqual(self.elapsed, min(timeout, 180.0))

        expected = {} if allocate else dict(expected_generation=3, expected_check_id=7,
                                              expected_runtime_epoch=self.ready["runtimeEpoch"])
        with patch("xenoid.daemon_client.time") as clock:
            clock.monotonic.side_effect = lambda: self.elapsed
            clock.sleep.side_effect = sleep
            result = wait_for_proxy_check(client, timeout=timeout, **expected)
        self.assertEqual(client.proxy_check.call_count, int(allocate))
        for request in client._proxy_request.call_args_list:
            budget = request.kwargs.get("timeout")
            if budget is not None:
                self.assertGreater(budget, 0)
                self.assertLessEqual(budget, min(timeout, 10.0))
        return result

    def test_transient_errors_recover_on_the_original_check_only(self):
        for field in ("report", "probe"):
            for code in ("probe_timeout", "probe_failed", "proxy_outbound_unavailable"):
                with self.subTest(field=field, code=code):
                    result = self.wait(self.error(field, code), self.pending, self.ready,
                                       allocate=field == "report")
                    self.assertGreater(self.elapsed, 0)
                    self.assertEqual(result, dict(self.ready, checkCompleted=True))

    def test_slow_provider_recovers_after_90_seconds_without_a_second_check(self):
        outage = self.error("probe", "probe_failed")
        result = self.wait(*([outage] * 90), self.ready, timeout=300, allocate=True)
        self.assertEqual(self.elapsed, 90)
        self.assertEqual(result, dict(self.ready, checkCompleted=True))

    def test_transient_probe_cannot_hide_a_forbidden_success(self):
        for flag, capability in (("udpAllowed", "v4UdpProxy"), ("udpAllowed", "v6UdpProxy"),
                                 ("ipv6Allowed", "v6TcpProxy")):
            with self.subTest(capability=capability):
                failed = self.error("probe", "probe_failed")
                failed[flag] = False
                failed["probe"]["capabilities"] = {key: key == capability
                                                   for key in self.ready["probe"]["capabilities"]}
                result = self.wait(failed, self.ready)
                self.assertEqual(result["code"], "data_plane_unverified")
                self.assertEqual(self.elapsed, 0)

    def test_retries_obey_caller_deadline_and_one_grace_window(self):
        for timeout in (0, 2.25, 300):
            with self.subTest(timeout=timeout):
                result = self.wait(self.error("probe", "probe_timeout"),
                                   self.error("report", "proxy_outbound_unavailable"), timeout=timeout)
                self.assertFalse(result["ok"])
                self.assertEqual(result["code"], "proxy_outbound_unavailable" if timeout else "probe_timeout")
                self.assertEqual(self.elapsed, min(timeout, 180))
        result = self.wait(self.error("probe", "probe_timeout"), self.pending, timeout=300)
        self.assertEqual(result["code"], "proxy_check_timeout")
        self.assertEqual(self.elapsed, 180)

    def test_changed_binding_or_disabled_state_interrupts_retry(self):
        for change, code in ((dict(instanceId="other"), "instance_identity_mismatch"),
                             (dict(runtimeEpoch="b" * 64), "runtime_epoch_mismatch"),
                             (dict(generation=4), "agent_stale"), (dict(checkId=8), "agent_stale"),
                             (dict(enabled=False), "proxy_disabled")):
            with self.subTest(change=change):
                result = self.wait(self.error("report", "probe_timeout"),
                                   dict(self.ready, **change), self.ready)
                self.assertEqual(result["code"], code)

    def test_hard_errors_win_over_transient_failure(self):
        for field in ("probe", "report"):
            other = "probe" if field == "report" else "report"
            for reason, code in (("engine_quarantined", "engine_quarantined"),
                                 ("not a code", "data_plane_unverified")):
                with self.subTest(field=field, reason=reason):
                    failed = self.error(other, "probe_timeout")
                    failed[field] = dict(self.ready[field], errorCode=reason)
                    result = self.wait(failed, self.ready)
                    self.assertEqual(result["code"], code)
                    self.assertEqual(self.elapsed, 0)

    def test_recovery_requires_matching_report_and_full_probe(self):
        for field, change in (
            ("probe", None), ("report", None), ("report", dict(checkId=6)),
            ("probe", dict(checkId=6)), ("report", dict(generation=2)),
            ("report", dict(dataPlaneVerified=False)), ("report", dict(structuralApplied=False)),
            ("report", dict(phase="applying")), ("report", dict(capabilities={})),
            ("probe", dict(elapsedMs=-1)), ("probe", dict(capabilities={})),
        ):
            with self.subTest(field=field, change=change):
                incomplete = self.ready.copy()
                incomplete[field] = None if change is None else dict(self.ready[field], **change)
                result = self.wait(self.error("probe", "probe_timeout"), incomplete, timeout=2)
                self.assertFalse(result["ok"])
                self.assertNotIn("checkCompleted", result)


class EngineOutboundTests(unittest.TestCase):
    def probe(self, *replies):
        self.run = Mock(side_effect=[subprocess.CompletedProcess([], code, body)
                                     for code, body in replies])
        with patch.multiple(engine, tool=lambda name: name, run=self.run, time=Mock()):
            engine.outbound_ready({"proxyNamespace": "proxy-test"}, 3100, "fixture")

    def test_outbound_uses_successive_budgets_and_stops_on_first_valid_response(self):
        self.probe((28, b'{"delay":1}'), (0, b'{}'), (0, b'{"delay":8001}'))
        self.assertEqual(self.run.call_count, 3)
        for request, seconds in zip(self.run.call_args_list, (8, 12, 18)):
            command, = request.args
            self.assertEqual(command[:-1], ["nsenter", "--net=/run/netns/proxy-test", "--",
                                            "curl", "--config", "-"])
            self.assertTrue(command[-1].startswith("http://127.0.0.1:3100/proxies/GLOBAL/delay?"))
            self.assertTrue(command[-1].endswith(f"&timeout={seconds * 1000}"))
            self.assertIn(f"max-time = {seconds + 1}\n".encode(), request.kwargs["data"])
            self.assertNotIn("fixture", " ".join(command))
        self.probe((0, b'{"delay":0}'))
        self.assertEqual(self.run.call_count, 1)

    def test_outbound_exhaustion_rejects_malformed_or_negative_delay(self):
        for replies in (((0, b'{"delay":true}'), (0, b'{"delay":-1}'), (0, b'{"delay":"20"}')),
                        ((0, b'[]'), (0, b'not-json'), (28, b'{"delay":2}'))):
            with self.subTest(replies=replies):
                with self.assertRaisesRegex(engine.Error, "^proxy_outbound_unavailable$"):
                    self.probe(*replies)
                self.assertEqual(self.run.call_count, 3)


class EngineCommitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.path = root / "candidate"
        self.path.write_bytes(b"{}")
        self.manifest = dict(instanceId="instance", resourceTag="tag", runtimeEpoch="a" * 64,
                             manifestDigest="b" * 64, paths={"config": str(root / "config")},
                             users={"proxy": "fixture"})
        self.owner = dict(phase="applied-pending", appliedGeneration=6, activeCandidate="a",
                          previous=dict(name="a", generation=6),
                          candidate=dict(name="b", generation=7, path=str(self.path),
                                         sha256=hashlib.sha256(b"{}").hexdigest()))
        self.io = Mock()
        names = ("candidate_config", "checked_process", "health", "status", "stop", "os", "pwd",
                 "atomic", "save_owner", "configure", "activate", "quarantine", "run")
        mocks = patch.multiple(engine, **{name: getattr(self.io, name) for name in names})
        mocks.start()
        self.addCleanup(mocks.stop)
        self.io.candidate_config.return_value = ({}, 1001, 1002, 1003, "fixture", False, True)
        self.io.checked_process.return_value = dict(generation=7, candidate="b")
        self.io.pwd.getpwnam.return_value.pw_gid = 100
        self.io.status.return_value = dict(self.manifest, ok=True, structuralApplied=True,
                                           phase="active", generation=7)

    def commit(self):
        engine.apply(self.manifest, self.owner, commit=True, expected_generation=7)

    def tearDown(self):
        # A commit must not reset measured counters or reinstall any rules.
        for operation in (self.io.configure, self.io.activate, self.io.quarantine, self.io.run):
            operation.assert_not_called()

    def assert_rejected(self, reason):
        before = copy.deepcopy(self.owner)
        with self.assertRaisesRegex(engine.Error, f"^{reason}$"):
            self.commit()
        self.assertEqual(self.owner, before)
        for operation in (self.io.stop, self.io.os.replace, self.io.atomic, self.io.save_owner):
            operation.assert_not_called()

    def test_commit_validates_and_promotes_only_once_without_replacing_rules(self):
        self.commit()
        self.assertEqual(self.owner, dict(phase="applied", appliedGeneration=7, activeCandidate="b",
                                          candidate=None, previous=None))
        self.io.checked_process.assert_called_once_with(
            self.manifest, engine.proc_path(self.manifest, "pending-process"), 7, "b")
        self.io.health.assert_called_once_with(
            self.manifest, None, (1001, 1002, 1003), "fixture", False, True,
            dict(stateName="pending-process", generation=7, candidate="b"))
        self.io.status.assert_called_once_with(self.manifest, self.owner, expected_generation=7)
        self.io.stop.assert_called_once_with(self.manifest, "process")
        self.io.os.replace.assert_called_once_with(
            engine.proc_path(self.manifest, "pending-process"), engine.proc_path(self.manifest, "process"))
        self.io.atomic.assert_called_once_with(Path(self.manifest["paths"]["config"]), b"{}", 0o640, 0, 100)
        self.io.save_owner.assert_called_once_with(self.manifest, self.owner)
        self.io.reset_mock()
        self.assert_rejected("ipc_request_invalid")

    def test_commit_requires_pending_generation_health_and_unchanged_config(self):
        with patch.dict(self.owner, phase="applied"):
            self.assert_rejected("apply_not_pending")
        with patch.dict(self.owner["candidate"], generation=8):
            self.assert_rejected("ipc_request_invalid")
        with patch.dict(self.owner["candidate"], sha256="f" * 64):
            self.assert_rejected("config_digest_mismatch")
        self.io.health.assert_not_called()
        self.io.health.side_effect = engine.Error("process_identity_mismatch")
        self.assert_rejected("process_identity_mismatch")
        self.io.status.assert_not_called()

    def test_commit_requires_live_structural_proof_bound_to_this_manifest(self):
        for key, value in (("ok", False), ("phase", "quarantined"), ("structuralApplied", False),
                           ("generation", 6), ("instanceId", "other"), ("resourceTag", "other"),
                           ("runtimeEpoch", "c" * 64), ("manifestDigest", "d" * 64)):
            with self.subTest(key=key), patch.dict(self.io.status.return_value, {key: value}):
                self.assert_rejected("engine_structure_mismatch")


if __name__ == "__main__":
    unittest.main()
