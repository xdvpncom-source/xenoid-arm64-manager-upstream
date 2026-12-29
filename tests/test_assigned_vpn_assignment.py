"""Assigned-APK resolution and SDK integration for the shared VPN script."""
import importlib.util
import shlex
import sys
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("assigned_vpn", HERE.parent / "addons/assigned-vpn/assigned_vpn.py")
vpn = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {"xenoid_device": types.SimpleNamespace(Device=object)}):
    spec.loader.exec_module(vpn)

with patch.object(sys, "path", [str(HERE.parent / "qa"), *sys.path]):
    if importlib.util.find_spec("script_host") is not None:
        from script_host import Broker
    else:
        Broker = None


def apk_path(package):
    return f"/data/app/~~DAbC==/{package}-uv_13==/base.apk"


class FixtureDevice:
    """Only permit the expected read-only Android commands during assignment."""

    def __init__(self, package="org.example.vpn", activity=".Start", version="6789", uid=10412):
        self.package = package
        self.assigned = package
        self.user = "0"
        self.path = apk_path(package)
        self.listing = f"package:{package} versionCode:{version} uid:{uid}"
        self.launcher = f"priority=0 preferredOrder=0 match=0x108000\n{package}/{activity}"
        self.settings = dict(package="org.stale.debug", verify_apk=False, android_user=10)
        self.resolutions = []
        self.logs = []
        self.digest = "a" * 64

    def log(self, message):
        self.logs.append(message)

    def configure_run(self, **changes):
        self.settings.update(changes)
        return self.settings.copy()

    def app_package(self):
        self.resolutions.append(self.settings.copy())
        return self.assigned

    def adb(self, args, timeout=None):
        package = self.package
        if args == ["shell", "am", "get-current-user"]:
            return self.user
        if args == ["shell", "cmd", "package", "path", "--user", "0", package]:
            return "package:" + self.path
        if args == ["shell", "sha256sum", self.path]:
            return self.digest + "  " + self.path
        if args == ["shell", "cmd", "package", "list", "packages", "-U", "--show-versioncode",
                    "--user", "0", package]:
            return self.listing
        if args == ["shell", "cmd", "package", "resolve-activity", "--brief", "--user", "0",
                    "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
                    "-p", package]:
            return self.launcher
        raise AssertionError(f"Unexpected command {args!r}")


def connect_window(package, component):
    attributes = dict(display_id=0, window_id=11, window_layer=1, window_type="TYPE_APPLICATION",
                      window_active=True, window_focused=True)
    root = dict(attributes, root_package=package, root_node_present_in_XML=True,
                window_bounds=[0, 0, 1080, 1920])
    button = dict(attributes, package=package, class_name="android.widget.Button", text="Connect",
                  enabled=True, clickable=True, bounds=[480, 750, 600, 870])
    proof = dict(schema="xenoid.wm-focus-observation/v1", package=package, component=component,
                 display_id=0, user=0, elapsed_seconds=0.1, token="cd42", hierarchy_state="available",
                 active_application_windows=1, exact_match=True, geometry_match=True)
    return dict(package=package, component=component, windows=[root], controls=[button],
                stable=True, display_id=0, focus_observation=proof)


class AssignmentTests(unittest.TestCase):
    def test_two_devices_keep_independent_packages_launchers_and_windows(self):
        a = FixtureDevice("org.alpha.debug", "org.shared.MainActivity", "45", 10232)
        b = FixtureDevice("org.beta", ".Start", "11234567890", 10578)
        first, second = vpn.Cycle(a), vpn.Cycle(b)
        for cycle, d, main, uid, version in (
            (first, a, "org.alpha.debug/org.shared.MainActivity", 10232, "45"),
            (second, b, "org.beta/org.beta.Start", 10578, "11234567890"),
        ):
            self.assertEqual((cycle.package, cycle.main), (d.package, main))
            self.assertEqual(cycle.check.identity[:3], (d.path, uid, version))
            self.assertEqual(d.resolutions[0], dict(package=None, verify_apk=True, android_user=None))
            self.assertEqual(d.resolutions[-1]["package"], d.package)
            self.assertEqual(str(d.resolutions[-1]["android_user"]), "0")
            self.assertTrue(all(r["verify_apk"] for r in d.resolutions))
            self.assertTrue(cycle.visible_action(connect_window(d.package, main)))
        self.assertIsNone(first.visible_action(connect_window(b.package, second.main)))
        self.assertIsNone(second.visible_action(connect_window(b.package, b.package + "/.Other")))

    def test_package_list_filter_is_substring_but_match_is_exact(self):
        d = FixtureDevice()
        d.listing = (f"package:{d.package}.debug versionCode:45 uid:10123\n" + d.listing +
                     f"\npackage:alt.{d.package} versionCode:82 uid:10987")
        self.assertEqual(vpn.Cycle(d).check.identity[:3], (d.path, 10412, "6789"))

    def test_short_and_full_activity_names_identify_same_window(self):
        cycle = vpn.Cycle(FixtureDevice("org.beta", ".Start"))
        raw = "mCurrentFocus=Window{f01 u0 org.beta/.Start}"
        self.assertTrue(cycle.focus_matches(raw, "f01", cycle.main))
        self.assertFalse(cycle.focus_matches(raw, "f02", cycle.main))
        self.assertFalse(cycle.focus_matches(raw, "f01", "org.beta/.Other"))
        self.assertFalse(cycle.focus_matches(raw + "\n" + raw, "f01", cycle.main))

    def test_anr_only_belongs_to_the_assigned_package(self):
        raw = ("mCurrentFocus=Window{abc u0 Application Not Responding: org.beta}\n"
               "mFocusedApp=ActivityRecord{def u0 org.beta/.Start t20}")
        self.assertEqual(vpn._anr_focus(raw, "org.beta"), "abc")
        self.assertIsNone(vpn._anr_focus(raw, "org.beta.debug"))
        self.assertIsNone(vpn._anr_focus(raw.replace("org.beta/", "org.foreign/"), "org.beta"))

    def test_notice_owner_requires_exact_package_uid_and_user(self):
        activity = "ActivityRecord{da12 u0 " + vpn.NOTICE_ACTIVITY + " t22}"
        record = ("Display #0 (activities from top to bottom):\n"
                  f"  topResumedActivity={activity}\n  * Hist #1: {activity}\n"
                  "    launchedFromUid=10412 launchedFromPackage=org.beta userId=0\n")
        self.assertTrue(vpn.notice_request_matches(record, vpn.NOTICE_WINDOW, "org.beta", 10412))
        for before, after in (("org.beta", "org.beta.debug"), ("10412", "10413"),
                              ("userId=0", "userId=10"), ("Display #0", "Display #1")):
            with self.subTest(after=after):
                self.assertFalse(vpn.notice_request_matches(
                    record.replace(before, after), vpn.NOTICE_WINDOW, "org.beta", 10412))

    def test_missing_and_invalid_assignments(self):
        for value in (None, "", "org.example/Activity", "com.foo;ls", "com..foo"):
            with self.subTest(value=value), self.assertRaises(vpn.AssignedAppRequired):
                d = FixtureDevice()
                d.assigned = value
                vpn.Cycle(d)

    def test_missing_ambiguous_or_foreign_launcher(self):
        for output in ("", "No activity found", "org.other/.Start",
                       "org.example.vpn/.One\norg.example.vpn/.Two"):
            with self.subTest(output=output), self.assertRaises(vpn.AssignedAppRequired):
                d = FixtureDevice()
                d.launcher = output
                vpn.Cycle(d)

    def test_missing_foreign_duplicate_or_malformed_package_metadata(self):
        row = FixtureDevice().listing
        for output in ("", row.replace(".vpn ", ".vpn.debug "), row + "\n" + row,
                       row.replace("6789", "NaN"), row.replace("10412", "1000")):
            with self.subTest(output=output), self.assertRaises(vpn.AssignedAppRequired):
                d = FixtureDevice()
                d.listing = output
                vpn.Cycle(d)

    def test_changed_user_path_version_or_uid_stops_before_action(self):
        for field, change in (("user", "10"), ("path", "/data/app/new-install/base.apk"),
                              ("listing", FixtureDevice().listing.replace("6789", "6790")),
                              ("listing", FixtureDevice().listing.replace("10412", "10413"))):
            with self.subTest(field=field, change=change):
                d = FixtureDevice()
                cycle = vpn.Cycle(d)
                setattr(d, field, change)
                with self.assertRaises(vpn.AssignedAppRequired):
                    cycle.verify_action_identity("test", time.monotonic() + 60)

    def test_invalid_user_or_path_before_start(self):
        for field, value in (("user", "10"), ("path", "/system/app/other.apk"),
                             ("path", "/data/app/../tmp/base.apk")):
            with self.subTest(field=field, value=value), self.assertRaises(vpn.AssignedAppRequired):
                d = FixtureDevice()
                setattr(d, field, value)
                vpn.Cycle(d)

    def test_reassignment_between_initial_discovery_and_pin(self):
        d = FixtureDevice()
        with patch.object(d, "app_package", side_effect=[d.package, "other.app"]):
            with self.assertRaises(vpn.AssignedAppRequired):
                vpn.Cycle(d)

    def test_version_change_during_setup(self):
        d = FixtureDevice()
        read = d.adb

        def update_after_read(args, timeout=None):
            output = read(args, timeout)
            if "--show-versioncode" in args:
                d.listing = d.listing.replace("6789", "6790")
            return output

        d.adb = update_after_read
        with self.assertRaises(vpn.AssignedAppRequired):
            vpn.Cycle(d)


@unittest.skipUnless(Broker, "Requires Xenoid manager qa/script_host.py")
class BrokerTests(unittest.TestCase):
    def make_device(self, package, digest, installed_digest=None, *, found=True):
        d = FixtureDevice(package)
        d.digest = digest
        paths = {name: apk_path(name) for name in ("org.alpha.debug", "org.beta")}
        d.settings.update(shared_app=True, assigned_apk_size=123, assigned_apk={"id": 5, "sha256": digest})
        broker = Broker(None, d.log, config=d.settings)
        configure = d.configure_run
        broker.configure_callback = lambda changes: configure(**changes)
        d.configure_run = lambda **changes: broker.dispatch("configure-run", [changes])
        d.app_package = lambda: broker.dispatch("app-package", [])
        d.reads = []

        def sdk_adb(args):
            d.reads.append(args)
            if args == ["shell", "pm", "list", "packages", "--user", "current", "-f"]:
                return "\n".join(f"package:{path}={name}" for name, path in paths.items())
            if args[:1] == ["shell"] and len(args) == 2:
                command = shlex.split(args[1])
                self.assertEqual(command[-4:], ["123", digest, *paths.values()])
                return paths[package] if found else ""
            if args == ["shell", "pm", "path", "--user", "0", package]:
                return "package:" + paths[package]
            if args == ["shell", "sha256sum", paths[package]]:
                actual = installed_digest() if callable(installed_digest) else installed_digest or digest
                return f"{actual}  {paths[package]}"
            raise AssertionError(f"Unexpected host command {args!r}")

        broker.adb = sdk_adb
        return d

    def test_broker_checks_both_assigned_apks_after_switching_from_current_to_user_zero(self):
        for package, digest in (("org.alpha.debug", "a" * 64), ("org.beta", "b" * 64)):
            with self.subTest(package=package):
                d = self.make_device(package, digest)
                self.assertEqual(vpn.Cycle(d).package, package)
                self.assertIn(["shell", "sha256sum", d.path], d.reads)

    def test_broker_rejects_replaced_apk_after_discovery(self):
        d = self.make_device("org.beta", "b" * 64, installed_digest="a" * 64)
        with self.assertRaises(RuntimeError):
            vpn.Cycle(d)
        self.assertIn(["shell", "sha256sum", d.path], d.reads)

    def test_cleanup_digest_is_round_continuity_without_extra_user_toggles(self):
        d = FixtureDevice('org.beta')
        calls=[];configure=d.configure_run
        def capture_settings(**changes):
            calls.append(changes.copy())
            return configure(**changes)
        d.configure_run=capture_settings
        cycle=vpn.Cycle(d)
        self.assertEqual(cycle.check.cleanup_identity,(*cycle.check.identity,d.digest))
        self.assertEqual([x.get('android_user') for x in calls],[None,0])

    def test_two_digests_same_package_and_version_use_per_device_assignment(self):
        for expected in ("c" * 64, "d" * 64):
            with self.subTest(digest=expected):
                d = self.make_device("org.beta", expected)
                self.assertEqual(vpn.Cycle(d).check.identity[2], "6789")
                self.assertTrue(any(expected in arg for args in d.reads for arg in args))

    def test_no_foreground_fallback_when_assigned_digest_is_missing(self):
        d = self.make_device("org.beta", "b" * 64, found=False)
        with self.assertRaises(RuntimeError):
            vpn.Cycle(d)
        self.assertEqual(len(d.reads), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
