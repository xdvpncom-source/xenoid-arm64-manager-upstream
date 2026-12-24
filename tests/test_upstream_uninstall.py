"""Offline checks for APK selection, confirmation and verified removal."""
from pathlib import Path
import runpy
import sqlite3
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
jobs = SimpleNamespace(
    MAX_DEVICE=100, InputError=ValueError, integer=lambda value, *_: int(value),
    native_registry=lambda ssh: ssh.registry,
    owned_containers=lambda ssh: ssh.runtime(),
    basic_device=lambda row, runtime, device: runtime,
)
with patch.dict(sys.modules, {"jobs": jobs, "remote": SimpleNamespace(
        RemoteError=RuntimeError, Cancelled=InterruptedError)}):
    removal = SimpleNamespace(**runpy.run_path(str(ROOT / "control/apk_uninstall.py")))


PACKAGE = "org.example.reader"
PATH = "/data/app/~~ab==/org.example.reader-01==/base.apk"
LIST = ("pm", "list", "packages", "-3", "-f", "--show-versioncode", "--user", "0")
PATH_QUERY = ("pm", "path", "--user", "0", PACKAGE)
UNINSTALL = ("pm", "uninstall", "--user", "0", "--versionCode", "12", PACKAGE)
VERIFY = ("pm", "list", "packages", "--user", "0")


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.device = dict(id=2, status="running", instance_id="instance-2",
                           resource_tag="b" * 12, container_id="c" * 64)
        self.host = dict(id=5, name="fixture", devices=[self.device])
        self.apk = dict(id=7, size=123, sha256="a" * 64)
        self.binding = dict(host_id=5, device_id=2, apk_id=7, install_job_id=8,
                            instance_id="instance-2", resource_tag="b" * 12, sha256=self.apk["sha256"])
        self.storage = Mock()
        self.storage.get_apk.return_value = self.apk
        self.storage.hosts.return_value = [self.host]
        self.storage.get_host.return_value = self.host
        self.storage.installed_apk_binding.return_value = self.binding
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""CREATE TABLE device_apk_bindings
                           (host_id, device_id, apk_id, install_job_id, instance_id, resource_tag)""")
        self.db.execute("""INSERT INTO device_apk_bindings VALUES
                           (:host_id, :device_id, :apk_id, :install_job_id, :instance_id, :resource_tag)""",
                        self.binding)
        self.storage.connection.return_value = self.db

        self.responses = {
            ("am", "get-current-user"): "0",
            LIST: f"package:{PATH}={PACKAGE} versionCode:12",
            ("stat", "-c", "%s", PATH): "123",
            ("sha256sum", PATH): self.apk["sha256"] + "  " + PATH,
            PATH_QUERY: "package:" + PATH,
            UNINSTALL: "Success",
            VERIFY: "package:android",
        }
        self.commands = []
        self.ssh = SimpleNamespace(root=self.command, registry=[{"instanceName": "phone-2"}],
                                   runtime=Mock(return_value=self.device.copy()))
        self.jobs = Mock(storage=self.storage, guard=threading.Lock())
        self.jobs.pool.get.return_value = self.ssh
        self.jobs.host_lock.return_value = threading.Lock()
        self.service = removal.Uninstaller(self.jobs)
        self.addCleanup(self.service.scanner.shutdown)
        self.log = Mock(device_results={})
        self.log.redact.side_effect = str

    def command(self, argv, **kwargs):
        self.assertEqual(argv[:3], ["docker", "exec", self.device["container_id"]])
        args = tuple(argv[3:])
        self.commands.append(args)
        return SimpleNamespace(code=0, stdout=self.responses[args].encode())

    def preview(self):
        return self.service.preview({"apk_id": 7})["devices"][0]

    def request(self):
        row = self.preview()
        self.assertEqual((row["status"], row["package"], row["version_code"]), ("installed", PACKAGE, 12))
        return dict(apk_id=7, sha256=self.apk["sha256"], confirm=True,
                    devices=[dict(host_id=5, device_id=2, proof=row["proof"])])

    def submit(self):
        request = self.request()
        self.assertEqual(self.service.submit(request)["selected_count"], 1)
        with self.assertRaises(ValueError):
            self.service.submit(request)
        self.jobs._submit.assert_called_once()
        action, targets, params = self.jobs._submit.call_args.args
        self.assertEqual((action, targets), ("apk_uninstall", {5: [2]}))
        return params

    def assert_refused(self, params):
        with self.assertRaises(RuntimeError):
            removal.uninstall(self.storage, self.host, self.ssh, [2], params, self.log)
        self.assertEqual(self.log.device_results[2]["status"], "failed")
        self.assertNotIn(UNINSTALL, self.commands)
        self.storage.connection.assert_not_called()

    def test_protected_packages_are_never_candidates(self):
        for package in ("com.android.vending", "com.google.android.gms", "com.google.android.gsf",
                        "com.android.packageinstaller", "com.google.android.packageinstaller"):
            with self.subTest(package=package):
                self.responses[LIST] = f"package:{PATH}={package} versionCode:12"
                row = self.preview()
                self.assertEqual(row["status"], "absent")
                self.assertNotIn("proof", row)
        self.assertNotIn(("stat", "-c", "%s", PATH), self.commands)

    def test_confirmation_is_bound_to_device_and_upload(self):
        request = self.request()
        item = request["devices"][0]
        for change in (dict(confirm=False), dict(sha256="b" * 64), dict(devices=[item, item]),
                       dict(devices=[dict(item, device_id=3)]), dict(devices=[dict(item, host_id=6)]),
                       dict(devices=[dict(item, package="org.example.other")])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.service.submit(dict(request, **change))
        self.service.proofs[item["proof"]]["expires"] = 0
        with self.assertRaises(ValueError):
            self.service.submit(request)
        self.jobs._submit.assert_not_called()

    def test_changed_installation_refused_even_when_size_matches(self):
        params = self.submit()
        other = "org.example.other"
        self.responses[(*PATH_QUERY[:-1], other)] = "package:" + PATH
        for command, output in (
                (LIST, f"package:{PATH}={other} versionCode:12"),
                (LIST, f"package:{PATH}={PACKAGE} versionCode:13"),
                (("sha256sum", PATH), "b" * 64 + "  " + PATH),
                (PATH_QUERY, f"package:{PATH}\npackage:/data/app/reader/split.apk"),
                (("am", "get-current-user"), "10")):
            with self.subTest(output=output), patch.dict(self.responses, {command: output}):
                self.assert_refused(params)

    def test_changed_or_removed_binding_refused(self):
        params = self.submit()
        for binding in (None, dict(self.binding, install_job_id=9)):
            with self.subTest(binding=binding):
                self.storage.installed_apk_binding.return_value = binding
                self.assert_refused(params)

    def test_identity_rechecked_immediately_before_uninstall(self):
        params = self.submit()
        for key in ("instance_id", "resource_tag", "container_id", "status"):
            with self.subTest(key=key):
                self.ssh.runtime.side_effect = [self.device, dict(self.device, **{key: "changed"})]
                self.assert_refused(params)

    def test_unverified_removal_preserves_binding(self):
        params = self.submit()
        for command, output in ((UNINSTALL, "Failure"), (VERIFY, ""),
                                (VERIFY, f"package:android\npackage:{PACKAGE}")):
            with self.subTest(output=output), patch.dict(self.responses, {command: output}):
                with self.assertRaises(RuntimeError):
                    removal.uninstall(self.storage, self.host, self.ssh, [2], params, self.log)
                self.assertEqual(self.log.device_results[2]["status"], "failed")
                self.storage.connection.assert_not_called()

    def test_verified_removal_clears_only_the_original_binding(self):
        params = self.submit()
        self.db.execute("INSERT INTO device_apk_bindings VALUES (5, 2, 7, 9, 'instance-2', ?)", ("b" * 12,))
        removal.uninstall(self.storage, self.host, self.ssh, [2], params, self.log)
        self.assertEqual(self.commands.count(UNINSTALL), 1)
        self.assertEqual(self.commands[-2:], [UNINSTALL, VERIFY])
        self.assertEqual(self.log.device_results[2]["status"], "succeeded")
        self.assertEqual(self.db.execute("SELECT install_job_id FROM device_apk_bindings").fetchall(), [(9,)])


if __name__ == "__main__":
    unittest.main()
