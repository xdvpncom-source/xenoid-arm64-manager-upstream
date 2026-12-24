"""Offline-only checks. No system commands, network, boot or real host state."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("first_boot", ROOT / "control/first_boot.py")
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
BEFORE = {"machine": "a" * 64, "boot": "b" * 36, "lsm": ["capability", "apparmor"], "swap": False}
AFTER = {**BEFORE, "boot": "c" * 36, "lsm": BEFORE["lsm"] + ["bpf"]}
SCHEDULED = {"scheduled": True}


def archive():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member in boot.ZRAM:
            tar.add(ROOT / member, arcname=member)
    return buf.getvalue()


class Controller(unittest.TestCase):
    def setUp(self):
        for context in (patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RuntimeError)}),
                        patch.object(boot.time, "sleep")):
            context.start()
            self.addCleanup(context.stop)
        self.ssh, self.next, self.log, self.pool = Mock(), Mock(), Mock(), Mock()
        self.pool.connections = {5: self.ssh}
        self.pool.get.return_value = self.next
        self.row = dict(id=5, hostname="host", port=22, username="admin",
                        host_key_fingerprint="pinned", devices=[], installed=None)
        self.pool.storage.get_host.return_value = self.row
        self.payload = archive()

    def prepare(self):
        return boot.prepare(self.ssh, self.log, self.payload, fresh=True, pool=self.pool, host_id=5)

    def test_requires_explicit_fresh_and_pinned_empty_registration(self):
        for value in (False, None, 1, "true"):
            self.assertIs(boot.prepare(self.ssh, self.log, b"", fresh=value), self.ssh)
        for override in (dict(installed=True), dict(devices=[1]), dict(host_key_fingerprint=None)):
            self.pool.storage.get_host.return_value = {**self.row, **override}
            with self.assertRaises(RuntimeError):
                self.prepare()
        self.ssh.root.assert_not_called()

    def test_one_boot_then_wait_for_actual_change_and_enable_zram(self):
        answers = [BEFORE, SCHEDULED, RuntimeError("SSH connection failed: closed"),
                   BEFORE, AFTER, {**AFTER, "swap": True}]
        with patch.object(boot, "_call", side_effect=answers) as call:
            self.assertIs(self.prepare(), self.next)
            self.assertEqual([x.args[1] for x in call.call_args_list],
                             ["inspect", "reboot", "poll", "poll", "poll", "swap"])
            self.assertEqual(call.call_args.args[3]["deploy/xenoid-qa-zram"],
                             (ROOT / "deploy/xenoid-qa-zram").read_bytes())
        self.ssh.close.assert_called_once()

    def test_bpf_and_existing_swap_need_only_inspection(self):
        self.ssh.root.return_value = SimpleNamespace(code=0, stdout=json.dumps(
            {"ok": True, "data": {**AFTER, "swap": True}}).encode())
        self.assertIs(self.prepare(), self.ssh)
        self.ssh.root.assert_called_once()
        data = self.ssh.root.call_args.kwargs["stdin"]
        compile(data, "first_boot", "exec")
        self.assertEqual(self.ssh.root.call_args.args[0][-1], hashlib.sha256(data).hexdigest())
        self.ssh.close.assert_not_called()
        self.pool.get.assert_not_called()

    def test_unknown_boot_lost_lsm_mismatched_host_or_missing_bpf_is_fatal(self):
        for override in (dict(boot=""), dict(machine="d"*64), dict(lsm=["bpf"]), dict(lsm=BEFORE["lsm"])):
            with patch.object(boot, "_call", side_effect=[BEFORE, SCHEDULED, {**AFTER, **override}]) as call:
                with self.assertRaises(RuntimeError):
                    self.prepare()
                self.assertEqual(call.call_count, 3)

    def test_changed_pin_after_reboot_aborts_before_connect(self):
        self.pool.storage.get_host.side_effect = [self.row, self.row, {**self.row, "host_key_fingerprint": "new"}]
        with patch.object(boot, "_call", side_effect=[BEFORE, SCHEDULED]):
            with self.assertRaises(RuntimeError):
                self.prepare()
        self.pool.get.assert_not_called()

    def test_no_retry_of_authentication_errors_or_boot_within_same_job(self):
        with patch.object(boot, "_call", side_effect=[BEFORE, SCHEDULED]):
            self.pool.get.side_effect = RuntimeError("SSH password authentication failed")
            with self.assertRaisesRegex(RuntimeError, "authentication"):
                self.prepare()
            self.pool.get.assert_called_once()

    def test_timeout_does_not_reschedule(self):
        with patch.object(boot, "_call", side_effect=[BEFORE, SCHEDULED, BEFORE]) as call, \
                patch.object(boot.time, "monotonic", side_effect=[0, 0, 301]):
            with self.assertRaisesRegex(RuntimeError, "five minutes"):
                self.prepare()
            self.assertEqual(call.call_count, 3)

    def test_bad_release_or_cancelled_job_cannot_reboot(self):
        self.payload = b"bad"
        with patch.object(boot, "_call", return_value=BEFORE) as call:
            with self.assertRaises(RuntimeError):
                self.prepare()
            call.assert_called_once()
            self.log.check.side_effect = RuntimeError("cancelled")
            with self.assertRaisesRegex(RuntimeError, "cancelled"):
                self.prepare()
            call.assert_called_once()

    def test_incomplete_state_cannot_trigger_reboot(self):
        self.ssh.root.return_value = SimpleNamespace(code=0, stdout=b'{"ok":true,"data":{}}')
        with self.assertRaisesRegex(RuntimeError, "Invalid first boot reply"):
            self.prepare()
        self.ssh.root.assert_called_once()


class Host(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.grub, self.drop = self.root / "grub.cfg", self.root / "fleet.cfg"
        self.original = " linux /boot/vmlinuz-test root=uuid ro console=tty0\n"
        self.option = "lsm=apparmor,bpf"
        self.candidate = self.original.strip() + " " + self.option
        self.grub.write_text(self.original)
        (self.root / "proc").mkdir()
        (self.root / "proc/cmdline").write_text("root=uuid ro console=tty0")
        (self.root / "boot").mkdir()
        (self.root / "boot/config-test").write_text('CONFIG_BPF_LSM=y\nCONFIG_LSM="apparmor"\n')

        def path(name):
            item = Path(name)
            return item if self.root in item.parents else self.root / name.lstrip("/")

        self.run = Mock(side_effect=self.command)
        for context in (patch.multiple(boot, GRUB=self.grub, DROP=self.drop, Path=path, _run=self.run,
                                       _trusted=Mock(return_value=self.grub.stat()), _state=lambda: BEFORE),
                        patch.object(boot.platform, "release", return_value="test"),
                        patch.object(boot.os, "chown"),
                        patch.object(boot.os.path, "lexists", side_effect=lambda name: path(name).exists())):
            context.start()
            self.addCleanup(context.stop)

    def command(self, *args, **kwargs):
        if args[0] == "grub-mkconfig":
            Path(args[-1]).write_text(self.candidate)
        if args[0] == "ss":
            return 'LISTEN 0 4096 *:22 *:* users:(("sshd",pid=40,fd=3),("systemd",pid=1,fd=44))'
        return ""

    def test_preserve_arguments_append_once_refuse_second_reboot(self):
        boot._arm_reboot(BEFORE)
        self.assertEqual(self.grub.read_text(), self.candidate)
        self.assertIn('${GRUB_CMDLINE_LINUX} ' + self.option, self.drop.read_text())
        with self.assertRaises(RuntimeError):
            boot._arm_reboot(BEFORE)
        self.assertEqual([c.args[0] for c in self.run.call_args_list],
                         ["grub-script-check", "grub-mkconfig", "grub-script-check", "who", "ss", "systemd-run"])

    def test_different_boot_arguments_or_missing_kernel_leave_original(self):
        for bad in ("", "linux /boot/other", self.original, self.candidate + " insecure",
                    self.candidate.replace("root=uuid", "root=other")):
            self.candidate = bad
            with self.assertRaises(RuntimeError):
                boot._arm_reboot(BEFORE)
            self.assertEqual(self.grub.read_text(), self.original)
            self.assertFalse(self.drop.exists())
        self.assertFalse(any(c.args[0] == "systemd-run" for c in self.run.call_args_list))

    def test_admin_lsm_or_existing_files_are_never_overwritten(self):
        (self.root / "proc/cmdline").write_text("lsm=apparmor")
        with self.assertRaises(RuntimeError):
            boot._arm_reboot(BEFORE)
        self.drop.write_text("admin")
        with self.assertRaises(RuntimeError):
            boot._arm_reboot(BEFORE)
        self.assertEqual(self.drop.read_text(), "admin")
        self.run.assert_not_called()

    def test_changed_state_or_existing_install_refuses_all_writes(self):
        with self.assertRaises(RuntimeError):
            boot._host("reboot", AFTER, {})
        self.run.reset_mock()
        for item in ("opt/xenoid-fleet", "var/lib/docker", "usr/local/bin/xenoid-fleet"):
            (self.root / item).mkdir(parents=True)
            with self.assertRaisesRegex(RuntimeError, "host_not_empty"):
                boot._host("reboot", BEFORE, {})
            (self.root / item).rmdir()
        self.run.assert_not_called()

    def test_interactive_user_or_workload_blocks_reboot(self):
        for values in (["admin pts/0"], ["", 'LISTEN 0 80 *:443 *:* users:(("web",pid=90,fd=2))']):
            self.run.side_effect = values
            with self.assertRaises(RuntimeError):
                boot._host("reboot", BEFORE, {})
            self.assertFalse(self.drop.exists())

    def test_only_stock_ubuntu_home_is_allowed(self):
        skel, home = self.root / "etc/skel", self.root / "home/ubuntu"
        skel.mkdir(parents=True)
        home.mkdir(parents=True)
        for folder in (skel, home):
            (folder / ".bashrc").write_text("stock")
        boot._empty()
        (home / ".ssh").mkdir()
        (home / ".ssh/authorized_keys").touch()
        boot._empty()
        (home / ".ssh/other").touch()
        with self.assertRaises(RuntimeError):
            boot._empty()
        (home / ".ssh/other").unlink()
        (home / ".bashrc").write_text("other")
        with self.assertRaises(RuntimeError):
            boot._empty()
        (home / ".bashrc").write_text("stock")
        (home / "data").touch()
        with self.assertRaises(RuntimeError):
            boot._empty()

    def test_missing_zram_installs_only_running_kernel_extras_and_rechecks(self):
        self.run.side_effect = [boot.subprocess.CalledProcessError(1, ["modprobe"]), "", "", ""]
        boot._ensure_module()
        calls = [c.args for c in self.run.call_args_list]
        self.assertEqual(calls[0], calls[-1])
        self.assertEqual(calls[1][-1], "update")
        self.assertIn("--no-remove", calls[2])
        self.assertEqual(calls[2][-2:], ("kmod", "linux-modules-extra-test"))

    def test_read_only_retry_does_not_reinstall_swap(self):
        (self.root / "usr/local/sbin").mkdir(parents=True)
        (self.root / "usr/local/sbin/xenoid-qa-zram").touch()
        state = {**AFTER, "swap": True}
        with patch.object(boot, "_state", return_value=state):
            self.assertEqual(boot._host("inspect", None, None), state)
            with self.assertRaises(RuntimeError):
                boot._host("reboot", state, None)
        self.run.assert_not_called()

    def test_enable_only_packaged_zram_and_check_device_readback(self):
        for target, _ in boot.ZRAM.values():
            (self.root / target.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (self.root / "etc/fstab").write_text("# no disks used for swap\n")
        (self.root / "run").mkdir()
        (self.root / "run/xenoid-qa-zram.device").write_text("/dev/zram0\n")
        (self.root / "proc/swaps").write_text("Filename Type Size Used Priority\n/dev/zram0 partition 1000 0 100\n")
        files = {key: (ROOT / key).read_bytes() for key in boot.ZRAM}
        boot._install_swap(files)
        for key, (target, _) in boot.ZRAM.items():
            self.assertEqual((self.root / target.lstrip("/")).read_bytes(), files[key])
        self.run.assert_any_call("systemctl", "enable", "--now", "xenoid-qa-zram.service", timeout=90)

    def test_existing_swap_configuration_is_preserved(self):
        target = self.root / "etc/default/xenoid-qa-zram"
        target.parent.mkdir(parents=True)
        target.write_text("ZRAM_SIZE_MIB=0")
        with self.assertRaisesRegex(RuntimeError, "existing_swap_configuration"):
            boot._install_swap({key: b"test" for key in boot.ZRAM})
        self.assertEqual(target.read_text(), "ZRAM_SIZE_MIB=0")
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
