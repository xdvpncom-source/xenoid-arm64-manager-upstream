"""Small synthetic archives exercise both sides of the optional build seed."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


seed = SimpleNamespace(**runpy.run_path(str(Path(__file__).resolve().parents[1] / "control/build_seed.py")))
PRIVATE = "xenoid-seed.0Abcde1234"


def file(name, payload=b"build data"):
    return name, tarfile.REGTYPE, payload


def directory(name):
    return name, tarfile.DIRTYPE, ""


def symlink(name, target):
    return name, tarfile.SYMTYPE, target


def hardlink(name, target):
    return name, tarfile.LNKTYPE, target


class SeedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "var/lib/xenoid-build-seed"
        self.spool = self.root / "tmp"
        self.spool.mkdir()
        self.upload = self.spool / PRIVATE
        self.dest = {name: self.root / path.relative_to("/") for name, path in seed.DESTINATIONS.items()}
        self.sdk, self.gradle = self.dest["sdk"], self.dest["gradle"]
        self.env = seed.restore.__globals__
        settings = patch.dict(self.env, ROOT=self.root, OWNER=os.geteuid(), SOURCE=self.source,
                              SPOOL=self.spool, DESTINATIONS=self.dest)
        settings.start()
        self.addCleanup(settings.stop)
        self.ssh, self.log = Mock(), Mock()
        self.ssh.exec.return_value = SimpleNamespace(code=0, stdout=f"/tmp/{PRIVATE}\n".encode())
        self.contents = {k: [directory("./"), *(file("./" + item + "/tool") for item in names)]
                         for k, names in seed.COMPONENTS.items()}
        self.contents["sdk"] += [symlink("platform-tools/bin/alias", "../tool"),
                                 hardlink("platform-tools/link", "./platform-tools/tool")]

    def prepare(self, folder=None):
        folder = folder or self.upload
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        hashes = {}
        for kind, members in self.contents.items():
            path = folder / (kind + ".tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                for name, kind_id, value in members:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind_id
                    entry.uid = entry.gid = 12345
                    entry.mode = 0o6777
                    if entry.isreg():
                        entry.size = len(value)
                        archive.addfile(entry, io.BytesIO(value))
                    else:
                        entry.linkname = value
                        archive.addfile(entry)
            path.chmod(0o644)
            hashes[kind] = hashlib.sha256(path.read_bytes()).hexdigest()
        if folder == self.source:
            (folder / "sha256.json").write_text(json.dumps(hashes))
            (folder / "sha256.json").chmod(0o644)
        return hashes

    def test_no_cache_no_ssh(self):
        with seed.stage(self.ssh, self.log) as args:
            self.assertEqual(args, [])
        self.assertEqual(self.ssh.mock_calls, [])

    def test_verified_sftp_and_cleanup(self):
        hashes = self.prepare(self.source)
        with seed.stage(self.ssh, self.log) as args:
            self.assertEqual(args, ["/tmp/" + PRIVATE, hashes["sdk"], hashes["gradle"]])
            self.assertEqual(self.ssh.exec.call_count, 1)
            self.assertIn("mktemp -d -- /tmp/xenoid-seed.XXXXXXXXXX", self.ssh.exec.call_args.args[0])
            self.assertEqual([call.args for call in self.ssh.upload.call_args_list],
                             [(self.source / f"{kind}.tar.gz", args[0] + f"/{kind}.tar.gz", self.log.check)
                              for kind in ("sdk", "gradle")])
        self.assertIn(f"rmdir -- /tmp/{PRIVATE}", self.ssh.exec.call_args.args[0])

    def test_cleanup_on_cancel_and_installer_failure(self):
        self.prepare(self.source)
        self.ssh.upload.side_effect = RuntimeError("cancelled")
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            with seed.stage(self.ssh, self.log):
                self.fail("upload did not fail")
        self.assertIn("rmdir --", self.ssh.exec.call_args.args[0])
        self.ssh.upload.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "install failed"):
            with seed.stage(self.ssh, self.log):
                raise RuntimeError("install failed")
        self.assertEqual(self.ssh.exec.call_count, 4)

    def test_malformed_mktemp_result_never_used_for_cleanup(self):
        self.prepare(self.source)
        self.ssh.exec.return_value.stdout = b"/tmp/xenoid-seed.0123456789;false\n"
        with self.assertRaises(OSError):
            with seed.stage(self.ssh, self.log):
                self.fail("invalid result was accepted")
        self.ssh.upload.assert_not_called()
        self.ssh.exec.assert_called_once()

    def test_reject_incomplete_or_untrusted_controller_cache(self):
        self.prepare(self.source)
        manifest = self.source / "sha256.json"
        archive = self.source / "sdk.tar.gz"

        def rejected():
            with self.assertRaises(OSError):
                with seed.stage(self.ssh, self.log):
                    self.fail("unsafe controller cache was accepted")
            self.ssh.exec.assert_not_called()

        with patch.dict(self.env, OWNER=os.geteuid() + 1):
            rejected()
        for path in (self.source.parent, self.source, manifest, archive):
            mode = path.stat().st_mode
            path.chmod(mode | 0o020)
            rejected()
            path.chmod(mode)
        manifest.write_text("{}")
        rejected()
        self.prepare(self.source)
        archive.write_bytes(b"corrupt")
        rejected()
        archive.unlink()
        rejected()
        archive.symlink_to(self.source / "gradle.tar.gz")
        rejected()

    def test_restore_links_modes_existing_and_replay(self):
        stable = self.sdk / "platforms/android-35"
        stable.mkdir(parents=True)
        (stable / "marker").write_bytes(b"existing")
        hashes = self.prepare()
        self.assertEqual(seed.restore(self.upload, **hashes), 7)
        self.assertEqual([p.name for p in stable.iterdir()], ["marker"])
        tool = self.sdk / "platform-tools/tool"
        self.assertEqual(stat.S_IMODE(tool.stat().st_mode), 0o755)
        self.assertTrue(tool.samefile(tool.parent / "link"))
        self.assertEqual(os.readlink(tool.parent / "bin/alias"), "../tool")
        self.assertEqual((self.gradle / "metadata-2.106/tool").read_bytes(), b"build data")
        self.assertEqual(seed.restore(self.upload, **hashes), 0)
        self.assertEqual(list(self.root.rglob(".xenoid-seed-*")), [])

    def test_atomic_publish_wont_replace_even_empty_directory(self):
        source, target = self.root / "ready", self.root / "existing"
        source.mkdir()
        target.mkdir()
        inode = target.stat().st_ino
        seed._publish(source, target)
        self.assertTrue(source.is_dir())
        self.assertEqual(target.stat().st_ino, inode)

    def test_both_hashes_verified_before_first_extraction(self):
        hashes = self.prepare()
        with patch.dict(self.env, _extract=Mock(side_effect=AssertionError)):
            with self.assertRaisesRegex(OSError, "SHA-256"):
                seed.restore(self.upload, hashes["sdk"], "0" * 64)
        self.assertFalse((self.sdk / "platform-tools").exists())

    def test_source_can_change_after_copy_without_affecting_extraction(self):
        hashes = self.prepare()

        def overwrite(snapshot, root, kind):
            (self.upload / f"{kind}.tar.gz").write_bytes(b"changed")
            seed._extract(snapshot, root, kind)

        with patch.dict(self.env, _extract=overwrite):
            self.assertEqual(seed.restore(self.upload, **hashes), 8)
        self.assertEqual((self.sdk / "platform-tools/tool").read_bytes(), b"build data")

    def test_upload_must_be_private_and_not_follow_links(self):
        hashes = self.prepare()
        self.upload.chmod(0o755)
        with self.assertRaises(OSError):
            seed.restore(self.upload, **hashes)
        self.upload.chmod(0o700)
        archive = self.upload / "sdk.tar.gz"
        archive.rename(self.root / "file")
        archive.symlink_to(self.root / "file")
        with self.assertRaises(OSError):
            seed.restore(self.upload, **hashes)
        self.assertFalse((self.sdk / "platform-tools").exists())

    def test_reject_unsafe_destination_ancestors_and_existing_links(self):
        hashes = self.prepare()
        self.sdk.mkdir(parents=True)
        self.sdk.parent.chmod(0o777)
        with self.assertRaises(OSError):
            seed.restore(self.upload, **hashes)
        self.sdk.parent.chmod(0o755)
        unexpected = self.root / "unexpected"
        unexpected.mkdir()
        (self.sdk / "ndk").symlink_to(unexpected)
        with self.assertRaises(OSError):
            seed.restore(self.upload, **hashes)
        self.assertEqual(list(unexpected.iterdir()), [])
        self.assertFalse((self.sdk / "platform-tools").exists())

    def test_incomplete_second_archive_publishes_neither(self):
        self.contents["gradle"].pop()
        self.contents["gradle"].append(directory("metadata-2.106"))
        with self.assertRaisesRegex(OSError, "Incomplete"):
            seed.restore(self.upload, **self.prepare())
        self.assertFalse((self.sdk / "platform-tools").exists())
        self.assertFalse((self.gradle / "files-2.1").exists())

    def test_reject_unexpected_members_and_link_escapes(self):
        for bad in (file("../escape"), file("/absolute"), file("extra/item"),
                    file("platform-tools/tool"), file("build-tools/36.0.0/item"),
                    ("platform-tools/pipe", tarfile.FIFOTYPE, ""),
                    symlink("platform-tools/bad", "/etc/passwd"),
                    symlink("platform-tools/bad", "../build-tools/34.0.0/tool"),
                    hardlink("platform-tools/bad", "../gradle"),
                    hardlink("platform-tools/loop", "platform-tools/loop")):
            with self.subTest(member=bad[0]):
                self.contents["sdk"].append(bad)
                with self.assertRaises(OSError):
                    seed.restore(self.upload, **self.prepare())
                self.contents["sdk"].pop()
                self.assertFalse((self.sdk / "platform-tools").exists())
                self.assertFalse((self.sdk / "escape").exists())


if __name__ == "__main__":
    unittest.main()
