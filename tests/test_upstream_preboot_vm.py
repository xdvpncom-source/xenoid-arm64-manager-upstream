"""Exercise the approved preboot guard tar producer without Docker or Android."""
import ast
import hashlib
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET = "system/bin/extra_free_kbytes.sh"
AUDIT = "system/etc/xenoid-host-vm/extra_free_kbytes.original.sh"


def approved_script():
    native = os.environ.get("XENOID_TEST_NATIVE_ROOT")
    if native:
        return (Path(native)/"scripts/make-runtime-context.sh").read_text()
    patch = (ROOT/"patches/regeneration-compat.patch").read_text()
    return "\n".join(line[1:] for line in patch.splitlines()
                     if line.startswith("+") and not line.startswith("+++"))


def block(source, marker):
    before, after = "# XENOID_HOST_VM_" + marker + "_BEGIN", "# XENOID_HOST_VM_" + marker + "_END"
    if source.count(before) != 1 or source.count(after) != 1:
        raise AssertionError("Approved preboot guard block is absent or ambiguous")
    return source.split(before, 1)[1].split(after, 1)[0].strip()


class PrebootVmGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = approved_script()
        cls.helper = block(cls.source, "GUARD_PY")
        cls.original = (ROOT/"tests/fixtures/extra_free_kbytes_android15.sh").read_bytes()
        cls.guard = next(ast.literal_eval(n.value) for n in ast.parse(
            (ROOT/"qa/qa_host_memory.py").read_text()).body
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "GUARD" for t in n.targets))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="xenoid-preboot-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.input, self.output = self.directory/"stock.tar", self.directory/"guard.tar"
        self.helper_path = self.directory/"guard.py"
        self.helper_path.write_text(self.helper)

    def stock(self, body=None, name="extra_free_kbytes.sh", uid=0, gid=2000,
              mode=0o755, kind=tarfile.REGTYPE, xattrs=None, extra=False, mtime=45):
        with tarfile.open(self.input, "w", format=tarfile.PAX_FORMAT) as archive:
            member = tarfile.TarInfo(name)
            member.type, member.uid, member.gid, member.mode, member.mtime = kind, uid, gid, mode, mtime
            member.uname, member.gname = "root", "shell"
            data = self.original if body is None else body
            member.size = len(data)
            member.pax_headers = xattrs or {}
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "/etc/passwd"
            archive.addfile(member, io.BytesIO(data) if member.isreg() else None)
            if extra:
                member = tarfile.TarInfo("unexpected")
                archive.addfile(member, io.BytesIO())

    def run_guard(self):
        return subprocess.run([sys.executable, "-IB", str(self.helper_path), str(self.input), str(self.output)],
                              capture_output=True, timeout=10)

    def test_exact_known_producer_becomes_existing_guard_with_audit_and_metadata(self):
        attrs = {"SCHILY.xattr.security.selinux": "u:object_r:system_file:s0",
                 "LIBARCHIVE.xattr.user.sample": "YmluYXJ5", "mtime": "45.25"}
        self.stock(xattrs=attrs)
        result = self.run_guard()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output) as archive:
            self.assertEqual(archive.getnames(), [TARGET, "system/etc/xenoid-host-vm", AUDIT])
            self.assertEqual(archive.extractfile(TARGET).read(), self.guard)
            self.assertEqual(archive.extractfile(AUDIT).read(), self.original)
            for name in (TARGET, AUDIT):
                member = archive.getmember(name)
                self.assertEqual((member.uid, member.gid, member.mode, member.mtime), (0, 2000, 0o755, 0))
                self.assertEqual(member.pax_headers, {k:v for k,v in attrs.items() if "xattr." in k})
            self.assertTrue(archive.getmember("system/etc/xenoid-host-vm").isdir())
        self.assertEqual(hashlib.sha256(self.guard).hexdigest(),
                         "3ffac0759fd28f732833f7c33d7844fccf878e19c3af0e8419d8750fc9395b74")

    def test_same_size_unknown_producer_never_creates_a_guard_tar(self):
        self.stock(body=b"?" + self.original[1:])
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"runtime_host_vm_unknown_producer", result.stderr)
        self.assertFalse(self.output.exists())

    def test_unsafe_or_ambiguous_source_metadata_is_rejected(self):
        for changed in ({"uid": 1000}, {"mode": 0o777}, {"mode": 0o4755},
                        {"kind": tarfile.SYMTYPE}, {"kind": tarfile.LNKTYPE},
                        {"extra": True}, {"name": "../extra_free_kbytes.sh"},
                        {"xattrs": {"unexpected": "metadata"}}):
            with self.subTest(changed=changed):
                self.stock(**changed)
                self.assertNotEqual(self.run_guard().returncode, 0)
                self.assertFalse(self.output.exists())

    def test_producer_archive_symlink_cannot_be_followed(self):
        self.stock()
        original = self.directory/"original.tar"
        self.input.rename(original)
        self.input.symlink_to(original)
        self.assertNotEqual(self.run_guard().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_existing_destination_is_never_overwritten(self):
        self.stock()
        self.output.write_bytes(b"keep")
        self.assertNotEqual(self.run_guard().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_output_is_deterministic_when_source_time_changes(self):
        self.stock(mtime=45)
        self.assertEqual(self.run_guard().returncode, 0)
        before = self.output.read_bytes()
        self.output.unlink()
        self.stock(mtime=4000)
        self.assertEqual(self.run_guard().returncode, 0)
        self.assertEqual(self.output.read_bytes(), before)

    def test_only_api35_extracts_without_starting_android_and_adds_preboot_layer(self):
        self.stock()
        fake_bin = self.directory/"bin"
        fake_bin.mkdir()
        (fake_bin/"python3").symlink_to(sys.executable)
        fake_docker = fake_bin/"docker"
        trace = self.directory/"docker.trace"
        fake_docker.write_text("#!" + sys.executable + "\n"
            "import os,pathlib,sys\n"
            "assert sys.argv[1:] == ['cp','probe:/system/bin/extra_free_kbytes.sh','-']\n"
            "pathlib.Path(os.environ['FAKE_TRACE']).write_text('cp only')\n"
            "sys.stdout.buffer.write(pathlib.Path(os.environ['FAKE_TAR']).read_bytes())\n")
        fake_docker.chmod(0o755)
        shell = self.directory/"stage.sh"
        shell.write_text("set -euo pipefail\n"
            "stage_android15_host_vm_guard() {\n python3 - \"$1\" \"$2\" <<'PY_GUARD'\n"
            + self.helper + "\nPY_GUARD\n}\n" + block(self.source, "STAGE") + "\n"
            + block(self.source, "DOCKER") + "\n")
        for api in ("33", "34", "35", "36"):
            with self.subTest(api=api):
                out = self.directory/("context" + api)
                (out/"payload").mkdir(parents=True)
                (out/"Dockerfile").write_text("FROM fixed\n")
                env = {**os.environ, "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
                       "FAKE_TAR": str(self.input), "FAKE_TRACE": str(trace)}
                setup = "ARCH_API=" + api + "; _cid=probe; OUT=" + shlex.quote(str(out)) + "; DOCKER=(" + shlex.quote(str(fake_docker)) + "); source " + shlex.quote(str(shell))
                result = subprocess.run(["bash", "-c", setup], env=env, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                if api == "35":
                    self.assertTrue((out/"payload/host-vm-guard.tar").is_file())
                    self.assertEqual(trace.read_text(), "cp only")
                    self.assertEqual((out/"Dockerfile").read_text(), "FROM fixed\nADD payload/host-vm-guard.tar /\n")
                    self.assertFalse((out/".stock-host-vm.tar").exists())
                    trace.unlink()
                else:
                    self.assertFalse(trace.exists())
                    self.assertFalse((out/"payload/host-vm-guard.tar").exists())
                    self.assertEqual((out/"Dockerfile").read_text(), "FROM fixed\n")


if __name__ == "__main__":
    unittest.main()
