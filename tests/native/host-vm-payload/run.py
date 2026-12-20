#!/usr/bin/env python3
"""Verify the actual native image builder's narrowly scoped host VM ADD proof."""
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

if len(sys.argv) != 2:
    raise SystemExit("usage: run.py <native-source-root>")
NATIVE = Path(sys.argv.pop()).resolve(strict=True)
MANAGER = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(NATIVE/"src"))
from xenoid import runtime_image
FIXTURE = runpy.run_path(str(NATIVE/"tests/contracts/test-runtime-image.py"))
TARGET = "system/bin/extra_free_kbytes.sh"
DIRECTORY = "system/etc/xenoid-host-vm"
AUDIT = DIRECTORY + "/extra_free_kbytes.original.sh"
TAR_SOURCE = "payload/host-vm-guard.tar"
COPY_TARGET = "system/etc/copy-proof.txt"
COPY_BYTES = b"ordinary COPY remains verified"
ORIGINAL = (MANAGER/"tests/fixtures/extra_free_kbytes_android15.sh").read_bytes()
GUARD = next(ast.literal_eval(n.value) for n in ast.parse(
    (MANAGER/"qa/qa_host_memory.py").read_text()).body
    if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "GUARD" for t in n.targets))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def guard_members():
    attrs = {"SCHILY.xattr.security.selinux": "u:object_r:system_file:s0"}
    return [
        {"name": TARGET, "data": GUARD, "gid": 2000, "xattrs": attrs},
        {"name": DIRECTORY, "type": tarfile.DIRTYPE},
        {"name": AUDIT, "data": ORIGINAL, "gid": 2000, "xattrs": attrs},
    ]


def tar_bytes(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for spec in members:
            member = tarfile.TarInfo(spec["name"])
            member.type = spec.get("type", tarfile.REGTYPE)
            member.uid, member.gid, member.mode = spec.get("uid", 0), spec.get("gid", 0), spec.get("mode", 0o755)
            member.mtime = spec.get("mtime", 0)
            if member.isreg():
                member.uname, member.gname = "root", "shell"
            member.pax_headers = spec.get("xattrs", {})
            member.linkname = spec.get("linkname", "")
            data = spec.get("data", b"")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data) if member.isreg() else None)
    return buffer.getvalue()


class HostVmPayload(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="xenoid-host-vm-payload-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.context = self.root/"context"
        (self.context/"payload").mkdir(parents=True)
        self.builder = runtime_image.RuntimeImageBuilder(self.root, ("docker",), {})
        self.source = self.context/TAR_SOURCE
        self.image = self.root/"image.tar"
        self.stage()

    def stage(self, members=None, trailer=b""):
        raw = tar_bytes(guard_members() if members is None else members) + trailer
        self.source.write_bytes(raw)
        self.source.chmod(0o644)
        (self.context/"payload/regular.txt").write_bytes(COPY_BYTES)
        (self.context/"Dockerfile").write_text(
            "FROM scratch\nCOPY payload/regular.txt /" + COPY_TARGET + "\n"
            "ADD " + TAR_SOURCE + " /\n")
        entries = [{"path": name, "type": "file", "mode": "0644",
                    "sha256": digest(data), "size": len(data)}
                   for name, data in [(TAR_SOURCE, raw), ("payload/regular.txt", COPY_BYTES)]]
        (self.context/"context-manifest.json").write_text(json.dumps({"entries": entries}))
        self.identity = (digest(raw), len(raw))

    def image_payload(self, changes=None, missing=()):
        payload = {TARGET: GUARD, AUDIT: ORIGINAL, COPY_TARGET: COPY_BYTES}
        payload.update(changes or {})
        members = [{"name": name, "data": data} for name, data in payload.items() if name not in missing]
        FIXTURE["write_oci_image_archive"](self.image, [members])

    def expect_manifest_error(self, function=None, *args):
        operation = function or self.builder._verify_archive_payload
        arguments = args or (self.image, self.context)
        with self.assertRaises(runtime_image.RuntimeImageError) as error:
            operation(*arguments)
        self.assertEqual(error.exception.code, "runtime_image_payload_manifest_invalid")

    def test_exact_archive_expands_both_members_into_exported_layer_proof(self):
        self.image_payload()
        self.builder._verify_archive_payload(self.image, self.context)
        actual = self.builder._host_vm_tar_payload(self.source, self.identity)
        self.assertEqual(actual, {TARGET: (digest(GUARD), len(GUARD)),
                                  AUDIT: (digest(ORIGINAL), len(ORIGINAL))})

    def test_tampered_or_missing_exported_guard_original_and_normal_copy_fail(self):
        for name in (TARGET, AUDIT, COPY_TARGET):
            for missing in (False, True):
                with self.subTest(path=name, missing=missing):
                    self.image_payload({name: b"?" + ({TARGET: GUARD, AUDIT: ORIGINAL, COPY_TARGET: COPY_BYTES}[name])[1:]},
                                       missing=(name,) if missing else ())
                    with self.assertRaises(runtime_image.RuntimeImageError) as error:
                        self.builder._verify_archive_payload(self.image, self.context)
                    self.assertEqual(error.exception.code, "runtime_image_payload_mismatch")
                    self.assertEqual(error.exception.payload_destination, name)

    def test_tampered_known_members_cannot_be_authorized_by_regenerated_context_manifest(self):
        for index in (0, 2):
            with self.subTest(member=index):
                members = guard_members()
                members[index]["data"] = b"?" + members[index]["data"][1:]
                self.stage(members)
                self.expect_manifest_error()

    def test_archive_shape_paths_links_modes_and_xattrs_fail_closed(self):
        cases = []
        extra = guard_members() + [{"name": "unexpected", "data": b"extra"}]
        cases.append(extra)
        for changed in ({"name": "../extra_free_kbytes.sh"},
                        {"type": tarfile.SYMTYPE, "linkname": "/etc/passwd"},
                        {"type": tarfile.LNKTYPE, "linkname": AUDIT},
                        {"uid": 1000}, {"gid": 70000}, {"mode": 0o4755},
                        {"mode": 0o777}, {"mtime": 1},
                        {"xattrs": {"unexpected": "metadata"}}):
            members = guard_members()
            members[0].update(changed)
            cases.append(members)
        mismatch = guard_members()
        mismatch[0]["xattrs"] = {"SCHILY.xattr.security.selinux": "different"}
        cases.append(mismatch)
        bad_directory = guard_members()
        bad_directory[1]["gid"] = 2000
        cases.append(bad_directory)
        duplicate = guard_members()
        duplicate[2] = copy.deepcopy(duplicate[0])
        cases.append(duplicate)
        for index, members in enumerate(cases):
            with self.subTest(case=index):
                self.stage(members)
                self.expect_manifest_error()

    def test_nonzero_trailing_archive_data_and_oversized_tar_are_rejected(self):
        for trailer in (b"hidden", b"\0" * (65 * 1024)):
            with self.subTest(size=len(trailer)):
                self.stage(trailer=trailer)
                self.expect_manifest_error()

    def test_manifest_digest_and_size_are_checked_before_tar_parse(self):
        for identity in (("0" * 64, self.identity[1]), (self.identity[0], self.identity[1] + 1)):
            with self.subTest(identity=identity):
                with mock.patch.object(runtime_image.tarfile, "open", side_effect=AssertionError("unverified tar parsed")):
                    self.expect_manifest_error(self.builder._host_vm_tar_payload, self.source, identity)

    def test_context_tar_symlinks_hardlinks_and_writable_files_are_rejected(self):
        original = self.root/"original.tar"
        self.source.rename(original)
        self.source.symlink_to(original)
        self.expect_manifest_error(self.builder._host_vm_tar_payload, self.source, self.identity)
        self.source.unlink()
        self.source.hardlink_to(original)
        self.expect_manifest_error(self.builder._host_vm_tar_payload, self.source, self.identity)
        self.source.unlink()
        original.rename(self.source)
        self.source.chmod(0o666)
        self.expect_manifest_error(self.builder._host_vm_tar_payload, self.source, self.identity)

    def test_unknown_add_spelling_options_remote_source_and_duplicates_are_rejected(self):
        for directive in ("ADD other.tar /", "ADD https://example.invalid/a /",
                          "ADD " + TAR_SOURCE + " /tmp/", "add " + TAR_SOURCE + " /",
                          " ADD " + TAR_SOURCE + " /", "ADD\t" + TAR_SOURCE + " /",
                          "ADD --chown=0:0 " + TAR_SOURCE + " /", "ADD\\",
                          "ADD " + TAR_SOURCE + " /\nADD " + TAR_SOURCE + " /"):
            with self.subTest(directive=directive):
                (self.context/"Dockerfile").write_text("FROM scratch\n" + directive + "\n")
                self.expect_manifest_error()

    def test_copying_the_tar_still_requires_its_raw_bytes_in_the_image(self):
        raw = self.source.read_bytes()
        (self.context/"Dockerfile").write_text("FROM scratch\nCOPY " + TAR_SOURCE + " /\n")
        FIXTURE["write_oci_image_archive"](self.image, [[{"name": "host-vm-guard.tar", "data": raw}]])
        self.builder._verify_archive_payload(self.image, self.context)
        self.image_payload()
        with self.assertRaises(runtime_image.RuntimeImageError) as error:
            self.builder._verify_archive_payload(self.image, self.context)
        self.assertEqual(error.exception.code, "runtime_image_payload_mismatch")


if __name__ == "__main__":
    unittest.main()
