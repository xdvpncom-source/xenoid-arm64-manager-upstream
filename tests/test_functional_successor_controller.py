"""Public v4 owner tests on the real generated payload with temporary SQLite.

Only service, process and loaded proof endpoints are fixtures. The qualified
selection in this suite is synthetic and is never saved as release evidence.
"""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from test_functional_default_install import checked_host_entry
import test_functional_successor as source
import test_normal_controller_entry as prior

N = source.load("normal/build_release")
C = source.load("normal-controller/build_release")
R = source.load("reader_check")


def unpack(archive, target, files):
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        if sorted(tar.getnames()) != sorted(files):
            raise ValueError("archive inventory")
        for item in tar:
            raw = tar.extractfile(item).read()
            pin = files[item.name]
            if ((C.sha(raw), len(raw), item.mode) != (pin["sha256"], pin["bytes"], int(pin["mode"], 8))
                    or not item.isfile() or Path(item.name).is_absolute() or ".." in Path(item.name).parts):
                raise ValueError("archive member")
            source.write(target / item.name, raw, item.mode)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.held = N.outputs()
        cls.raw = cls.held[C.DESCRIPTOR]
        cls.manifest = json.loads(cls.raw)
        host = json.loads(cls.held["functional-successor-release.json"])
        host.update(runtimeQualified=True, defaultActivation=True, qualification={
            "currentLiveControllerSha256": cls.manifest["target"],
            "evidenceDigests": {"offlineFixture": "d" * 64}})
        cls.host, cls.selected = N.paired_descriptors(json.dumps(host).encode(), "d" * 64)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        assets = self.assets = Path(tmp.name).resolve()
        m = self.manifest
        for key, name, directory in (("codeArchive", "codeFiles", "code"),
                                     ("controllerArchive", "controllerFiles", "payload")):
            pin = m[key]
            raw = self.held[pin["file"]]
            self.assertEqual((len(raw), C.sha(raw)), (pin["bytes"], pin["sha256"]))
            source.write(assets / pin["file"], raw)
            unpack(raw, assets / directory, m[name])
        self.owner = N.module(assets / "code/install.py")
        self.payload = assets / "payload"
        for key, value in (("I", self.owner), ("ADDON", self.payload)):
            replacement = patch.object(prior, key, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.f = prior.Tests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def cli(self, release, *options):
        descriptor = self.assets / C.DESCRIPTOR
        source.write(descriptor, release)
        args = ["--manifest", str(descriptor), "--manifest-sha256", C.sha(release),
                "--asset-root", str(self.assets), "--controller-root", str(self.f.controller),
                "--archive", str(self.f.archive), *options]
        return self.owner.main(args, owner=os.getuid(), observer=self.f.obs, service=self.f.service)

    def test_exact_public_reconstruction_and_frozen_legacy(self):
        m = self.manifest
        old = json.loads((C.PREVIOUS / "release.json").read_bytes())
        self.assertEqual(C.sha((C.PREVIOUS / "release.json").read_bytes()), C.V3)
        self.assertEqual(C.sha(C.previous_entry()), "1b3a53f394711b0853c04160bea718d95a47e220165f19064d9f7cabb0ee5900")
        for name, row in m["controllerFiles"].items():
            if name not in {C.THIRD, C.TARGET, C.REGISTRY}:
                self.assertEqual(row, old["controllerFiles"][name])
        self.assertEqual(m["controllerFiles"][C.THIRD]["sha256"], C.THIRD_PIN)
        actual = (self.payload / C.TARGET).read_bytes()
        binding = R.controller_binding(actual, C.release_inputs())
        self.assertEqual(binding, {"controllerSha256": source.C.AFTER[source.C.OBSERVED],
                                   "readerSha256": m["readerSha256"], "inputSha256": C.INPUTS})
        self.assertTrue((self.payload / C.REGISTRY).read_bytes().startswith((C.ADDON / C.REGISTRY).read_bytes()))
        observe = (self.assets / "code/observe.py").read_text()
        self.assertIn("==(root/'venv').resolve(strict=True)", observe)
        self.assertIn(m["target"], observe)
        self.assertEqual(self.held[C.ENTRY], self.held["install-controller.sh"])
        self.assertIn(C.sha(self.held[C.ENTRY]).encode(), self.held["install.sh"])
        self.assertIn(C.sha(self.raw).encode(), self.held[C.ENTRY])
        for name in ("install.sh", C.ENTRY):
            subprocess.run(["bash", "-n"], input=self.held[name], check=True)

    def test_rejects_modified_historical_qa_inputs(self):
        helpers = C.release_inputs()
        helpers[R.NAMES[0]] += "\n"
        changed = json.dumps(helpers, sort_keys=True, separators=(",", ":")).encode()
        with patch.object(C.gzip, "decompress", return_value=changed):
            with self.assertRaisesRegex(ValueError, "frozen_helper_inputs"):
                C.release_inputs()

    def test_pair_selection_binds_both_release_pins(self):
        pair = N.outputs(self.host, self.selected)
        self.assertIn(C.sha(self.selected).encode(), pair[C.ENTRY])
        self.assertIn(C.sha(pair[C.ENTRY]).encode(), pair["install.sh"])
        self.assertIn(C.sha(self.host).encode(), pair["xenoid-functional-successor-install.sh"])
        for name in self.held:
            if name.endswith(".tar.gz"):
                self.assertEqual(self.held[name], pair[name])
        with self.assertRaisesRegex(ValueError, "selection_required"):
            N.outputs(self.host)
        bad = json.loads(self.selected)
        bad["controllerArchive"]["bytes"] += 1
        with self.assertRaisesRegex(ValueError, "frozen_inputs_changed"):
            C.outputs(json.dumps(bad).encode())
        for field in ("readerSha256", "controllerSha256", "evidenceSha256"):
            bad = json.loads(self.selected)
            bad["actualLoadedControllerProof"][field] = "c" * 64
            raw = json.dumps(bad).encode()
            with self.assertRaisesRegex(RuntimeError, "loaded_controller_evidence"):
                self.owner.release(raw, C.sha(raw))
        on_disk = (C.ROOT / "release.json").read_bytes()
        if on_disk == self.raw:
            self.assertEqual(self.held[C.ENTRY], (C.ROOT / "normal-entry.sh").read_bytes())
        else:
            active = N.outputs((N.ROOT / "release.json").read_bytes(), on_disk)
            for name in ("install-controller.sh", "install.sh"):
                expected = checked_host_entry(active[name]) if name == "install.sh" else active[name]
                self.assertEqual(expected, legacy_entrypoint(name).read_bytes())

    def test_local_controller_dispatch_and_invalid_flags_no_network(self):
        root = self.assets
        for name in ("install.sh", "install-controller.sh"):
            source.write(root / name, self.held[name])
        source.write(root / "curl", b"#!/usr/bin/env bash\nexit 42\n", 0o755)
        if sys.platform == "darwin":
            source.write(root / "sha256sum", b"#!/usr/bin/env bash\nshasum -a 256 -c >/dev/null\n", 0o755)
        env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]}

        def run(*parameters):
            return subprocess.run(["bash", str(root / "install.sh"), "--controller", *parameters],
                                  env=env, capture_output=True)
        help_result = run("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn(b"successor controller", help_result.stdout)
        self.assertIn(b"Unknown controller option", run("--manifest", "/wrong").stderr)
        source.write(root / "install-controller.sh", self.held[C.ENTRY] + b"\n")
        self.assertNotIn(run("--help").returncode, (0, 42))
        (root / "install-controller.sh").unlink()
        self.assertEqual(run("--help").returncode, 42)

    def test_held_cli_and_archive_damage_no_controller_changes(self):
        f = self.f
        self.assertFalse(self.cli(self.raw, "--check")["runtimeControlsPerformed"])
        for args in ((), ("--rollback",), ("--recover-owned",)):
            with self.assertRaisesRegex(RuntimeError, "candidate_not_activated"):
                self.cli(self.raw, *args)
        path = self.assets / self.manifest["controllerArchive"]["file"]
        path.write_bytes(path.read_bytes() + b"changed")
        with self.assertRaisesRegex(RuntimeError, "controller_archive_pin"):
            self.cli(self.selected)
        self.assertFalse(f.archive.exists())
        self.assertEqual(f.service.calls, [])

    def test_fresh_cli_private_physical_backups_closed_reuse_and_rollback(self):
        f = self.f
        protected = f.obs.database_rows()
        result = self.cli(self.selected)
        self.assertTrue(result["allThreeOwnersExecuted"])
        self.assertTrue(result["controllerReady"])
        self.assertEqual(result["sourceRef"]["sha256"], self.manifest["target"])
        self.assertEqual(f.service.calls, ["stop", "start"])
        self.assertEqual((f.archive / "before-device_scripts.py").read_bytes(), f.base)
        self.assertEqual((f.archive / "fleet.sqlite3.before").stat().st_mode & 0o777, 0o600)
        with contextlib.closing(sqlite3.connect((f.archive / "fleet.sqlite3.before").as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT secret FROM retained").fetchone()[0], b"private-kept")
        self.assertEqual(f.obs.database_rows(), protected)
        f.generation += 1
        reused = self.cli(self.selected)
        self.assertTrue(reused["reused"])
        self.assertTrue(reused["ownedRollbackAvailable"])
        self.assertEqual(f.service.calls, ["stop", "start"])
        self.assertTrue(self.cli(self.selected, "--rollback")["ok"])
        self.assertEqual((f.controller / "device_scripts.py").read_bytes(), f.base)
        self.assertEqual(f.obs.database_rows(), protected)
        self.assertEqual(f.service.calls, ["stop", "start"] * 2)

    def test_existing_owned_public_updates_without_replaying_historical_running_intent(self):
        f = self.f
        original, tail, sdk, _ = f.actual_layers(self.payload, os.getuid())
        ta, sa = f.root / "tail", f.root / "sdk"
        original.operate(f.controller, ta, sa, mode="apply", restart=True,
                         payload=self.payload / "controller-update", owner=os.getuid(),
                         service=prior.Service(True), job_check=lambda: 0)
        before = (f.controller / "device_scripts.py").read_bytes()
        self.assertEqual(C.sha(before), self.owner.BEFORE_PUBLIC)
        with self.assertRaisesRegex(RuntimeError, "owned_a386_requires"):
            f.call()
        self.assertEqual(f.service.calls, [])
        f.service = prior.Service(False)
        f.obs = prior.Observed(f.db, f.service)
        result = self.cli(self.selected, "--public-tail-archive", str(ta), "--public-sdk-archive", str(sa))
        self.assertTrue(result["existingPublicTwoStageOnlyChecked"])
        self.assertFalse(result["allThreeOwnersExecuted"])
        self.assertFalse(result["controllerReady"])
        self.assertEqual(f.service.calls, [])
        self.assertEqual((f.archive / "before-device_scripts.py").read_bytes(), before)
        f.generation += 1
        self.assertTrue(f.call("rollback")["ok"])
        self.assertEqual((f.controller / "device_scripts.py").read_bytes(), before)
        self.assertEqual(f.service.calls, [])

    def test_held_predecessor_foreign_and_unknown_sources_refused_before_control(self):
        f = self.f
        public = (C.ADDON / C.TARGET).read_bytes()
        private_format = public[:33000] + b"\\n" + public[33000:]
        self.assertEqual(C.sha(private_format), self.owner.PRIVATE565)
        for data in (public, private_format, b"unrecognized controller"):
            f.write(f.controller / "device_scripts.py", data)
            with self.assertRaisesRegex(RuntimeError, "unrecognized_source|distinct_format_bridge"):
                f.call()
            self.assertFalse(f.archive.exists())
            self.assertEqual(f.service.calls, [])

    def test_closed_partial_recovery_requires_durable_receipts(self):
        self.f.test_partial_known_owned_source_requires_explicit_closed_recovery_and_restores_base()

    def test_foreign_inode_and_owned_recovery_refusal(self):
        self.f.test_foreign_same_bytes_inode_cannot_reuse_or_undo()

    def test_damaged_third_backup_does_not_stop_controller(self):
        f = self.f
        f.call()
        f.generation += 1
        state = json.loads((f.archive / "original-functional-owner/state.json").read_bytes())
        backup = Path(state["originalBackupRef"]["path"])
        backup.write_bytes(backup.read_bytes() + b"!")
        for mode in ("apply", "rollback"):
            with self.assertRaisesRegex(RuntimeError, "physical_preimage_changed"):
                f.call(mode)
        self.assertEqual(f.service.calls, ["stop", "start"])

    def test_no_acknowledgement_window_cannot_be_recovered_by_guessing(self):
        f = self.f
        load = self.owner.layers

        def crashed(payload, owner):
            rows = load(payload, owner)
            apply = rows[0].operate
            def interrupted(*args, **kwargs):
                apply(*args, **kwargs)
                raise RuntimeError("before acknowledgement")
            rows[0].operate = interrupted
            return rows

        with patch.object(self.owner, "layers", side_effect=crashed):
            with self.assertRaisesRegex(RuntimeError, "before acknowledgement"):
                f.call()
        f.generation += 1
        with self.assertRaisesRegex(RuntimeError, "physical_reference_changed|foreign_same_bytes"):
            f.call("recover")
        self.assertEqual(f.service.calls, ["stop"])

    def test_independent_exact_running_source_read_only_and_no_adoption(self):
        f = self.f
        f.write(f.controller / "device_scripts.py", (self.payload / C.TARGET).read_bytes())
        for name, text in C.release_inputs().items():
            f.write(f.controller / name, text.encode())
        f.write(f.controller / "maintenance_tail.py",
                (self.payload / "controller-update/maintenance/maintenance_tail.py").read_bytes())
        with self.assertRaisesRegex(RuntimeError, "missing_independent_lock"):
            f.call()
        lock = f.controller / ".normal-controller-entry.lock"
        f.write(lock, b"")
        with lock.open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                f.call()
        def snapshot():
            return {p.name: self.owner.read(p, os.getuid())[1] for p in f.controller.iterdir()}
        initial = snapshot()
        real = f.obs.loaded

        def loaded(root, service):
            value = real(root, service)
            value.update(actualFreshRead=True, status={"controller": "running", "active_jobs": 0},
                         unit=service.state(), cache={"sourceRef": value["sourceRef"],
                                                     "sourceSha256": self.owner.AFTER})
            return value

        with patch.object(f.obs, "loaded", side_effect=loaded):
            held = self.cli(self.raw, "--check")
            self.assertTrue(held["check"] and held["readOnly"] and held["controllerReady"])
            result = self.cli(self.selected)
            self.assertEqual(held, dict(result, check=True))
            self.assertTrue(result["readOnly"])
            self.assertTrue(result["independentOwner"])
            self.assertFalse(result["ownedRollbackAvailable"])
            self.assertEqual(result["sdkInputSha256"], C.INPUTS)
            self.assertEqual(snapshot(), initial)
            for mode in ("rollback", "recover"):
                with self.assertRaisesRegex(RuntimeError, "unowned_target"):
                    f.call(mode)
            with patch.object(f.obs, "loaded", side_effect=RuntimeError("cache changed")):
                with self.assertRaisesRegex(RuntimeError, "cache changed"):
                    f.call()
            f.write(f.controller / R.NAMES[1], b"changed input")
            with self.assertRaisesRegex(RuntimeError, "sdk_helper_content"):
                f.call()
            f.service.active = False
            with self.assertRaisesRegex(RuntimeError, "independent_source_inactive"):
                f.call()
        self.assertEqual(f.service.calls, [])
        self.assertFalse(f.archive.exists())
        self.assertEqual(self.owner.read(lock, os.getuid())[1], initial[lock.name])


if __name__ == "__main__":
    unittest.main()
