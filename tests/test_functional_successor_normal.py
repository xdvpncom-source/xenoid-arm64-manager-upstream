"""Normal installer tests with the original source receipts in temporary storage."""
from contextlib import contextmanager, nullcontext
import copy
import io
import json
import os
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

from test_functional_default_install import checked_host_entry
import test_functional_successor as fixture

B = fixture.load("normal/build_release")
N = fixture.load("normal/install")


class Lifecycle:
    def __init__(self, owner):
        self.owner = owner
        self.base = owner.base
        self.upstream = owner.upstream
        self.state = owner.home / "functional-default"
        self.events = []
        self.pending = False
        self.O = types.SimpleNamespace(private_directory=lambda p: p.mkdir(mode=0o700, exist_ok=True))

    def readers_pending(self):
        return self.pending and self.state.name == "functional-successor-default"

    def snapshot(self):
        return self.owner.read(self.base / "script_host.py")[1]

    def compare(self, before, after):
        if before != after:
            raise RuntimeError("SDK changed")
        return True

    def quiescent(self):
        self.events.append("quiet")

    def record(self, name, value):
        self.events.append(name)

    def fresh(self):
        self.events.append("verify-fresh")
        return {"ok": True, "oldSelectionsRetained": True}

    def restore(self):
        self.events.append("restore")

    def after_restore(self, before):
        self.compare(before, self.snapshot())

    @contextmanager
    def drained(self):
        self.events.append("drain")
        yield


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.Tests.setUpClass()
        cls.output = B.outputs()
        cls.raw = cls.output["functional-successor-release.json"]
        cls.manifest = json.loads(cls.raw)

    def host(self):
        f = fixture.Tests()
        self.addCleanup(f.doCleanups)
        h = f.host()
        fixture.write(h.home / "xenoid-fleet", b"test", 0o755)
        return h

    def selected(self):
        # Synthetic evidence for the isolated lifecycle only, never persisted.
        active = copy.deepcopy(self.manifest)
        active.update(runtimeQualified=True, defaultActivation=True, qualification={
            "currentLiveControllerSha256": N.CONTROLLERS[1],
            "evidenceDigests": {"offlineFixture": "a" * 64}})
        return active

    def test_held_qualification_and_bound_selection(self):
        report = self.manifest["candidate"]
        self.assertFalse(N.release(self.raw, N.sha(self.raw), report, check=True)["defaultActivation"])
        with self.assertRaisesRegex(RuntimeError, "release_held"):
            N.release(self.raw, N.sha(self.raw), report)
        selected = self.selected()
        raw = json.dumps(selected).encode()
        self.assertEqual(N.release(raw, N.sha(raw), report), selected)
        selected["tools"]["bytes"] += 1
        with self.assertRaisesRegex(RuntimeError, "frozen_inputs_changed"):
            B.outputs(json.dumps(selected).encode())
        for field in ("evidenceDigests", "currentLiveControllerSha256"):
            selected = self.selected()
            selected["qualification"][field] = None
            raw = json.dumps(selected).encode()
            with self.assertRaises(RuntimeError):
                N.release(raw, N.sha(raw), report)

    def test_exact_v3_bytes_and_controller_dispatch(self):
        gate = self.output["install.sh"]
        entry = self.output["xenoid-functional-successor-install.sh"]
        self.assertIn(N.sha(self.raw).encode(), entry)
        on_disk = (B.ROOT / "release.json").read_bytes()
        if on_disk == self.raw:
            self.assertEqual((B.ROOT / "normal-entry.sh").read_bytes(), entry)
        else:
            active = B.outputs(on_disk, (B.ROOT.parent / "normal-controller/release.json").read_bytes())
            self.assertEqual((B.ROOT / "normal-entry.sh").read_bytes(),
                             active["xenoid-functional-successor-install.sh"])
            self.assertEqual(legacy_entrypoint('install.sh').read_bytes(), checked_host_entry(active["install.sh"]))
        self.assertIn(N.sha(entry).encode(), gate)
        for raw in (entry, gate):
            subprocess.run(["bash", "-n"], input=raw, check=True)
        self.assertIn(b"rootfs-graphics-addon-v4/xenoid-functional-successor-controller-install.sh", gate)
        self.assertIn(N.sha(self.output["install-controller.sh"]).encode(), gate)
        self.assertIn(b"rootfs-graphics-addon-v4/xenoid-functional-successor-install.sh", gate)
        self.assertIn(b"--rollback-successor", gate)
        self.assertTrue(gate.endswith((B.PREVIOUS / "base-install-v54.sh").read_bytes().split(
            b"set -euo pipefail\n", 1)[1]))
        data = self.output[self.manifest["tools"]["file"]]
        self.assertEqual((N.sha(data), len(data)), (self.manifest["tools"]["sha256"], self.manifest["tools"]["bytes"]))
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.getnames()), set(self.manifest["toolFiles"]))
            for member in archive:
                raw = archive.extractfile(member).read()
                self.assertEqual(self.manifest["toolFiles"][member.name],
                                 {"mode": "%04o" % member.mode, "bytes": len(raw), "sha256": N.sha(raw)})
            parent = archive.extractfile("v3-release.json").read()
            self.assertEqual(N.sha(parent), N.LEGACY_DESCRIPTOR)
            for name, row in json.loads(parent)["codeFiles"].items():
                self.assertEqual(row, self.manifest["toolFiles"]["v3/" + name])
            self.assertEqual(self.manifest["archives"], json.loads(parent)["archives"])

    def test_adjacent_offline_entry_pin_and_stdin_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            gate = root / "install.sh"
            entry = root / "xenoid-functional-successor-install.sh"
            fixture.write(gate, self.output[gate.name])
            fixture.write(entry, self.output[entry.name])
            fixture.write(root / "curl", b"#!/usr/bin/env bash\nexit 42\n", 0o755)
            if sys.platform == "darwin":
                # Apple's sha256sum has no GNU --status. Perform the real check.
                fixture.write(root / "sha256sum", b"#!/usr/bin/env bash\nshasum -a 256 -c >/dev/null\n", 0o755)
            env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]}
            def execute():
                return subprocess.run(["bash", str(gate), "--unsupported"],
                                      env=env, capture_output=True, check=False)
            local = execute()
            self.assertEqual(local.returncode, 1, local.stderr)
            self.assertIn(b"Unknown installer option", local.stderr)
            entry.write_bytes(entry.read_bytes() + b"\n")
            self.assertNotIn(b"Unknown installer option", execute().stderr)
            fallback = subprocess.run(["bash", "-s"], input=gate.read_bytes(), env=env,
                                      capture_output=True, check=False)
            self.assertEqual(fallback.returncode, 42, fallback.stderr)

    def test_fresh_main_bootstraps_install_only_then_keeps_original_create_options(self):
        # Record the exact bootstrap subprocess and the retained v3 parser arguments.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            legacy = root / "v3/install.py"
            release = root / "selected.json"
            selected = json.dumps(self.selected()).encode()
            fixture.write(release, selected)
            fixture.write(root / "v3-release.json", (B.PREVIOUS / "release.json").read_bytes())
            original = types.SimpleNamespace(
                release=lambda raw, pin: json.loads(raw),
                main=lambda: tuple(sys.argv))
            t = types.SimpleNamespace(reviewed=lambda: (None, fixture.Tests.candidate))
            def load(path, pin):
                return original if path == legacy else t
            def install(argv, check):
                self.assertIn("--install-only", argv)
                self.assertIn("--accept-android-licenses", argv)
                self.assertTrue(check)
                fixture.write(root / "xenoid-fleet", b"test")
            args = types.SimpleNamespace(check=False, release=release, release_sha256=N.sha(selected),
                                         asset_root=root, accept_android_licenses=True, install_only=False,
                                         rollback_successor=False, recover_owned=False)
            with patch.object(N, "HERE", root), patch.object(N, "PREFIX", root), \
                    patch.object(N, "load", side_effect=load), \
                    patch.object(N.subprocess, "run", side_effect=install) as run:
                tail = N.main(args)
                self.assertNotIn("--install-only", tail)
                self.assertTrue(callable(original.transaction))
                run.assert_called_once()
                fixture.write(root / "panel-scripts/.sdk-compat-overlay.json",
                              json.dumps({"manifestSha256": self.manifest["candidate"]["sdk"]}).encode())
                (root / "functional-source-history" / self.manifest["candidate"]["sdk"]).mkdir(parents=True)
                args.install_only = True
                self.assertIn("--install-only", N.main(args))
                run.assert_called_once()

    def test_parent_then_successor_readonly_reuse_and_explicit_recovery(self):
        h = self.host()
        host = Lifecycle(h)
        selected = self.selected()
        operation = N.transaction(host, h, selected, fresh_default=host.fresh)
        self.assertTrue(operation["hostSourceReady"])
        self.assertFalse(operation["reused"])
        self.assertLess(host.events.index("successor-committed"), host.events.index("verify-fresh"))
        self.assertLess(host.events.index("verify-fresh"), host.events.index("restore"))
        host = Lifecycle(h)
        with patch.object(h, "promote", side_effect=AssertionError("unexpected source promotion")), \
                patch.object(h, "abort", side_effect=AssertionError("unexpected source undo")):
            result = N.transaction(host, h, selected, fresh_default=host.fresh)
            self.assertTrue(result["reused"])
            self.assertEqual(host.events, ["verify-fresh"])
        host = Lifecycle(h)
        result = N.transaction(host, h, selected, fresh_default=host.fresh, rollback=True)
        self.assertTrue(result["explicitRollback"])
        self.assertTrue(result["sourceObservation"]["sourceRestored"])
        self.assertFalse(result["hostSourceReady"])
        self.assertNotIn("verify-fresh", host.events)
        self.assertEqual(h.observe()["manifestSha256"], h.b.PARENT_SDK)

    def test_interrupted_pointer_and_reader_plan_recover_without_replay(self):
        h = self.host()
        host = Lifecycle(h)
        selected = self.selected()
        with patch.object(h.r, "register_functional", side_effect=RuntimeError("power-cut")):
            with self.assertRaisesRegex(RuntimeError, "power-cut"):
                N.transaction(host, h, selected, fresh_default=host.fresh)
        self.assertNotIn("restore", host.events)
        host = Lifecycle(h)
        host.pending = True
        with self.assertRaisesRegex(RuntimeError, "explicit_reader"):
            N.transaction(host, h, selected, fresh_default=host.fresh)
        host = Lifecycle(h)
        host.pending = True
        result = N.transaction(host, h, selected, recover=True, fresh_default=host.fresh)
        self.assertFalse(result["hostSourceReady"])
        self.assertTrue(result["sourceObservation"]["sourceRestored"])
        self.assertIn("restore", host.events)
        self.assertNotIn("verify-fresh", host.events)

    def test_fresh_parent_and_child_route_without_downgrade(self):
        h = self.host()
        candidate = self.manifest["candidate"]
        def route(root, *, recover=False, rollback=False):
            return N.route(root, candidate, recover=recover, rollback=rollback)
        self.assertEqual(route(h.home / "absent"), "bootstrap")
        self.assertEqual(route(h.home / "absent", recover=True), "parent-recovery")
        with self.assertRaisesRegex(RuntimeError, "no_committed_child"):
            route(h.home / "absent", rollback=True)
        self.assertEqual(route(h.home), "successor")
        previous = h.home / "functional-source-history" / candidate["preservedCanary"]["sdk"]
        previous.mkdir(mode=0o700)
        self.assertEqual(route(h.home, recover=True), "successor")
        h.owner.atomic(h.sdk_pointer, json.dumps({"manifestSha256": previous.name}).encode(), 0o600)
        for recover in (False, True):
            with self.assertRaisesRegex(RuntimeError, "canary_requires_original_restoration"):
                route(h.home, recover=recover)
        h.owner.atomic(h.sdk_pointer, h._pointer(h.sdk_pointer, True)[0], 0o600)
        with self.assertRaisesRegex(RuntimeError, "child_history_missing"):
            route(h.home)
        h.operation.mkdir(mode=0o700)
        self.assertEqual(route(h.home), "successor")

    def test_held_check_of_packed_v3_and_successor_with_real_payloads(self):
        paths = {k: os.environ.get(k) for k in ("XENOID_CANONICAL25_PAYLOAD", "XENOID_FRESH27_PAYLOAD")}
        if not all(paths.values()):
            self.skipTest("Use the original SHA-pinned canonical25 and fresh27 files")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            data = self.output[self.manifest["tools"]["file"]]
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                for item in archive.getmembers():
                    self.assertTrue(item.isfile())
                    self.assertNotIn("..", Path(item.name).parts)
                    self.assertFalse(Path(item.name).is_absolute())
                    fixture.write(root / item.name, archive.extractfile(item).read(), item.mode)
            normal = B.module(root / "install.py")
            assets = fixture.Tests.frozen.build_archives()
            for role, name in (("canonical25Payload", "XENOID_CANONICAL25_PAYLOAD"),
                               ("fresh27Payload", "XENOID_FRESH27_PAYLOAD")):
                assets[self.manifest["archives"][role]["file"]] = Path(paths[name]).read_bytes()
            for row in self.manifest["archives"].values():
                fixture.write(root / row["file"], assets[row["file"]])
            descriptor = root / "selected.json"
            fixture.write(descriptor, self.raw)
            args = types.SimpleNamespace(check=True, release=descriptor, release_sha256=N.sha(self.raw),
                                         asset_root=root)
            old_lstat, old_fstat = Path.lstat, os.fstat
            class RootOwned:
                def __init__(self, obj):
                    self.obj = obj
                def __getattr__(self, key):
                    return 0 if key == "st_uid" else getattr(self.obj, key)
            with patch.object(Path, "lstat", lambda p: RootOwned(old_lstat(p))), \
                    patch.object(os, "fstat", lambda fd: RootOwned(old_fstat(fd))), \
                    patch.object(os, "geteuid", return_value=0), \
                    patch.object(subprocess, "run", side_effect=AssertionError("check launched a process")):
                result = normal.main(args)
            self.assertTrue(result["successorChecked"])
            self.assertFalse(result["successorQualified"])
            self.assertFalse(result["sourcePublicationOrDeviceCreationPerformed"])

            # Exercise the actual staged v3 parser, validation, transaction seam
            # and final creation branches with real source128 receipts. Only
            # OS/guest endpoints and the already validated graphics install are
            # simulated. The selected fixture is never written to the project.
            h = self.host()
            fixture.write(h.home / "xenoid-fleet", (B.ADDON.parents[1] / "xenoid-fleet").read_bytes(), 0o755)
            active = json.dumps(self.selected()).encode()
            fixture.write(descriptor, active)
            selected_args = types.SimpleNamespace(check=False, release=descriptor,
                release_sha256=N.sha(active), asset_root=root, accept_android_licenses=False,
                install_only=False, rollback_successor=False, recover_owned=False)
            events = []
            def cli(argv, **kwargs):
                if argv[1:] == ["--version"]:
                    return types.SimpleNamespace(stdout=b"xenoid-fleet v0.1.54")
                self.assertEqual(h.observe()["manifestSha256"], h.sdk)
                if argv[1:] == ["capacity", "--json"]:
                    return types.SimpleNamespace(stdout=json.dumps({"schema": "dev.xenoid.fleet.capacity/v1",
                        "ok": True, "recommended_count": 1, "swap_capacity_ok": True}).encode())
                self.assertEqual(argv[1:], ["create", "1", "--if-missing"])
                events.append("official-create")
                return types.SimpleNamespace(returncode=0)
            original = normal.load
            def programs(path, pin):
                module = original(path, pin)
                if pin == normal.TRANSITION:
                    module.Transition = lambda base, upstream: h
                    return module
                self.assertEqual(pin, normal.LEGACY_PROGRAM)
                module.os = types.SimpleNamespace(geteuid=lambda: 0, environ=dict(os.environ))
                module.Path = lambda value: h.home if str(value) == "/opt/xenoid-fleet" else Path(value)
                module.subprocess = types.SimpleNamespace(run=cli)
                lifecycle = Lifecycle(h)
                lifecycle.events = events
                lifecycle.host = types.SimpleNamespace(prerequisite=lambda: events.append("prerequisite"))
                lifecycle.own_reader_plan = False
                module.Host = lambda *args: lifecycle
                provider = module.load
                def endpoints(name, path, digest):
                    obj = provider(name, path, digest)
                    if path.name == "preservation.py":
                        obj.read = lambda path, limit: (path.read_bytes(), {})
                        obj.hold = lambda root: nullcontext()
                    if path.name == "fresh-default.py":
                        # validate used the full exact files in the prior --check.
                        obj.validate = lambda *args: None
                        obj.install = lambda *args, **kwargs: lifecycle.fresh()
                    return obj
                module.load = endpoints
                return module
            with patch.object(normal, "load", side_effect=programs), patch.object(normal, "PREFIX", h.home), \
                    patch.object(normal.subprocess, "run", side_effect=AssertionError("parent ran again")):
                first = normal.main(selected_args)
                self.assertTrue(first["hostSourceReady"])
                self.assertFalse(first["reused"])
                self.assertTrue(first["officialCreateAfterCommitted128Invoked"])
                self.assertLess(events.index("successor-committed"), events.index("official-create"))
                events.clear()
                selected_args.install_only = True
                second = normal.main(selected_args)
                self.assertTrue(second["reused"])
                self.assertEqual(events, ["prerequisite", "verify-fresh"])


if __name__ == "__main__":
    unittest.main()
