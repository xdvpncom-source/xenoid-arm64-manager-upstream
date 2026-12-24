"""Offline coverage for the prebuilt runtime shipped by the panel."""
from contextlib import nullcontext
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
PREBUILT = "prebuilt/xenoid-arm64.tar.xz"
PIN = re.compile(r"^readonly panel_artifact_sha=([a-f0-9]{64})$", re.M)
bridge = SimpleNamespace(**runpy.run_path(str(ROOT / "control/install_upstream_panel.py")))
package = SimpleNamespace(**runpy.run_path(str(ROOT / "scripts/package-upstream-build.py")))


class PanelPrebuiltTests(unittest.TestCase):
    def test_release_and_host_ship_the_same_pinned_build(self):
        for files in (bridge.RELEASE, bridge.HOST):
            with self.subTest(controller=files is bridge.RELEASE):
                payload = bridge.archive(files)
                with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                    self.assertEqual(archive.getnames().count(PREBUILT), 1)
                    data = archive.extractfile(PREBUILT).read()
                    installer = archive.extractfile("install.sh").read().decode()
                    self.assertEqual(PIN.findall(installer), [hashlib.sha256(data).hexdigest()])
                    self.assertEqual(data, (ROOT / PREBUILT).read_bytes())

    def test_prebuilt_matches_current_patch_and_all_output_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "arm64.tar.xz"
            archive.write_bytes((ROOT / PREBUILT).read_bytes())
            archive.chmod(0o600)
            digest, = PIN.findall((ROOT / "install.sh").read_text())
            manifest = package.unpack(archive, digest, root)
            compat = (ROOT / "patches/regeneration-compat.json").read_bytes()
            self.assertEqual(manifest["commit"], json.loads(compat)["base_commit"])
            self.assertEqual(manifest["regeneration_compatibility"], hashlib.sha256(compat).hexdigest())
            self.assertEqual(manifest["architecture"], "arm64")
            targets = manifest["targets"]
            self.assertEqual(targets, sorted(set(targets)))
            self.assertEqual(len(targets), 25)
            referenced = set()
            for target in targets:
                self.assertRegex(target, r"^[A-Za-z0-9]+$")
                path = f"records/{target}.json"
                record = json.loads((root / path).read_bytes())
                referenced.add(path)
                self.assertEqual(record["schema"], "dev.xenoid.artifact/v1")
                self.assertEqual(record["target"], target)
                self.assertRegex(record["inputSha256"], r"^[0-9a-f]{64}$")
                self.assertRegex(record["toolSha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(record["outputs"])
                for output in record["outputs"]:
                    self.assertRegex(output["sha256"], r"^[0-9a-f]{64}$")
                    name = "objects/" + output["sha256"]
                    data = (root / name).read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), output["sha256"])
                    self.assertEqual(len(data), output["size"])
                    referenced.add(name)
            self.assertEqual(referenced, {entry["path"] for entry in manifest["files"]})

    @unittest.skipUnless(hasattr(tarfile, "data_filter"), "The host bootstrap requires tar extraction filters")
    def test_real_bootstrap_requests_prebuilt_with_or_without_sdk_seed(self):
        # Run the actual remote command in a child to isolate its umask and temp files.
        # Intercept the final install.sh call. Never spawn the installer or run SSH.
        probe = """
import hashlib, json, subprocess
from pathlib import Path
from unittest.mock import Mock
subprocess.Popen = Mock(side_effect=AssertionError("unexpected external command"))
def capture(args, *, cwd):
    data = (Path(cwd) / "prebuilt/xenoid-arm64.tar.xz").read_bytes()
    print(json.dumps([args, hashlib.sha256(data).hexdigest()]))
    return 0
subprocess.call = capture
"""
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            adapter = folder / "upstream_panel.py"
            adapter.write_bytes((ROOT / "control/upstream_panel.py").read_bytes())
            (folder / "official-host.tar.gz").write_bytes(bridge.archive())
            with patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RuntimeError)}):
                install = runpy.run_path(str(adapter))["install"]
            for seed in ([], ["/tmp/xenoid-seed.0Abcde1234", "a" * 64, "b" * 64]):
                with self.subTest(seed=bool(seed)):
                    ssh = Mock()
                    ssh.root.return_value.code = 0
                    staging = SimpleNamespace(stage=Mock(return_value=nullcontext(seed)))
                    with patch.dict(sys.modules, {"build_seed": staging}):
                        install(ssh, Mock())
                    ssh.root.assert_called_once()
                    invocation = ssh.root.call_args
                    command = invocation.args[0]
                    self.assertEqual(command[:3], ["python3", "-IB", "-c"])
                    result = subprocess.run(
                        [sys.executable, "-IB", "-c", probe + command[3], *command[4:]],
                        input=invocation.kwargs["stdin"], capture_output=True, timeout=20, cwd=folder)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args, digest = json.loads(result.stdout)
                    self.assertEqual(digest, hashlib.sha256((ROOT / PREBUILT).read_bytes()).hexdigest())
                    self.assertEqual(args[:2], ["bash", "install.sh"])
                    flags = ["--install-only", "--accept-android-licenses", "--panel-prebuilt"]
                    if seed:
                        flags.extend(["--build-seed", *seed])
                        index = args.index("--build-seed") + 1
                        self.assertEqual(args[index:index + len(seed)], seed)
                    self.assertCountEqual(args[2:], flags)


if __name__ == "__main__":
    unittest.main()
