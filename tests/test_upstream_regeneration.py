"""Read-only import checks against the actual pinned official CLI package."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = Path(os.environ.get(
    "XENOID_TEST_UPSTREAM", str(ROOT.parent / "stock-upstream-0a76ed9")))
LOADER = ROOT / "control" / "upstream_regeneration.py"
HELPERS = runpy.run_path(str(LOADER))

PRELUDE = r'''
import importlib
import importlib.util
import os
from pathlib import Path
import runpy
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.dont_write_bytecode = True

def deny_runtime(*args, **kwargs):
    raise AssertionError("Runtime operation attempted during CLI import")

def read_only(event, args):
    if event in {"subprocess.Popen", "os.system", "socket.connect", "socket.bind",
                 "os.mkdir", "os.remove", "os.rename", "os.rmdir"}:
        deny_runtime()
    if event == "open" and isinstance(args[2], int):
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            deny_runtime()

sys.addaudithook(read_only)
upstream = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(upstream / "src"))
import xenoid
import xenoid.cli as canonical
loader = runpy.run_path(sys.argv[2])["load_cli"]
before = dict(vars(canonical))

def private_aliases():
    return [name for name in sys.modules if name.startswith("xenoid._panel_regeneration_")]

assert not private_aliases()
'''


@unittest.skipUnless((UPSTREAM / "src/xenoid/cli/__init__.py").is_file(),
                     "Set XENOID_TEST_UPSTREAM to the pinned official checkout")
class OfficialPackageLoaderTests(unittest.TestCase):
    def run_offline(self, body):
        result = subprocess.run(
            [sys.executable, "-IB", "-c", PRELUDE + body, str(UPSTREAM), str(LOADER)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr[-2500:])
        self.assertEqual(result.stdout.strip(), "OK")

    def test_real_package_resolves_overrides_to_private_facade(self):
        self.run_offline(r'''
facade = loader(upstream)
assert facade is not canonical
assert not private_aliases()
assert sys.modules["xenoid.cli"] is canonical
assert vars(canonical) == before
assert callable(facade.cmd_device_regenerate)
assert callable(facade.cmd_up)
functions = [value for value in vars(facade).values()
             if callable(value) and getattr(value, "__module__", "").startswith(facade.__name__)]
assert functions
for function in functions:
    resolver = getattr(function, "__globals__", {}).get("_pkg")
    if resolver is not None:
        assert resolver() is facade, function.__name__

manager = SimpleNamespace()
facade.RuntimeManager = lambda *args: manager
args = SimpleNamespace(context=object(), config=object(), lease=object())
assert facade.runtime(args) is manager
assert manager.operation_lock_held is False
records = []
sink = records.append
facade.print_json = sink
facade.emit_result({"ok": True}, SimpleNamespace(output="json"))
assert records == [{"ok": True}]
with patch.dict(os.environ, {"XENOID_OUTPUT": "human"}):
    facade.emit_result({"action": "profile"}, SimpleNamespace(output="human"), view="profile")
assert records == [{"ok": True}, {"action": "profile"}]
assert canonical.emit_result is before["emit_result"]
journal = object()
facade.RegenerationJournal = journal
resolver = facade.cmd_device_regenerate.__globals__["_pkg"]
assert resolver().RegenerationJournal is journal
assert resolver().runtime is facade.runtime
assert resolver().print_json is sink
assert vars(canonical) == before
print("OK")
''')

    def test_separate_facades_keep_independent_overrides(self):
        self.run_offline(r'''
first = loader(upstream)
second = loader(upstream)
assert first is not second
first.runtime = object()
second.runtime = object()
assert first.runtime is not second.runtime
assert first.cmd_up.__globals__["_pkg"]() is first
assert second.cmd_up.__globals__["_pkg"]() is second
assert vars(canonical) == before
assert not private_aliases()
print("OK")
''')

    def test_failed_import_removes_partial_private_packages(self):
        self.run_offline(r'''
original = importlib.util.spec_from_file_location
def fail_spec(name, location, **kwargs):
    spec = original(name, location, **kwargs)
    def fail(module):
        sys.modules[name + ".partial"] = SimpleNamespace()
        raise ValueError("interrupted-import")
    spec.loader.exec_module = fail
    return spec
with patch.object(importlib.util, "spec_from_file_location", side_effect=fail_spec):
    try:
        loader(upstream)
    except ValueError as error:
        assert str(error) == "interrupted-import"
    else:
        raise AssertionError("Import failure was swallowed")
assert vars(canonical) == before
assert not private_aliases()
print("OK")
''')

    def test_wrong_canonical_source_is_rejected_before_import(self):
        self.run_offline(r'''
with patch.object(xenoid, "__file__", str(upstream / "unrelated.py")):
    with patch.object(importlib.util, "spec_from_file_location", side_effect=AssertionError("unexpected import")):
        try:
            loader(upstream)
        except ValueError as error:
            assert str(error) == "official_cli_runtime_source_mismatch"
        else:
            raise AssertionError("Wrong canonical package was accepted")
assert vars(canonical) == before
assert not private_aliases()
print("OK")
''')


class NativeTransactionGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = SimpleNamespace(folder=self.root)
        self.config = {"run_id": "a" * 32, "identity_reservations": True}
        self.guard = HELPERS["official_native_gate"]
        self.operation = HELPERS["official_operation_id"]
        self.pending = HELPERS["OfficialRegenerationPending"]

    def test_native_fresh_operation_leaves_no_legacy_context(self):
        receipt = {"status": "pending"}
        self.assertIsNone(self.guard(self.config, self.store, "key", receipt))
        self.assertEqual(receipt, {"status": "pending"})
        self.assertEqual(list(self.root.iterdir()), [])

    def test_legacy_context_is_blocked_even_if_empty(self):
        for value in (None, {}, {"scenario_sha256": "old"}):
            receipt = {"identity_reservation_context": value}
            with self.assertRaisesRegex(self.pending, "legacy_identity_receipt_pending"):
                self.guard(self.config, self.store, "key", receipt)
            self.assertIs(receipt["identity_reservation_context"], value)

    def test_active_request_from_another_run_is_preserved_and_blocked(self):
        marker = self.root / "identity-reservations" / ("b" * 32) / "active.json"
        marker.parent.mkdir(parents=True)
        marker.write_text("unfinished")
        with self.assertRaisesRegex(self.pending, "legacy_identity_request_pending"):
            self.guard(self.config, self.store, "key", {})
        self.assertEqual(marker.read_text(), "unfinished")

    def test_dangling_active_link_and_linked_subtree_are_blocked(self):
        legacy = self.root / "identity-reservations"
        legacy.mkdir()
        marker = legacy / "active.json"
        marker.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(self.pending, "legacy_identity_request_pending"):
            self.guard(self.config, self.store, "key", {})
        self.assertTrue(marker.is_symlink())
        marker.unlink()
        branch = legacy / "previous-run"
        branch.symlink_to(self.root / "absent-directory", target_is_directory=True)
        with self.assertRaisesRegex(self.pending, "legacy_identity_request_pending"):
            self.guard(self.config, self.store, "key", {})
        self.assertTrue(branch.is_symlink())

    def test_inactive_observation_alone_does_not_claim_a_reservation(self):
        marker = self.root / "identity-reservations" / "old-run" / "observation.json"
        marker.parent.mkdir(parents=True)
        marker.write_text("historical")
        self.assertIsNone(self.guard(self.config, self.store, "key", {}))
        self.assertEqual(marker.read_text(), "historical")

    def test_operation_id_survives_retries_and_rejects_foreign_journal(self):
        operation = self.operation(self.config, "key")
        self.assertRegex(operation, r"^[0-9a-f]{32}$")
        self.assertEqual(self.operation(self.config, "key", {}, None), operation)
        self.assertNotEqual(self.operation(self.config, "other"), operation)
        self.assertNotEqual(self.operation({"run_id": "b" * 32}, "key"), operation)
        saved = {"native_journal": {"transactionId": operation}}
        self.assertEqual(self.operation(self.config, "key", saved), operation)
        for receipt, state in (({"native_journal": {"transactionId": "f" * 32}}, None),
                               ({}, {"transactionId": "f" * 32})):
            with self.assertRaisesRegex(self.pending, "official_regeneration_operation_mismatch"):
                self.operation(self.config, "key", receipt, state)
        with self.assertRaisesRegex(self.pending, "official_regeneration_operation_mismatch"):
            self.guard(self.config, self.store, "key", {"native_journal": {"transactionId": "f" * 32}})

    def transformed_worker(self):
        import contextlib
        import json
        from types import ModuleType
        from unittest.mock import Mock
        from test_regeneration_sdk import BASE, Manager, native_cli
        from test_upstream_automation import panel, profile

        files = {name: (ROOT / "qa" / name).read_text() for name in
                 ("script_host.py", "script_runtime.py", "qa_graphics.py", "identity_reservations.py", "qa_ui_preferences.py",
                  "qa_host_memory.py", "qa_resource_runtime.py", "qa_profile_runtime.py", "qa_ui_reader.py", "qa_input_ready.py")}
        ssh = Mock()
        ssh.root.return_value = SimpleNamespace(stdout=json.dumps(profile).encode(), code=0)
        module = SimpleNamespace(**runpy.run_path(str(ROOT / "control/upstream_input.py")))
        with patch.dict(sys.modules, {"upstream_input": module}):
            staged = panel.automation_files(ssh, files)
        graphics = ModuleType("qa_graphics")
        graphics.__file__ = "qa_graphics.py"
        exec(compile(staged["qa_graphics.py"], "qa_graphics.py", "exec"), graphics.__dict__)
        worker = ModuleType("official_test_worker")
        worker.__file__ = str(ROOT / "qa" / "script_host.py")
        exec(compile(staged["script_host.py"], worker.__file__, "exec"), worker.__dict__)
        worker.prepare(self.root)
        config = {**BASE, "identity_reservations": True}
        manager = Manager(self.root / "native")
        commands = []

        def private_cli():
            cli = native_cli(manager)
            native_command = cli.cmd_device_regenerate

            def command(args):
                commands.append(args.operation_id)
                self.assertIs(args.json_output, True)
                self.assertFalse(hasattr(args, "_identity_reservation_hook"))
                prepare = cli.RegenerationJournal.prepare

                def pinned_prepare(journal, transaction, before, target):
                    return prepare(journal, args.operation_id, before, target)

                with patch.object(cli.RegenerationJournal, "prepare", pinned_prepare):
                    return native_command(args)

            cli.cmd_device_regenerate = command
            return cli

        def broker():
            current = worker.Broker(manager, lambda *_: None, config=config.copy())
            current.regeneration_receipts = worker.RegenerationReceipts(self.root, BASE["run_id"], 1)
            current.regeneration_cli = private_cli
            current.display_raw_docker = lambda *_args, **_kwargs: contextlib.nullcontext()
            current.display_bootstrap = lambda *_args: None
            current.owned_call = lambda *_args, **_kwargs: {"ok": True}
            current.ensure_native_interaction = lambda *_args, **_kwargs: {"ready": True, "foreground": {"ready": True}}
            return current
        patcher = patch.dict(sys.modules, {"qa_graphics": graphics})
        patcher.start()
        self.addCleanup(patcher.stop)
        return SimpleNamespace(worker=worker, manager=manager, config=config, commands=commands, broker=broker)

    def test_transformed_worker_replays_lost_reply_without_second_native_operation(self):
        fixture = self.transformed_worker()
        first = fixture.broker()
        fixture.manager.failure = "cleared"
        with self.assertRaises(fixture.worker.RegenerationPending):
            first.regenerate(0, "key")
        receipt = first.regeneration_receipts.load("key")
        expected = self.operation(fixture.config, "key")
        self.assertEqual(receipt["native_journal"]["transactionId"], expected)
        self.assertEqual(receipt["native_journal"]["phase"], "committed")
        self.assertEqual(receipt["binding"], {
            "instance_id": fixture.manager.context.instance_id,
            "resource_tag": fixture.manager.context.resource_tag,
            "container_id": fixture.manager.cid})
        self.assertNotIn("identity_reservation_context", receipt)
        self.assertIsNone(fixture.manager.journal)
        result = fixture.broker().regenerate(0, "key")
        for field in ("ok", "native_ready", "profile_ready", "container_id_preserved",
                      "instance_id_preserved", "resource_tag_preserved"):
            self.assertIs(result[field], True, field)
        self.assertEqual(fixture.commands, [expected])
        self.assertEqual(fixture.manager.commands, 1)
        self.assertEqual(fixture.manager.rotations, 1)
        self.assertEqual(fixture.manager.verifications, 1)

    def test_transformed_worker_blocks_legacy_receipt_before_preparation(self):
        from unittest.mock import Mock
        fixture = self.transformed_worker()
        broker = fixture.broker()
        receipt = {"status": "pending", "binding": broker.regeneration_binding(fixture.manager),
                   "post_cache": None, "post_google": None, "post_preferences": None,
                   "identity_reservation_context": {"scenario_sha256": "previous"}}
        broker.regeneration_receipts.save("key", receipt)
        broker.restore_recorded_google_baseline = Mock(side_effect=AssertionError("unexpected preparation"))
        with self.assertRaisesRegex(fixture.worker.RegenerationPending, "official_legacy_identity_receipt_pending"):
            broker.regenerate(0, "key")
        self.assertEqual(broker.regeneration_receipts.load("key"), receipt)
        self.assertEqual(fixture.commands, [])
        self.assertEqual(fixture.manager.commands, 0)
        self.assertEqual(fixture.manager.rotations, 0)
        broker.restore_recorded_google_baseline.assert_not_called()

    def test_transformed_worker_rejects_foreign_native_journal_before_receipt_creation(self):
        fixture = self.transformed_worker()
        fixture.manager.journal = {"instanceId": fixture.manager.context.instance_id,
                                   "transactionId": "f" * 32, "phase": "prepared"}
        broker = fixture.broker()
        with self.assertRaisesRegex(fixture.worker.RegenerationPending, "official_regeneration_operation_mismatch"):
            broker.regenerate(0, "key")
        self.assertIsNone(broker.regeneration_receipts.load("key"))
        self.assertEqual(fixture.manager.journal["transactionId"], "f" * 32)
        self.assertEqual(fixture.commands, [])
        self.assertEqual(fixture.manager.rotations, 0)

    def test_transformed_worker_rejects_foreign_binding_before_native_command(self):
        fixture = self.transformed_worker()
        broker = fixture.broker()
        binding = broker.regeneration_binding(fixture.manager)
        binding["container_id"] = "f" * 64
        receipt = {"status": "pending", "binding": binding}
        broker.regeneration_receipts.save("key", receipt)
        with self.assertRaises(fixture.worker.RuntimeIdentityError):
            broker.regenerate(0, "key")
        self.assertEqual(broker.regeneration_receipts.load("key"), receipt)
        self.assertEqual(fixture.commands, [])


if __name__ == "__main__":
    unittest.main()
