"""Exercise the same staged helper payload that the Fleet scheduler sends."""
from contextlib import nullcontext
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
with patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RuntimeError)}):
    panel = SimpleNamespace(**runpy.run_path(str(ROOT/"control/upstream_panel.py")))
profile = runpy.run_path(str(ROOT/"scripts/upstream-run.py"))["official_descriptor"]()


class TestAutomation(unittest.TestCase):
    def setUp(self):
        self.payload = {name:(ROOT/"qa"/name).read_text() for name in
                        ["script_host.py", "script_runtime.py", "qa_graphics.py"]}
        self.ssh = Mock()
        self.ssh.root.return_value = SimpleNamespace(stdout=json.dumps(profile).encode(), code=0)
        self.staged = panel.automation_files(self.ssh, self.payload)
        self.mod = mod = ModuleType("qa_graphics")
        mod.__file__ = "qa_graphics.py"
        patcher = patch.dict(sys.modules, {"qa_graphics": mod})
        patcher.start()
        self.addCleanup(patcher.stop)
        exec(compile(self.staged["qa_graphics.py"], "qa_graphics.py", "exec"), mod.__dict__)
        self.cid = "a"*64
        self.config = {"expected_container_id":self.cid}
        self.host = Mock()
        self.host.context = SimpleNamespace(instance_name="phone-1", instance_id="abc")
        self.host.instance_operation_lock.side_effect = lambda **kw: nullcontext()
        self.host._owned_container_record.return_value = ({"State":{"Running":True},"Id":self.cid},None)
        self.status = {"ok":True,"running":True,"recommendedAction":"no-op","containerContractMatches":True,
                       "runtimeIdentity":{"instanceId":"abc","containerId":self.cid}}
        mod.worker_owner = Mock()
        mod.pending = Mock(return_value=False)
        mod.reconcile_one = Mock(side_effect=AssertionError("legacy renderer invoked"))
        mod._official_status = Mock(return_value=self.status)

    def verify(self):
        with tempfile.TemporaryFile() as lock:
            return self.mod.worker_boundary(1, self.config, self.host, lock.fileno())

    def test_payload_preserves_script_host_and_runtime(self):
        self.assertEqual(self.payload.keys(), self.staged.keys())
        for key in ["script_host.py", "script_runtime.py"]:
            self.assertEqual(self.payload[key], self.staged[key])
        self.assertNotEqual(self.payload["qa_graphics.py"], self.staged["qa_graphics.py"])

    def test_unmarked_host_preserves_entire_payload(self):
        self.ssh.root.return_value = SimpleNamespace(stdout=b"legacy", code=0)
        self.assertIs(panel.automation_files(self.ssh, self.payload), self.payload)

    def test_unknown_controller_version_is_rejected(self):
        with self.assertRaises(RuntimeError):
            panel.automation_files(self.ssh, {**self.payload,"qa_graphics.py":"different"})

    def test_healthy_official_worker(self):
        self.assertEqual(self.verify(), {"ok":True, "deferred":False, "instance":"phone-1"})
        self.assertEqual(self.mod.worker_owner.call_count, 2)
        self.assertEqual(self.host._owned_container_record.call_count, 2)
        self.mod._official_status.assert_called_once_with("phone-1")
        self.mod.reconcile_one.assert_not_called()

    def test_changing_container(self):
        self.host._owned_container_record.side_effect = [
            self.host._owned_container_record.return_value, ({"State":{"Running":True},"Id":"b"*64},None)]
        self.assertFalse(self.verify()["ok"])

    def test_missing_ownership_is_rejected(self):
        self.mod.worker_owner.side_effect = ValueError()
        self.assertFalse(self.verify()["ok"])
        self.mod._official_status.assert_not_called()

    def test_wrong_device(self):
        self.host.context.instance_name = "phone-2"
        self.assertFalse(self.verify()["ok"])
        self.mod._official_status.assert_not_called()

    def test_pending_transaction_waits(self):
        self.mod.pending.return_value = True
        self.assertTrue(self.verify()["deferred"])
        self.mod._official_status.assert_not_called()

    def test_rejects_stale_runtime_proof(self):
        for value in ({"running":False}, {"recommendedAction":"up"}, {"containerContractMatches":False},
                      {"pendingJournalPhase":"prepare"}, {"driftReasons":["changed"]}, {"runtimeIdentity":{}}):
            self.mod._official_status.return_value = {**self.status, **value}
            self.assertFalse(self.verify()["ok"])
        self.mod.reconcile_one.assert_not_called()


if __name__ == "__main__":
    unittest.main()
