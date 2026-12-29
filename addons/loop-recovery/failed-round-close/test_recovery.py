"""Synthetic error-boundary tests; they are not installed-SDK or field evidence."""
import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


builder = load('failed_round_builder_tests', HERE / 'build_package.py')
command = load('failed_round_command_tests', HERE / 'command.py')


def helper():
    previous = (HERE.parent / 'orphan-permission-task/system_anr_close.py').read_text()
    raw = (HERE / 'command.py').read_bytes()
    suffix = (HERE / 'stage.py.txt').read_text().replace('@COMMAND_SOURCE@', repr(raw)).replace('@COMMAND_SHA@', repr(builder.sha(raw)))
    module = types.ModuleType('synthetic_failed_round_helper')
    exec(compile(previous + suffix, '<synthetic-failed-round-helper>', 'exec'), module.__dict__)
    return module


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.module = helper(); self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup); self.folder = Path(self.temp.name)
        self.config = {'run_id': 'a' * 32, 'expected_container_id': 'b' * 64, 'interval': 10,
                       'assigned_apk': {'id': 7, 'sha256': 'c' * 64}}
        self.identity = {'package': 'org.example.assigned', 'assignment_id': 7,
                         'path': '/data/app/example/base.apk', 'uid': 10017, 'user': 0,
                         'version': 4, 'sha256': 'c' * 64, 'size': 12345}
        self.app = {'pid': 321, 'start_ticks': 10001, 'uid': 10017, 'cmdline_package_match': True}
        self.focus = ('abc', '0', 'org.example.assigned', 'org.example.MainActivity')
        self.h = types.SimpleNamespace(foreground_window=lambda *a: self.focus, RuntimeIdentityError=type('IdentityChanged', (RuntimeError,), {}))
        self.manager = types.SimpleNamespace(_userspace_runtime_epoch=lambda **kw: 'd' * 64)
        self.calls = []
        owner = self
        class Broker:
            container_id = 'b' * 64
            _ui_reader = None
            stopping = threading.Event()
            @contextlib.contextmanager
            def owned_manager(self, **kw):
                yield owner.manager
            def native_display_exec(self, manager, args, **kw):
                owner.calls.append(args)
                if isinstance(owner.reply, BaseException):
                    raise owner.reply
                return owner.reply
        self.broker = Broker()
        self.reply = subprocess.CompletedProcess([], 0, b'CLEANUP_CLOSED\n', b'')
        self.gone = {'complete_proc_scan': True, 'assigned_uid_process_count': 0}
        self.patches = {
            'eligible': lambda cfg: True,
            'history': lambda *a: [],
            'predecessor_before_round': lambda *a: {'terminals': [{'seq': 2}, {'seq': 5}], 'latest_completed_iteration': 2},
            'read': lambda *a: 'current display',
            'resolve_package': lambda *a: self.identity['package'],
            'apk': lambda *a, **kw: dict(self.identity),
            'assigned_main': lambda *a: dict(self.app),
            'guest_record': lambda *a: {'init_pid': 51, 'init_start_ticks': 80},
            'producer': lambda *a: {'init_pid': 51, 'init_start_ticks': 80},
            'worker_drain': lambda *a: {'worker_children': 0},
            'no_reader': lambda *a: {'managed_ui_reader_processes': 0},
            'absence': lambda *a: self.gone,
        }
        for name, value in self.patches.items():
            handle = patch.object(self.module, name, side_effect=value)
            handle.start(); self.addCleanup(handle.stop)
        self.factory = lambda folder: self.module.AssignedClaims(folder, owner_uid=os.getuid())
        self.current_checks = 0
        def current(*a):
            self.current_checks += 1
        self.current = current

    def run_stage(self):
        return self.module._failed_round_cleanup_stage(self.h, self.broker, self.folder, 1, self.config, 3,
                                                       current_check=self.current, claims_factory=self.factory)

    def test_completed_failures_close_only_assigned_package(self):
        result = self.run_stage()
        self.assertEqual(result['status'], 'assigned_closed'); self.assertEqual(len(self.calls), 1)
        self.assertTrue(result['command_acknowledged']); self.assertFalse(result['ui_input_sent'])
        self.assertFalse(result['app_data_cleared']); self.assertGreaterEqual(self.current_checks, 4)
        self.assertIn(self.identity['package'], self.calls[0])
        self.assertEqual(self.calls[0][-1], 'Window{abc u0 org.example.assigned/org.example.MainActivity}')

    def test_unknown_dispatch_is_spent_across_run_and_window_changes(self):
        self.reply = TimeoutError('synthetic transport uncertainty')
        first = self.run_stage(); self.assertEqual(first['status'], 'unconfirmed')
        self.config['run_id'] = 'e' * 32; self.focus = ('def', *self.focus[1:])
        self.assertEqual(self.run_stage()['status'], 'already_consumed')
        self.assertEqual(len(self.calls), 1); self.module.absence.assert_not_called()

    def test_prior_assigned_anr_claim_prevents_second_lifetime_close(self):
        self.run_stage(); self.assertEqual(self.run_stage()['status'], 'already_consumed')
        self.assertEqual(len(self.calls), 1)

    def test_new_process_lifetime_can_recover(self):
        self.run_stage(); self.app['pid'] += 1; self.app['start_ticks'] += 100
        self.assertEqual(self.run_stage()['status'], 'assigned_closed'); self.assertEqual(len(self.calls), 2)

    def test_focus_change_between_proofs_sends_nothing(self):
        values = iter([dict(self.app), dict(self.app, start_ticks=20000)])
        self.module.assigned_main.side_effect = lambda *a: next(values)
        self.assertEqual(self.run_stage()['status'], 'blocked'); self.assertEqual(self.calls, [])
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_license_window_declines_without_action(self):
        self.module.read.side_effect = lambda *a: 'com.pairip.licensecheck.LicenseActivity'
        self.assertEqual(self.run_stage()['status'], 'not_applicable'); self.assertEqual(self.calls, [])

    def test_foreign_window_declines_without_action(self):
        self.focus = ('abc', '0', 'org.example.other', 'Main')
        self.assertEqual(self.run_stage()['status'], 'not_applicable'); self.assertEqual(self.calls, [])

    def test_missing_main_process_allows_original_scenario(self):
        self.module.assigned_main.side_effect = RuntimeError('assigned_cleanup_main_unproved')
        self.assertEqual(self.run_stage()['status'], 'not_applicable'); self.assertEqual(self.calls, [])

    def test_no_failed_predecessors_declines(self):
        self.module.predecessor_before_round.side_effect = ValueError('not_failed')
        self.assertEqual(self.run_stage()['status'], 'not_applicable'); self.assertEqual(self.calls, [])

    def test_existing_reader_and_worker_children_refuse(self):
        self.broker._ui_reader = object()
        self.assertEqual(self.run_stage()['status'], 'blocked'); self.assertEqual(self.calls, [])
        self.broker._ui_reader = None; self.module.worker_drain.side_effect = lambda *a: {'worker_children': 1}
        self.assertEqual(self.run_stage()['status'], 'blocked'); self.assertEqual(self.calls, [])

    def test_identity_change_propagates(self):
        self.current = lambda *a: (_ for _ in ()).throw(self.h.RuntimeIdentityError('changed'))
        with self.assertRaises(self.h.RuntimeIdentityError):
            self.run_stage()
        self.assertEqual(self.calls, [])

    def test_ack_requires_all_assigned_uid_processes_absent(self):
        self.module.absence.side_effect = RuntimeError('stale_close_app_uid_process_present')
        result = self.run_stage()
        self.assertEqual(result['status'], 'unconfirmed'); self.assertTrue(result['command_acknowledged'])
        self.assertEqual(self.run_stage()['status'], 'already_consumed'); self.assertEqual(len(self.calls), 1)

    def test_boolean_exit_and_unrecognized_output_are_not_success(self):
        self.reply = subprocess.CompletedProcess([], False, b'CLEANUP_CLOSED\n', b'')
        self.assertEqual(self.run_stage()['status'], 'unconfirmed'); self.module.absence.assert_not_called()

    def test_wrapper_preserves_previous_stage_outcome(self):
        with patch.object(self.module, '_failed_round_previous_pre_round', return_value={'status': 'close_sent'}), \
             patch.object(self.module, '_failed_round_cleanup_stage') as stage:
            result = self.module.pre_round(self.h, self.broker, self.folder, 1, self.config, 3, None)
            self.assertEqual(result['status'], 'close_sent'); stage.assert_not_called()

    def test_wrapper_shares_original_thirty_second_ceiling(self):
        with patch.object(self.module, '_failed_round_previous_pre_round', return_value={'status': 'not_applicable'}), \
             patch.object(self.module, '_failed_round_cleanup_stage', return_value={'status': 'not_applicable'}) as stage:
            self.module.pre_round(self.h, self.broker, self.folder, 1, self.config, 3, None, clock=lambda: 100)
            self.assertEqual(stage.call_args.kwargs['recovery_end'], 130)

    def test_shell_and_wrapper_are_fixed_before_claim(self):
        module = self.module.cleanup_command_module(); self.assertEqual(builder.sha(module.SCRIPT), command.SCRIPT_SHA)
        self.assertEqual(builder.sha(module.WRAPPER), command.WRAPPER_SHA)
        self.assertEqual(module.SCRIPT.count('am force-stop --user 0 "$1"'), 1)
        self.assertNotIn('pm clear', module.SCRIPT); self.assertNotIn('rm -', module.SCRIPT)


class ActualProcessReadBoundary(unittest.TestCase):
    def test_real_assigned_process_command_has_no_python_nul_and_parses_reply(self):
        module = helper()
        fields = ['S'] + ['0'] * 18 + ['10001'] + ['0'] * 5
        output = ('321\norg.example.assigned\n10017 10017 10017 10017\n321 (synthetic) '
                  + ' '.join(fields) + '\n').encode()
        class Broker:
            def native_display_exec(self, manager, args, **kw):
                # The OS validates exactly these argument bytes. The harmless
                # true utility does not execute the supplied Android script.
                subprocess.run(['/usr/bin/true', *args], check=True, capture_output=True)
                return subprocess.CompletedProcess(args, 0, output, b'')
        result = module.assigned_main(Broker(), None, __import__('time').monotonic() + 10,
                                      {'package': 'org.example.assigned', 'uid': 10017})
        self.assertEqual(result, {'pid': 321, 'start_ticks': 10001, 'uid': 10017, 'cmdline_package_match': True})


if __name__ == '__main__':
    unittest.main()
