"""Known optional Android property absence is distinct from a failed read."""
import copy
import unittest
from unittest.mock import Mock

import host


class AssignedObservation(unittest.TestCase):
    def setUp(self):
        self.owned = {'Id': 'c' * 64, 'State': {'Pid': 12, 'Running': True}}
        self.manager = Mock()
        self.manager._owned_container_record.return_value = (self.owned, None)
        self.identity = Mock()
        self.identity.READ_IDENTITY = 'read fixture properties'
        self.identity.process_binding.return_value = {'pid': 12, 'start_ticks': 34}
        self.identity.read_location.return_value = {'profile': {'sim': {'imsi': 'i', 'iccid': 'c', 'msisdn': 'm'}}}
        self.lines = ['android', '', 'imei', 'sv', 'boot', 'aa:bb:cc:dd:ee:ff', '',
                      'device', 'fsid', 'drm', 'model', 'device-code', 'build-fingerprint']

    def observe(self, lines=None, ok=True):
        self.manager.docker_exec.return_value = {'ok': ok, 'stdout': '\n'.join(self.lines if lines is None else lines) + '\n'}
        return host.observe_assigned_reader(self.identity, self.manager)

    def test_only_known_optional_serial_and_hostname_can_be_empty(self):
        values, build, presence = self.observe()
        self.assertEqual(presence, {'serial': False, 'hostname': False})
        self.assertEqual((values['serial'], values['hostname']), ('', ''))
        self.assertEqual(values['bluetooth_address'], 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(build, dict(model='model', device='device-code', fingerprint='build-fingerprint'))
        self.identity.read_location.assert_called_once_with(self.manager)
        self.manager.docker_exec.assert_called_once_with(
            ['sh', '-c', 'set -e\nread fixture properties'], timeout=30)

    def test_present_optional_values_remain_real_values(self):
        self.lines[1], self.lines[6] = 'serial-value', 'host-value'
        values, _, presence = self.observe()
        self.assertEqual(presence, {'serial': True, 'hostname': True})
        self.assertEqual((values['serial'], values['hostname']), ('serial-value', 'host-value'))

    def test_every_other_missing_field_and_wrong_line_count_is_rejected(self):
        for index in set(range(13)) - {1, 6}:
            lines = list(self.lines)
            lines[index] = ''
            with self.subTest(index=index), self.assertRaisesRegex(host.Blocked, 'identity_readback_incomplete'):
                self.observe(lines)
        for lines in (self.lines[:-1], self.lines + ['extra']):
            with self.assertRaisesRegex(host.Blocked, 'identity_readback_incomplete'):
                self.observe(lines)

    def test_failed_command_cannot_be_classified_as_known_absence(self):
        with self.assertRaisesRegex(host.Blocked, 'identity_readback_failed'):
            self.observe(ok=False)
        self.identity.read_location.assert_not_called()

    def test_runtime_pid_or_start_identity_change_is_rejected(self):
        other = copy.deepcopy(self.owned)
        other['State']['Pid'] += 1
        self.manager._owned_container_record.side_effect = [(self.owned, None), (other, None)]
        with self.assertRaisesRegex(host.Blocked, 'identity_runtime_changed'):
            self.observe()
        self.manager._owned_container_record.side_effect = None
        self.identity.process_binding.side_effect = [{'pid': 12, 'start_ticks': 34}, {'pid': 12, 'start_ticks': 35}]
        with self.assertRaisesRegex(host.Blocked, 'identity_process_binding_changed'):
            self.observe()

    def test_native_location_or_radio_failure_is_preserved(self):
        self.identity.read_location.side_effect = RuntimeError('identity_radio_readback_changed')
        with self.assertRaisesRegex(RuntimeError, 'identity_radio_readback_changed'):
            self.observe()


if __name__ == '__main__':
    unittest.main()
