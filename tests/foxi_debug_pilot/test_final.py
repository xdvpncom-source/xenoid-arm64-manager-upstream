"""A validated Android interface alone cannot finish an app connection attempt."""
import unittest
from unittest.mock import patch

from .test_debug import ConnectionDevice, e


class FinalConnection(unittest.TestCase):
    def run_attempt(self, dev, *, succeeds=False):
        with patch.dict(e, time=dev.clock):
            cycle = e["Cycle"](dev)
            if succeeds:
                cycle.run(42)
                self.assertEqual(dev.actions, ["open", "connect", "close"])
                self.assertEqual(dev.logs[-1], "QA cycle completed successfully")
            else:
                with self.assertRaises(e["AttemptExpired"]):
                    cycle.run(42)
                self.assertEqual(dev.actions, ["open", "connect"])
                self.assertNotIn("QA cycle completed successfully", dev.logs)

    def test_wait_for_current_attempt(self):
        dev = ConnectionDevice()
        dev.marker_delay_ms = 16000
        dev.status_field = "text"
        dev.button_field = "content_desc"
        dev.status = "Foxi VPN\nConnected\n—"
        self.run_attempt(dev, succeeds=True)
        self.assertGreaterEqual(dev.reads[-1], dev.tapped_ms + dev.marker_delay_ms)

    def test_old_marker_in_same_process(self):
        dev = ConnectionDevice()
        dev.marker_delay_ms = -1
        self.run_attempt(dev)
        self.assertTrue(dev.reads)

    def test_different_process(self):
        dev = ConnectionDevice()
        dev.marker_pid = "12345"
        self.run_attempt(dev)
        self.assertTrue(dev.reads)

    def test_no_final_confirmation(self):
        for marker in ("", "[KeyAd] provisional node=fake kind=fake",
                       "[KeyAd] general verifying node=fake kind=fake",
                       "[KeyAd] general verifiedLater node=fake kind=fake"):
            with self.subTest(marker=marker):
                dev = ConnectionDevice()
                dev.marker_message = marker
                self.run_attempt(dev)
                self.assertTrue(dev.reads)

    def test_pending_or_disconnected_even_with_validated_route(self):
        for status in ("", "Connecting", "Disconnected", "Not connected",
                       "Foxi VPN\nDisconnected\n—", "Connected\nTemporary VPN",
                       "Connected\nDisconnecting", "Connected\nDisconnected"):
            with self.subTest(status=status):
                dev = ConnectionDevice()
                dev.status = status
                self.run_attempt(dev)

    def test_missing_disconnect_control(self):
        for button in ("Connect", "", "Connecting"):
            with self.subTest(button=button):
                dev = ConnectionDevice()
                dev.button = button
                self.run_attempt(dev)

    def test_status_and_button_must_belong_to_same_active_window(self):
        for field in ("status_changes", "button_changes"):
            for change in (dict(window_id=77), dict(package="other"), dict(window_active=False)):
                with self.subTest(field=field, change=change):
                    dev = ConnectionDevice()
                    setattr(dev, field, change)
                    self.run_attempt(dev)

    def test_new_app_marker_cannot_replace_route_validation(self):
        dev = ConnectionDevice()
        dev.dump = dev.dump.replace("&VALIDATED", "")
        self.run_attempt(dev)

    def test_route_lost_while_waiting_for_app(self):
        class RouteLost(ConnectionDevice):
            marker_delay_ms = 20000

            def sleep(self, seconds):
                super().sleep(seconds)
                if self.now >= 12:
                    self.dump = self.dump.replace("&VALIDATED", "")

        self.run_attempt(RouteLost())

    def test_existing_connection_does_not_count_as_a_new_attempt(self):
        dev = ConnectionDevice()
        dev.tapped_ms = dev.start_ms - 3000
        with patch.dict(e, time=dev.clock):
            cycle = e["Cycle"](dev)
            with self.assertRaises(e["AttemptExpired"]):
                cycle.run(42)
        self.assertEqual(dev.actions, ["open"])
        self.assertNotIn("QA cycle completed successfully", dev.logs)

    def test_change_during_final_read_keeps_app_open(self):
        class ChangeOnRead(ConnectionDevice):
            def adb(self, args, timeout):
                result = super().adb(args, timeout)
                if args[:2] == ["shell", "logcat"]:
                    if self.change == "pid":
                        self.pid = "7777"
                    else:
                        self.dump = self.dump.replace("&VALIDATED", "")
                return result

        for change in ("pid", "route"):
            with self.subTest(change=change):
                dev = ChangeOnRead()
                dev.change = change
                self.run_attempt(dev)
                self.assertTrue(dev.reads)

    def test_no_retry_with_a_still_active_android_vpn(self):
        dev = ConnectionDevice()
        dev.status = "Disconnected"
        dev.button = "Connect"
        with patch.dict(e, time=dev.clock):
            with self.assertRaises(e["AttemptExpired"]):
                e["Cycle"](dev).run(120)
        self.assertEqual(dev.actions, ["open", "connect"])

    def test_retries_bounded_when_both_android_and_foxi_are_disconnected(self):
        dev = ConnectionDevice()
        dev.dump = dev.dump.replace("VPN CONNECTED", "WIFI CONNECTED").replace(
            "Transports: VPN", "Transports: WIFI")
        dev.status = "Disconnected"
        dev.button = "Connect"
        with patch.dict(e, time=dev.clock):
            with self.assertRaisesRegex(RuntimeError, "confirmed disconnection"):
                e["Cycle"](dev).run(300)
        self.assertEqual(dev.actions, ["open", "connect", "connect", "connect"])
        self.assertGreaterEqual(dev.now, 2 * e["RETRY_QUIET"])
