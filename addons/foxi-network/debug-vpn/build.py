"""Build the debug QA loop from a pinned, private Fleet export without publishing that export."""
import argparse
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = "f04927b7accf7b98b0125ad5325a87a66079d2078f5ef28043fbd74896952cbd"


def once(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError("Unexpected shared script structure")
    return text.replace(anchor, replacement)


def splice(text):
    """Keep the original prompt handlers, retry policy and outer deadline."""
    routes = (HERE.parent / "health/routes.py").read_text(encoding="utf-8")
    check = (HERE / "connection.py").read_text(encoding="utf-8")
    text = once(text, "class Cycle:\n", routes + "\n\n" + check + "\n\nclass Cycle:\n")
    text = once(text, "        cycle.package = package\n",
                "        cycle.package = package\n"
                "        cycle.debug_vpn_check = DebugVpnCheck(cycle)\n")
    text = once(text, "        if isinstance(error, RegenerationBlocked):",
                "        if isinstance(error, (RegenerationBlocked, DebugBuildRequired)):")
    text = once(text, "        except (AttemptExpired, PlayLicenseRequired):",
                "        except (AttemptExpired, PlayLicenseRequired, DebugBuildRequired):")
    start = text.index("    def await_connected_ready(self):")
    end = text.index("    def confirm_no_vpn(self):", start)
    old = text[start:end]
    before_render = old[old.index("        guard()\n        render ="):old.index("        self.log(", old.index("        render ="))]
    handlers = old[old.index("                self.last_ad_window = window"):old.index("                    if self.check_dwell_return(window, deadline):")]
    handlers = once(handlers, "\n                    quiet_since = None\n",
                    "\n                    self.debug_vpn_check.previous = None\n")
    handlers = once(handlers, "\n                        quiet_since = None\n", "\n")
    new = '''    def await_connected_ready(self):
        """Check Android independently of hierarchy availability, within the original deadline."""
        deadline = self._attempt_deadline

        def guard():
            if time.monotonic() >= deadline:
                expire_attempt(None, None)

''' + before_render + '''        check = self.debug_vpn_check
        self.log("Waiting for the assigned debug VPN on Android")
        while True:
            guard()
            if check.poll(deadline):
                return True
            if check.previous is not None:
                # The second observation must cover the same network without intervening input.
                time.sleep(max(0, min(check.next_read, deadline) - time.monotonic()))
                continue
            window = self.observe_idle()
            guard()
            if window is not None:
''' + handlers + '''                    self.check_dwell_return(window, deadline)
                    guard()
            time.sleep(max(0, min(POLL_SECONDS, deadline - time.monotonic())))

'''
    result = text[:start] + new + text[end:]
    compile(result, "<debug-vpn>", "exec")
    return result


def build(raw):
    if hashlib.sha256(raw).hexdigest() != BASE:
        raise ValueError("Expected the original shared revision 76")
    return splice(raw.decode("utf-8")).encode("utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rendered = build(args.original.read_bytes())
    with args.output.open("xb") as out:
        out.write(rendered)
    print(hashlib.sha256(rendered).hexdigest())
