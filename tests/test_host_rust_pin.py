"""Exercise the actual private Rust selector without fetching or installing a compiler."""
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'install-toolchain.sh').read_text()
FUNCTION = SCRIPT[SCRIPT.index('install_pinned_rust() {'):SCRIPT.index('install_rust() {')]
PINS = SCRIPT[SCRIPT.index('readonly rust_channel='):SCRIPT.index('readonly cargo_ndk_release=')]


class PrivateRustSelector(unittest.TestCase):
    def invoke(self, *, reuse=0, version='rustc 1.100.1 (20ddd0171 2026-11-25)', target='aarch64-linux-android', occupied=False):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name) / 'rustup'
            alias = home / 'toolchains/stable-aarch64-unknown-linux-gnu'
            if occupied:
                alias.mkdir(parents=True)
            test = "set -eu -o pipefail\n" + PINS + FUNCTION.replace(
                '/root/.cache/rust-build/round2/rustup', '"$test_home/rustup"') + r"""
test_home=$1
rustup_root=$test_home/rustup
reuse_rust=$2
reported_version=$3
installed_target=$4
rustup_bin=fake_rustup
die() { echo "$1" >&2; exit 1; }
fake_rustup() {
  case "$*" in
    "toolchain install stable-2026-11-27 --profile minimal --no-self-update --target aarch64-linux-android")
       mkdir -p "$rustup_root/toolchains/$3-aarch64-unknown-linux-gnu" ;;
    "run stable-2026-11-27 rustc --version"|"run stable rustc --version")
       test -d "$rustup_root/toolchains/$2-aarch64-unknown-linux-gnu"
       echo "$reported_version" ;;
    "target list --toolchain stable-2026-11-27 --installed") echo "$installed_target" ;;
    *) exit 88 ;;
  esac
}
# macOS has BSD ln. The Linux installer uses GNU -T for the no-replace check.
if [[ $(uname) == Darwin ]]; then
  ln() { [[ $1 == -sT && $2 == -- && ! -e $4 ]] && command ln -s "$3" "$4"; }
fi
install_pinned_rust
"""
            result = subprocess.run(['bash','-c',test,'test',name,str(reuse),version,target],
                                    capture_output=True, text=True)
            if occupied:
                self.assertTrue(alias.is_dir())
            linked = alias.is_symlink() and alias.resolve().name == 'stable-2026-11-27-aarch64-unknown-linux-gnu'
            return result.returncode, linked

    def test_exact_stable_and_android(self):
        self.assertEqual(self.invoke(), (0, True))

    def test_reject_foreign_homes_and_incomplete_distributions(self):
        for args in ({'reuse': 1}, {'version':'rustc 1.101.0'}, {'target':'aarch64-unknown-linux-gnu'},
                     {'occupied': True}):
            with self.subTest(**args):
                self.assertEqual(self.invoke(**args), (1, False))

    def test_panel_flag_is_not_inherited_by_an_external_archive(self):
        installer = (ROOT / 'install.sh').read_text()
        self.assertIn('if (( panel_prebuilt )); then import_options+=(--panel-prebuilt); fi', installer)
        self.assertIn('--upstream "$upstream" "${import_options[@]}"', installer)
        self.assertIn('if (( ! panel_prebuilt || rc != 3 )); then exit "$rc"; fi', installer)


if __name__ == '__main__':
    unittest.main()
