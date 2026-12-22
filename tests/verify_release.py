"""Verify active official pins; --legacy separately verifies the frozen release."""
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
BASE = 'redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee'
TAG = 'redroid/redroid:15.0.0_64only-latest'


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def verify_current():
    required = ('install.sh', 'install-controller.sh', 'install-toolchain.sh',
                'xenoid-fleet', 'scripts/upstream-run.py', 'scripts/package-upstream-build.py',
                'control/upstream_lifecycle.py', 'control/android_webview.py', 'control/install_upstream_panel.py',
                'control/upstream_panel.py', 'control/upstream_worker.py')
    for name in required:
        path = ROOT/name
        require(path.is_file() and not path.is_symlink(), 'Missing current release file: '+name)
    source = (ROOT/'install.sh').read_text()
    for name, value in {'revision': COMMIT, 'repository': 'https://github.com/Umiade/xenoid.git',
                        'base_image': BASE, 'base_tag': TAG}.items():
        matches = re.findall(r'^readonly '+name+r'=(\S+)$', source, re.M)
        require(matches == [value], 'Current installer pin differs: '+name)
    runner = runpy.run_path(str(ROOT/'scripts/upstream-run.py'))
    lifecycle = runpy.run_path(str(ROOT/'control/upstream_lifecycle.py'))
    package = runpy.run_path(str(ROOT/'scripts/package-upstream-build.py'))
    require(runner['COMMIT'] == lifecycle['COMMIT'] == package['COMMIT'] == COMMIT,
            'Current runtime/adapter/archive source pins diverge')
    require(runner['BASE_IMAGE'] == lifecycle['BASE_IMAGE'] == BASE
            and runner['BASE_TAG'] == lifecycle['IMAGE_TAG'] == TAG,
            'Current runtime/adapter image pins diverge')
    descriptor = runner['official_descriptor']()
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary)/'official-upstream.json'
        path.write_text(json.dumps(descriptor))
        path.chmod(0o600)
        require(lifecycle['load_descriptor'](path) == descriptor,
                'Current installer descriptor is rejected by the lifecycle adapter')
    toolchain = (ROOT/'install-toolchain.sh').read_text()
    for name, value in {'sdk_ndk': '27.2.12479018', 'gradle_version': '8.7',
                        'gradle_sha': '544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d'}.items():
        require(re.findall(r'^readonly '+name+r'=(\S+)$', toolchain, re.M) == [value],
                'Current build-tool pin differs: '+name)
    require('control/install_upstream_panel.py' in (ROOT/'install-controller.sh').read_text(),
            'Current controller entry does not dispatch the current panel installer')
    print('Current official source, image, descriptor and build-tool pins match '+COMMIT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legacy', action='store_true',
                        help='Run the exact historical verifier on its immutable fixture tree')
    args = parser.parse_args()
    if args.legacy:
        from legacy_entrypoints import COMMIT as legacy_commit, legacy_root
        checker = legacy_root()/'tests/verify_release.py'
        print('Checking historical release integrity at '+legacy_commit, flush=True)
        return subprocess.run([sys.executable, '-IB', str(checker)], check=False).returncode
    verify_current()
    return 0


if __name__ == '__main__':
    sys.exit(main())
