"""Reproduce the optional Pixel 6 Pro A15 controller overlay in a new directory.

The only external input is the Stop-aware controller source after the official
upstream adaptation. No enrollment, remote calls, installation or service I/O.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SYSTEM = HERE / 'system-anr-close'
ORPHAN = HERE / 'orphan-permission-task'
FAILED = HERE / 'failed-round-close'


def load(path):
    spec = importlib.util.spec_from_file_location('upstream_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


compat = load(HERE / 'compatibility.py')
failed = load(FAILED / 'build_package.py')
release = json.loads((FAILED / 'release.json').read_bytes())
API = release['controller_after']['device_scripts.py']
PINS = compat.UPSTREAM_WORKER_APIS[API]
# repr() order is part of the controller's frozen INSTALL literal.
NATIVE = {name: release['native_after'][name] for name in failed.OLD_PINS}


def sources():
    """Emit the complete controller helper set, including earlier host stages."""
    assigned = (HERE.parent / 'assigned-vpn' / 'assigned_vpn.py').read_bytes()
    require(digest(assigned) == release['scenario_sha256'] == compat.ASSIGNED_PERMISSION_WORKFLOW,
            'Assigned scenario changed')
    require(release['sdk_sha256'] == PINS['script_runtime.py']
            and release['app_data_clear'] is False and release['android_restart'] is False,
            'Unexpected SDK or recovery policy')
    updated, boot, size = failed.helpers()
    require(size == release['native_helper_suffix_bytes'], 'Unexpected recovery stage size')
    dist = failed.distribution((ORPHAN / 'distribution.py').read_text(), NATIVE, release['package_sha256'])
    files = {
        'worker_distribution.py': dist.encode(),
        'worker_input.py': (HERE / 'worker_input.py').read_bytes(),
        'waiting_input.py': (HERE / 'waiting_input.py').read_bytes(),
        'system_worker_input.py': (SYSTEM / 'system_worker_input.py').read_bytes(),
        'system_anr_close.py': (SYSTEM / 'system_anr_close.py').read_bytes(),
        'system_contract.py': (SYSTEM / 'system_contract.py').read_bytes(),
        'orphan_worker_input.py': (ORPHAN / 'orphan_worker_input.py').read_bytes(),
        'orphan_system_contract.py': (SYSTEM / 'system_contract.py').read_bytes(),
        'orphan_system_anr_close.py': (ORPHAN / 'system_anr_close.py').read_bytes(),
        'failed_round_worker_input.py': boot.encode(),
        'failed_round_system_anr_close.py': updated.encode(),
    }
    require(files.keys() == compat.FAILED_ROUND_BRIDGE_DEPENDENCIES.keys()
            - compat.ASSIGNED_BRIDGE_DEPENDENCIES.keys(), 'Incomplete helper set')
    for name, raw in files.items():
        require(digest(raw) == PINS[name], 'Unexpected recovery helper ' + name)
        compile(raw, name, 'exec')
    return files


def build(controller):
    require(digest(controller) == compat.STOP_INTENT_API, 'Unsupported upstream controller')
    first = load(HERE / 'worker_controller_patch.py').patch(controller.decode())
    second = load(SYSTEM / 'controller_patch.py').patch(first)
    orphan = load(ORPHAN / 'controller_patch.py')
    orphan.F88 = SYSTEM
    pins = {k: failed.OLD_PINS[k] for k in orphan.F88_PINS}
    third = orphan.controller(second, pins)
    final = failed.controller(third, NATIVE, release['package_sha256'], release['native_helper_suffix_bytes'])
    require(digest(final.encode()) == API, 'Unexpected final controller')
    compile(final, 'device_scripts.py', 'exec')
    return {**sources(), 'device_scripts.py': final.encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller-source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    files = build(args.controller_source.read_bytes())
    # Do not publish into an existing directory or include any registry.
    args.output.mkdir(mode=0o700)
    for name, raw in files.items():
        with (args.output / name).open('xb') as stream:
            stream.write(raw)
    with (args.output / 'SHA256SUMS').open('x') as stream:
        for name in sorted(files):
            print(digest(files[name]), name, sep='  ', file=stream)


if __name__ == '__main__':
    main()
