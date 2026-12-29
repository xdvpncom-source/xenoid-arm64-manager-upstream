"""Build a local source-only successor; no connection, install or run actions."""
import argparse
import ast
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'orphan-permission-task'
OLD_PACKAGE = 'c40dedbaeac03c3d272c38f06d2ca061b9f64c23ecd761108db7b147ca84c262'
OLD_PINS = {'script_host.py': '2c144dc081e4e2c07caf3d175fd5274211d7e6bc6a6a42e6d930d43202b6dcca',
            'system_anr_close.py': '1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d',
            'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4',
            'worker_input.py': 'f2c3c6a1385ee75a7f6246c19b3389eea87b8343ce1d9d362861d8d8de690e00',
            'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
BEFORE = {'device_scripts.py': '90d050b74c5e1403f2d7c98d407986b56a911a565ce2e9dc27036a698fe0565f',
          'worker_distribution.py': 'd410e69f27ca5981b775c86b362069308c21260e601a722a740ca5f94af6595f',
          'compatibility.py': 'c86b81949faceee3e5e75dc81f1d3ff13dc414d37004d0aae454e5b1a579a4db',
          'host.py': '55c16a1d0b4d2ba21254c78926ef35ce84c43de07a4d48077f59ce77ece03a70'}
REGISTRY = '.failed-round-close-config.json'
ALIASES = {'system_anr_close.py': 'failed_round_system_anr_close.py',
           'worker_input.py': 'failed_round_worker_input.py'}
INTERIM_PACKAGE = '44a2abc37d3fd0d30d269abcc55def74c30c5468cfd7b192459ce8355d78bccb'
INTERIM_PINS = {**OLD_PINS,
                'script_host.py': '453df52695aacdc8a44ce6125c63e4efa3c63ac5f14a045c95fde04f41097f15',
                'system_anr_close.py': 'a93d9afd54fe357aa14eddb405e07d525f2e15f3a9c28b5f55b2ea56fe3f204d',
                'worker_input.py': 'd77f2b61346cf09b68b6ad66337943fede955bedc1a8ea9e4b405fc47f637580'}
INTERIM_BEFORE = {'device_scripts.py': '4943e0f6840080f407ba88d23f1ae412cecde0e54aa2267092a9440860eeb4cb',
                  'worker_distribution.py': 'a9224e67e88f364b825a1f0dc65fc94dc4b2c1e6399b1b3f18594dc9cbeefdef',
                  'compatibility.py': '95e3ab3b2eef5ff42e17a424fe5375cc67192a21d4eabed07193c5cc08a8dabd',
                  'host.py': '73aab06a8516780bbee4f53d8a5f65ced7cbb431d14dc0994762980837707ba5'}


def sha(value):
    return hashlib.sha256(value if type(value) is bytes else value.encode()).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def constant(source, name):
    nodes = [n for n in ast.parse(source).body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    need(len(nodes) == 1, 'source_constant_ambiguous')
    return nodes[0], ast.literal_eval(nodes[0].value)


def replace_constant(source, name, value):
    node, _ = constant(source, name)
    lines = source.splitlines(True)
    first, last = sum(map(len, lines[:node.lineno - 1])), sum(map(len, lines[:node.end_lineno]))
    return source[:first] + name + ' = ' + repr(value) + '\n' + source[last:]


def helpers():
    """Build the two aliases without requiring a copy of the native worker."""
    helper = (PRIOR / 'system_anr_close.py').read_text()
    boot = (PRIOR / 'orphan_worker_input.py').read_text()
    need(sha(helper) == OLD_PINS['system_anr_close.py'] and sha(boot) == OLD_PINS['worker_input.py'],
         'native_dependency_changed')
    command = (HERE / 'command.py').read_bytes()
    suffix = (HERE / 'stage.py.txt').read_text().replace('@COMMAND_SOURCE@', repr(command)).replace('@COMMAND_SHA@', repr(sha(command)))
    need('@COMMAND_' not in suffix, 'stage_unexpanded')
    updated = helper + suffix
    new_boot = boot.replace(OLD_PINS['system_anr_close.py'], sha(updated))
    need(new_boot != boot and new_boot.replace(sha(updated), OLD_PINS['system_anr_close.py']) == boot,
         'boot_inverse_changed')
    _, old_loader = constant(boot, 'GENERIC_LOADER')
    _, new_loader = constant(new_boot, 'GENERIC_LOADER')
    need(new_loader.replace(sha(updated), OLD_PINS['system_anr_close.py']) == old_loader
         and replace_constant(new_boot, 'GENERIC_LOADER', old_loader) == boot, 'boot_unrelated_delta')
    return updated, new_boot, len(suffix.encode())


def native(worker):
    need(sha(worker) == OLD_PINS['script_host.py'], 'worker_preimage_changed')
    updated, new_boot, suffix_bytes = helpers()
    new_worker = worker.replace(OLD_PINS['system_anr_close.py'], sha(updated)).replace(OLD_PINS['worker_input.py'], sha(new_boot))
    need(new_worker.replace(sha(updated), OLD_PINS['system_anr_close.py']).replace(sha(new_boot), OLD_PINS['worker_input.py']) == worker,
         'worker_inverse_changed')
    files = {'script_host.py': new_worker, 'system_anr_close.py': updated, 'worker_input.py': new_boot}
    pins = dict(OLD_PINS, **{n: sha(v) for n, v in files.items()})
    for name, value in files.items():
        compile(value, '<failed-round-' + name + '>', 'exec')
    return files, pins, suffix_bytes


def distribution(source, pins, package):
    need(sha(source) == BEFORE['worker_distribution.py'], 'distribution_preimage_changed')
    addition = '''

# Optional error-only successor; all prior selectors and aliases remain intact.
FAILED_ROUND_PACKAGE = @PACKAGE@
FAILED_ROUND_PINS = @PINS@
FAILED_ROUND_OLD_PINS = @OLD_PINS@
FAILED_ROUND_REGISTRY = @REGISTRY@
_FAILED_ROUND_PREVIOUS_ADAPT = adapt

def adapt(files, host_id):
    result = _FAILED_ROUND_PREVIOUS_ADAPT(files, host_id)
    root = Path(__file__).parent
    if not os.path.lexists(root / FAILED_ROUND_REGISTRY):
        return result
    value = json.loads(read(root / FAILED_ROUND_REGISTRY))
    need(type(value) is dict and set(value) == {'schema','package_sha256','hosts'}
         and value['schema'] == 'dev.xenoid.failed-round-close-distribution/v1'
         and value['package_sha256'] == FAILED_ROUND_PACKAGE
         and type(value['hosts']) is list and len(value['hosts']) <= 4096
         and all(type(v) is int and v > 0 for v in value['hosts'])
         and len(value['hosts']) == len(set(value['hosts'])), 'failed_round_registry_changed')
    prior = json.loads(read(root / ORPHAN_REGISTRY))
    need(prior.get('schema') == 'dev.xenoid.orphan-permission-distribution/v1'
         and prior.get('package_sha256') == ORPHAN_PACKAGE
         and set(value['hosts']) <= set(prior['hosts']), 'failed_round_prior_enrollment_changed')
    if host_id not in value['hosts']:
        return result
    need(all(type(result.get(n)) is str and hashlib.sha256(result[n].encode()).hexdigest() == pin
             for n, pin in FAILED_ROUND_OLD_PINS.items()), 'failed_round_native_preimage_changed')
    output = dict(result)
    for name, alias in @ALIASES@.items():
        raw = read(root / alias)
        need(hashlib.sha256(raw).hexdigest() == FAILED_ROUND_PINS[name], 'failed_round_alias_changed')
        output[name] = raw.decode()
    output['script_host.py'] = result['script_host.py'].replace(FAILED_ROUND_OLD_PINS['system_anr_close.py'], FAILED_ROUND_PINS['system_anr_close.py']).replace(FAILED_ROUND_OLD_PINS['worker_input.py'], FAILED_ROUND_PINS['worker_input.py'])
    need(all(hashlib.sha256(output[n].encode()).hexdigest() == pin for n, pin in FAILED_ROUND_PINS.items()),
         'failed_round_complete_bundle_changed')
    return output
'''
    for key, value in {'PACKAGE': package, 'PINS': pins, 'OLD_PINS': OLD_PINS, 'REGISTRY': REGISTRY, 'ALIASES': ALIASES}.items():
        addition = addition.replace('@' + key + '@', repr(value))
    return source + addition


def controller(source, pins, package, suffix_bytes):
    need(sha(source) == BEFORE['device_scripts.py'], 'controller_preimage_changed')
    _, body = constant(source, 'INSTALL')
    command = (HERE / 'command.py').read_bytes()
    interim_suffix = (HERE / 'interim_stage.py.txt').read_text().replace('@COMMAND_SOURCE@', repr(command)).replace('@COMMAND_SHA@', repr(sha(command)))
    need(sha((PRIOR / 'system_anr_close.py').read_text() + interim_suffix) == INTERIM_PINS['system_anr_close.py'],
         'interim_helper_changed')
    interim = (HERE / 'interim_install.py.txt').read_text()
    need(sha(interim) == 'ec227851fd50312ec3f1750b6823bb333decd8f33c9bd85309fb8fb5feccde1f', 'interim_installer_changed')
    for key, value in {'PINS': INTERIM_PINS, 'OLD_PINS': OLD_PINS, 'PACKAGE': INTERIM_PACKAGE,
                       'OLD_PACKAGE': OLD_PACKAGE, 'SUFFIX_BYTES': len(interim_suffix.encode())}.items():
        interim = interim.replace('@' + key + '@', repr(value))
    interim = interim.replace('def _failed_round_install(', 'def _failed_round_interim_install(', 1)
    branch = (HERE / 'native_install.py.txt').read_text()
    for key, value in {'PINS': pins, 'OLD_PINS': OLD_PINS, 'PACKAGE': package,
                       'OLD_PACKAGE': OLD_PACKAGE, 'SUFFIX_BYTES': suffix_bytes,
                       'INTERIM_PINS': INTERIM_PINS, 'INTERIM_PACKAGE': INTERIM_PACKAGE,
                       'INTERIM_SUFFIX': interim_suffix}.items():
        branch = branch.replace('@' + key + '@', repr(value))
    marker = "from pathlib import Path\nbase = Path('/opt/xenoid-fleet/panel-scripts')"
    need(body.count(marker) == 1, 'installer_shape_changed')
    body = body.replace(marker, interim + '\n' + branch + '\n' + marker, 1)
    anchor = "    if isinstance(files.get('script_host.py'),str) and hashlib.sha256(files['script_host.py'].encode()).hexdigest()==" + repr(OLD_PINS['script_host.py']) + ':\n'
    need(body.count(anchor) == 1, 'installer_dispatch_changed')
    dispatch = "    if isinstance(files.get('script_host.py'),str) and hashlib.sha256(files['script_host.py'].encode()).hexdigest()==" + repr(pins['script_host.py']) + ":\n        _failed_round_install(base, files, overlays)\n    el" + anchor[4:]
    body = body.replace(anchor, dispatch, 1)
    return replace_constant(source, 'INSTALL', body)


def build(sources, worker):
    need(set(sources) == set(BEFORE) and all(sha(sources[n]) == pin for n, pin in BEFORE.items()),
         'complete_source_preimage_required')
    native_files, pins, suffix_bytes = native(worker)
    package = sha(encoded({'before_package': OLD_PACKAGE, 'before': OLD_PINS,
                           'after': pins, 'purpose': 'completed_failed_round_cleanup_v1'}))
    control = controller(sources['device_scripts.py'], pins, package, suffix_bytes)
    dist = distribution(sources['worker_distribution.py'], pins, package)
    bridge_marker = '\n\ndef need(condition, reason):\n'
    need(sources['compatibility.py'].count(bridge_marker) == 1, 'bridge_shape_changed')
    deps = {'worker_distribution.py': sha(dist), **{alias: pins[n] for n, alias in ALIASES.items()}}
    interim_deps = {'worker_distribution.py': INTERIM_BEFORE['worker_distribution.py'],
                    **{alias: INTERIM_PINS[n] for n, alias in ALIASES.items()}}
    bridge_add = '\n# Retain every prior API, including the inspected canary preimage.\nTRUSTED_PANEL_APIS[' + repr(INTERIM_BEFORE['device_scripts.py']) + '] = {**ORPHAN_PERMISSION_BRIDGE_DEPENDENCIES, **' + repr(interim_deps) + '}\nFAILED_ROUND_BRIDGE_DEPENDENCIES = {**ORPHAN_PERMISSION_BRIDGE_DEPENDENCIES, **' + repr(deps) + '}\nTRUSTED_PANEL_APIS[' + repr(sha(control)) + '] = FAILED_ROUND_BRIDGE_DEPENDENCIES\n'
    bridge = sources['compatibility.py'].replace(bridge_marker, bridge_add + bridge_marker, 1)
    host_marker = '\ndef _worker_input_source(path):\n'
    need(sources['host.py'].count(host_marker) == 1, 'host_shape_changed')
    host_add = '\nFAILED_ROUND_INTERIM_BUNDLE = {**ORPHAN_PERMISSION_BUNDLE, **' + repr(INTERIM_PINS) + "}\nWORKER_INPUT_BUNDLES.append((FAILED_ROUND_INTERIM_BUNDLE, 'official'))\nFAILED_ROUND_BUNDLE = {**ORPHAN_PERMISSION_BUNDLE, **" + repr(pins) + "}\nWORKER_INPUT_BUNDLES.append((FAILED_ROUND_BUNDLE, 'official'))\n"
    host = sources['host.py'].replace(host_marker, host_add + host_marker, 1)
    outputs = {'device_scripts.py': control, 'worker_distribution.py': dist,
               'compatibility.py': bridge, 'host.py': host,
               **{alias: native_files[n] for n, alias in ALIASES.items()}}
    for name, value in outputs.items():
        compile(value, '<failed-round-' + name + '>', 'exec')
    manifest = {'schema': 'dev.xenoid.failed-round-close-source-release/v1',
                'package_sha256': package, 'prior_package_sha256': OLD_PACKAGE,
                'native_before': OLD_PINS, 'native_after': pins, 'controller_before': BEFORE,
                'controller_after': {n: sha(v) for n, v in outputs.items()},
                'scenario_sha256': '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd',
                'sdk_sha256': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a',
                'registry': REGISTRY, 'native_helper_suffix_bytes': suffix_bytes,
                'installed': False, 'app_data_clear': False, 'android_restart': False}
    return outputs, native_files, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller-directory', type=Path, required=True)
    parser.add_argument('--worker-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sources = {n: (args.controller_directory / n).read_text() for n in BEFORE}
    outputs, native_files, manifest = build(sources, args.worker_source.read_text())
    args.output.mkdir(mode=0o700)
    for folder, files in [('controller', outputs), ('native', native_files)]:
        root = args.output / folder; root.mkdir(mode=0o700)
        for name, data in files.items():
            with (root / name).open('x') as stream:
                stream.write(data)
    with (args.output / 'source-release.json').open('x') as stream:
        json.dump(manifest, stream, sort_keys=True, indent=2); stream.write('\n')
    print(json.dumps(manifest, sort_keys=True))


if __name__ == '__main__':
    main()
