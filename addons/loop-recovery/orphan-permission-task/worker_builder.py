"""Pure exact worker/F5 composition from an operator-supplied F88 worker."""
import ast
import hashlib
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
PINS = {'system_anr_close.py':'1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d','system_contract.py':'586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4'}
BASE_WORKER_SHA = '78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550'
BASE_F5_SHA = '4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f'
BASE_HELPER_SHA = '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9'
BASE_CONTRACT_SHA = '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4'
B220 = 'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa'
BASE7CE = '7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a'


def sha(raw):
    return hashlib.sha256(raw if type(raw) is bytes else raw.encode()).hexdigest()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def assignments(source, names):
    found = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names:
            need(node.targets[0].id not in found, 'orphan_composition_assignment_ambiguous')
            found[node.targets[0].id] = ast.literal_eval(node.value)
    need(set(found) == set(names), 'orphan_composition_assignment_missing')
    return found


def replace_assignment(source, name, value):
    nodes = [n for n in ast.parse(source).body if isinstance(n, ast.Assign) and len(n.targets) == 1
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    need(len(nodes) == 1, 'orphan_composition_assignment_ambiguous')
    node = nodes[0]
    lines = source.splitlines(True)
    a = sum(map(len, lines[:node.lineno - 1])); b = sum(map(len, lines[:node.end_lineno]))
    return source[:a] + name + ' = ' + repr(value) + '\n' + source[b:]


def compose(prior_worker, prior_f5, helper, contract, pins):
    """Return source strings; explicit reviewed dependency pins are mandatory."""
    need(type(pins) is dict and set(pins) == {'system_anr_close.py', 'system_contract.py'}
         and all(type(v) is str and re.fullmatch('[a-f0-9]{64}', v) for v in pins.values()),
         'orphan_worker_unbound')
    need(sha(helper) == pins['system_anr_close.py'] and sha(contract) == pins['system_contract.py'],
         'orphan_worker_dependency_changed')
    need(sha(prior_worker) == BASE_WORKER_SHA and sha(prior_f5) == BASE_F5_SHA,  'orphan_worker_preimage_changed')
    old_literals=assignments(prior_f5, ('GENERIC_LOADER','GENERIC_CALL','GENERIC_ANCHOR'))
    values={'LOADER':old_literals['GENERIC_LOADER'],'CALL':old_literals['GENERIC_CALL'],'NEEDLE':old_literals['GENERIC_ANCHOR']}
    old_loader = (values['LOADER'].replace('@BASE@', BASE7CE).replace('@HELPER@', BASE_HELPER_SHA)
                  .replace('@CONTRACT@', BASE_CONTRACT_SHA))
    need(prior_worker.count(old_loader + 'def run_iteration(') == 1
         and prior_worker.count(values['CALL'] + values['NEEDLE']) == 1,
         'orphan_worker_prior_hook_changed')
    # The only worker policy delta is a newly proved error-only outcome that
    # asks the unchanged supervisor to defer with its existing return code75.
    loader = old_loader.replace(BASE_HELPER_SHA, pins['system_anr_close.py'], 1).replace(BASE_CONTRACT_SHA, pins['system_contract.py'], 1)
    status = '"unconfirmed", "already_consumed"}'
    need(loader.count(status) == 1, 'orphan_worker_status_shape_changed')
    loader = loader.replace(status, '"unconfirmed", "already_consumed", "orphan_task_remove_sent", "orphan_task_removed"}', 1)
    anchor = '    if result.get("status") == "assigned_closed":\n'
    branch = ('    if result.get("status") == "orphan_task_remove_sent":\n'
              '        log("action", "Requested removal of one verified orphan assigned task; awaiting fresh confirmation")\n'
              '        return True\n'
              '    if result.get("status") == "orphan_task_removed":\n'
              '        log("action", "Verified detached assigned permission task removed; application data not cleared")\n'
              '        return True\n')
    need(loader.count(anchor) == 1, 'orphan_worker_defer_shape_changed')
    loader = loader.replace(anchor, branch + anchor, 1)
    old_f5_values = assignments(prior_f5, ('GENERIC_LOADER', 'GENERIC_CALL', 'GENERIC_ANCHOR'))
    need(old_f5_values == {'GENERIC_LOADER': old_loader, 'GENERIC_CALL': values['CALL'],
                           'GENERIC_ANCHOR': values['NEEDLE']}, 'orphan_f5_prior_composition_changed')
    f5 = replace_assignment(prior_f5, 'GENERIC_LOADER', loader)
    # Only the literal generic loader changes. F5 guard, reverse projection,
    # source-read checks and boot-recovery implementation remain byte-identical.
    need(replace_assignment(f5, 'GENERIC_LOADER', old_loader) == prior_f5,
         'orphan_f5_unrelated_delta')
    f5_sha = sha(f5)
    old_pin = 'WORKER_INPUT_HELPER_SHA = "' + BASE_F5_SHA + '"'
    need(prior_worker.count(old_pin) == 1, 'orphan_worker_f5_pin_ambiguous')
    worker = prior_worker.replace(old_loader, loader, 1).replace(old_pin, 'WORKER_INPUT_HELPER_SHA = "' + f5_sha + '"', 1)
    # Exact inverse proves every original scenario/identity/budget/SDK call is
    # retained and the hook remains after identity publish/native-pending gates.
    reversed_worker = worker.replace(loader, old_loader, 1).replace('WORKER_INPUT_HELPER_SHA = "' + f5_sha + '"', old_pin, 1)
    need(reversed_worker == prior_worker, 'orphan_worker_unrelated_delta')
    compile(worker, '<uninstalled-orphan-worker>', 'exec'); compile(f5, '<uninstalled-orphan-f5>', 'exec')
    need(f5_sha not in f5, 'orphan_f5_self_hash_cycle')
    return {'script_host.py': worker, 'worker_input.py': f5,
            'system_anr_close.py': helper, 'system_contract.py': contract}


def build(worker_source,f88_boot_source,contract_source):
    helper=(HERE/'system_anr_close.py').read_text()
    out=compose(worker_source,f88_boot_source,helper,contract_source,PINS)
    need(sha(out['script_host.py'])=='2c144dc081e4e2c07caf3d175fd5274211d7e6bc6a6a42e6d930d43202b6dcca','orphan_public_worker_changed')
    need(sha(out['worker_input.py'])=='f2c3c6a1385ee75a7f6246c19b3389eea87b8343ce1d9d362861d8d8de690e00','orphan_public_f5_changed')
    need(out['worker_input.py']==(HERE/'orphan_worker_input.py').read_text(),'orphan_public_f5_file_changed')
    return out
