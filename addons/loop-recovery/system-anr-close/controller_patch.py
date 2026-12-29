"""Pure exact controller INSTALL patch for the optional composed recovery."""
import ast,hashlib,json
from pathlib import Path
HERE=Path(__file__).parent
OLD_CONTROLLER='fd2ef802733ce7fe3f6e88d10616228f653b3ec198d3b456c88f8e2281ce47c2'
AFTER='dafe365e2c7392a92fc1949c2b61da1350a536b29a843de9904c776ce44a6696'
PRIOR='7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a'
INSTALL_TEMPLATE_SHA='795cc7f3743bf6c914da69e0dab290871e538b33263c78fb8f8f1a9c20f55e14'
OLD_F5='f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd'
PREVIOUS_PACKAGE='30754568013a916be90ccb40f536dfc2e3dd5d2572938456baa901ad28d688a1'
PREVIOUS_WORKER='ad1d350db6d6c1309dc1695d18b5ca5507bd332270407817d9bf393ded415d6e'
PINS={'script_host.py': '78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550', 'system_anr_close.py': '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'worker_input.py': '4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def package_sha(pins):
    return sha(json.dumps({'before': PRIOR, 'after': pins}, sort_keys=True,
                          separators=(',', ':')).encode())

def install(source, pins):
    template = (HERE / 'install_branch.py.txt').read_text()
    need(sha(template.encode()) == INSTALL_TEMPLATE_SHA, 'stale_close_installer_template_changed')
    addition = template.replace('@PINS@', repr(pins)).replace('@PRIOR@', repr(PRIOR))
    addition = addition.replace('@PACKAGE@', repr(package_sha(pins)))
    addition = addition.replace('@OLD_F5@', repr(OLD_F5)).replace('@PREVIOUS_PACKAGE@', repr(PREVIOUS_PACKAGE)).replace('@PREVIOUS_WORKER@', repr(PREVIOUS_WORKER))
    tree = ast.parse(source)
    checks = [n for n in tree.body if isinstance(n, ast.If)
              and ast.get_source_segment(source, n.test).startswith('set(files) not in')]
    need(len(checks) == 1, 'stale_close_install_fileset_changed')
    previous = ast.get_source_segment(source, checks[0].test)
    membership = checks[0].test
    need(isinstance(membership, ast.Compare) and isinstance(membership.comparators[0], ast.Tuple),
         'stale_close_install_fileset_changed')
    base_set = ast.get_source_segment(source, membership.comparators[0].elts[0])
    new_set = '(' + base_set + " | {'worker_input.py','waiting_input.py','system_anr_close.py','system_contract.py'})"
    result = source.replace(previous, '(' + previous + ') and set(files) != ' + new_set, 1)
    anchor = '    overlays = select_overlays(base, files)\n'
    need(result.count(anchor) == 1, 'stale_close_install_overlay_changed')
    point = result.index(anchor) + len(anchor)
    original_body = result[point:]
    result = (result[:point]
              + "    if {'system_anr_close.py','system_contract.py'} <= set(files):\n"
              + '        _stale_close_install(base, files, overlays)\n    else:\n'
              + ''.join('    ' + line if line.strip() else line
                        for line in original_body.splitlines(True)))
    anchor = "from pathlib import Path\nbase = Path('/opt/xenoid-fleet/panel-scripts')"
    need(result.count(anchor) == 1, 'stale_close_install_base_changed')
    result = result.replace(anchor, addition + '\n' + anchor, 1)
    compile(result, '<stale-close-installer>', 'exec')
    return result

def controller(source, pins):
    need(sha(source.encode()) == OLD_CONTROLLER, 'stale_close_controller_not_reviewed')
    tree = ast.parse(source)
    nodes = [n for n in tree.body if isinstance(n, ast.Assign)
             and any(isinstance(v, ast.Name) and v.id == 'INSTALL' for v in n.targets)]
    need(len(nodes) == 1, 'stale_close_controller_install_changed')
    node = nodes[0]
    after = install(ast.literal_eval(node.value), pins)
    lines = source.splitlines(True)
    first = sum(map(len, lines[:node.lineno - 1]))
    last = sum(map(len, lines[:node.end_lineno]))
    result = source[:first] + 'INSTALL = ' + repr(after) + '\n' + source[last:]
    compile(result, '<stale-close-controller>', 'exec')
    return result

def patch(source):
    if sha(source.encode())==AFTER:return source
    value=controller(source,PINS)
    need(sha(value.encode())==AFTER,'stale_close_controller_result_changed')
    return value
