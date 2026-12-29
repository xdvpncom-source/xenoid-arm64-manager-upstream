"""Default-unbound Next native branch; derive only from complete frozen F88."""
import ast,hashlib,json,re,os
from pathlib import Path
HERE=Path(__file__).parent
F88=Path(os.environ.get('XENOID_F88_ADDON',str(HERE.parent/'system-anr-close')))
F88_TEMPLATE_SHA='795cc7f3743bf6c914da69e0dab290871e538b33263c78fb8f8f1a9c20f55e14'
F88_CONTROLLER_SHA='dafe365e2c7392a92fc1949c2b61da1350a536b29a843de9904c776ce44a6696'
F88_PACKAGE='f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
F88_PINS={'script_host.py':'78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550','worker_input.py':'4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f','system_anr_close.py':'0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9','system_contract.py':'586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4','waiting_input.py':'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
OLD_F5='f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd'
PRIOR='7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a'
PREVIOUS_PACKAGE='30754568013a916be90ccb40f536dfc2e3dd5d2572938456baa901ad28d688a1'
PREVIOUS_WORKER='ad1d350db6d6c1309dc1695d18b5ca5507bd332270407817d9bf393ded415d6e'
PREDECESSOR_SHA='f14cc35aed893a05f0d0834e7f3fc790566956a08cfb50a0667cac2bd019beac'
PINS=None
def sha(value):return hashlib.sha256(value if type(value)is bytes else value.encode()).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def package_sha(pins):return sha(json.dumps({'before_package':F88_PACKAGE,'before':F88_PINS,'after':pins},sort_keys=True,separators=(',',':'),allow_nan=False))
def reviewed(pins):
    need(type(pins)is dict and set(pins)==set(F88_PINS)and all(type(v)is str and re.fullmatch('[a-f0-9]{64}',v)for v in pins.values())and pins['waiting_input.py']==F88_PINS['waiting_input.py'],'orphan_native_unbound')
    return pins

def branch(pins):
    reviewed(pins);source=(F88/'install_branch.py.txt').read_text();need(sha(source)==F88_TEMPLATE_SHA,'orphan_f88_template_changed')
    replacement=(HERE/'predecessor.py.txt').read_text();need(PREDECESSOR_SHA is not None and sha(replacement)==PREDECESSOR_SHA,'orphan_predecessor_unreviewed')
    start=source.index('    def predecessor(before):');end=source.index('    try:\n        guard()',start)
    previous=source[start:end].replace('def predecessor(before):','def f88_previous_predecessor(before):',1).replace('pins[n]','f88_pins[n]')
    source=source[:start]+previous+replacement+source[end:]
    source=source.replace('def _stale_close_install(', 'def _orphan_permission_install(',1)
    source=source.replace('pins = @PINS@','pins = '+repr(pins)+'\n    f88_pins = '+repr(F88_PINS)+'\n    f88_package = '+repr(F88_PACKAGE)+"\n    f88_archive = '.stale-system-close-backup-' + f88_package\n    f88_receipt = '.stale-system-close-publication-' + f88_package + '.json'",1)
    for token,value in{'@PRIOR@':PRIOR,'@PACKAGE@':package_sha(pins),'@OLD_F5@':OLD_F5,'@PREVIOUS_PACKAGE@':PREVIOUS_PACKAGE,'@PREVIOUS_WORKER@':PREVIOUS_WORKER}.items():source=source.replace(token,repr(value))
    source=source.replace("archive_name = '.stale-system-close-backup-' + package","archive_name = '.orphan-permission-backup-' + package",1).replace("receipt_name = '.stale-system-close-publication-' + package + '.json'","receipt_name = '.orphan-permission-publication-' + package + '.json'",1)
    at=source.index(replacement);before,after=source[:at],source[at+len(replacement):]
    after=after.replace('dev.xenoid.stale-system-close-host-publication/v2','dev.xenoid.orphan-permission-host-publication/v1').replace('dev.xenoid.stale-system-close-host-before/v2','dev.xenoid.orphan-permission-host-before/v1')
    source=before+replacement+after
    source=source.replace("temporary='.stale-system-close-tmp-'","temporary='.orphan-permission-tmp-'")
    source=source.replace("RuntimeError('stale_close_distribution_'","RuntimeError('orphan_permission_distribution_'")
    need('@'not in source,'orphan_native_template_unexpanded');compile(source,'<orphan-native-install>','exec');return source

def install(source,pins):
    reviewed(pins);marker="from pathlib import Path\nbase = Path('/opt/xenoid-fleet/panel-scripts')";need(source.count(marker)==1,'orphan_native_base_changed');body=source.replace(marker,branch(pins)+'\n'+marker,1)
    anchor="    if {'system_anr_close.py','system_contract.py'} <= set(files):\n";need(body.count(anchor)==1,'orphan_native_dispatch_changed')
    dispatch="    if isinstance(files.get('script_host.py'),str) and hashlib.sha256(files['script_host.py'].encode()).hexdigest()=="+repr(pins['script_host.py'])+":\n        _orphan_permission_install(base, files, overlays)\n    elif {'system_anr_close.py','system_contract.py'} <= set(files):\n"
    body=body.replace(anchor,dispatch,1);compile(body,'<orphan-composed-install>','exec');return body

def controller(source,pins):
    reviewed(pins);need(sha(source)==F88_CONTROLLER_SHA,'orphan_controller_preimage_changed')
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.Assign)and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)and n.targets[0].id=='INSTALL'];need(len(nodes)==1,'orphan_controller_install_ambiguous');node=nodes[0];body=install(ast.literal_eval(node.value),pins)
    lines=source.splitlines(True);first=sum(map(len,lines[:node.lineno-1]));last=sum(map(len,lines[:node.end_lineno]));result=source[:first]+'INSTALL = '+repr(body)+'\n'+source[last:];compile(result,'<orphan-device-scripts>','exec');return result

def render():
    reviewed(PINS);raise ValueError('orphan_native_final_sources_unbound')

if __name__=='__main__':raise SystemExit('Default unbound: no source output, connection or installation.')
