"""Pure exact-source patch for optional worker-owned input recovery.

Only the existing controller's INSTALL literal and post-native preparation call
change. Host archive/native sources, SDK payload and other controller behavior
stay byte-for-byte identical.
"""
import ast
import hashlib

BEFORE='7c128a0bd654c2b76dc3f10cbeeb4c5669f18202a0bd108db97b7f3c2e82b968'
AFTER='fd2ef802733ce7fe3f6e88d10616228f653b3ec198d3b456c88f8e2281ce47c2'
PREPARE='        files = upstream_panel.automation_files(ssh, files)\n'
INSERT='        from worker_distribution import adapt\n        files = adapt(files, host_id)\n'
PREAMBLE="\n_WORKER_INPUT_PINS = {'worker_input.py': 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}\n_WORKER_INPUT_ROWS = {'6fa00885541754aa40808ba65b9901f90f3c2e9c2482921a2cb2edc8018ea43c': 'e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f', '7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a': 'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa'}\n_WORKER_INPUT_ACTIVE = set(_WORKER_INPUT_PINS)<=set(files)\nif _WORKER_INPUT_ACTIVE:\n    import hashlib\n    def _wi_sha(raw):return hashlib.sha256(raw).hexdigest()\n    for _name,_pin in _WORKER_INPUT_PINS.items():\n        if _wi_sha(files[_name].encode())!=_pin:raise RuntimeError('worker_distribution_helper_changed')\n    _after=_wi_sha(files['script_host.py'].encode())\n    if _after not in _WORKER_INPUT_ROWS:raise RuntimeError('worker_distribution_candidate_changed')\n    _before=_WORKER_INPUT_ROWS[_after]\n    # All unrelated files are preserved. Unknown SDK overlays fail in the\n    # existing selector before any write, never receive a generic replacement.\n    for _name,_content in files.items():\n        if _name in {'script_host.py',*_WORKER_INPUT_PINS}:continue\n        _wanted=overlays[_name][0] if _name in overlays else _content.encode()\n        _wanted_mode=overlays[_name][1] if _name in overlays else (0o644 if _name.endswith('.json')else 0o755)\n        _path=base/_name\n        _observed,_mode=regular(_path)\n        if _observed!=_wanted or _mode!=_wanted_mode:raise RuntimeError('worker_distribution_unrelated_file_changed')\n    _current,_mode=regular(base/'script_host.py')\n    if _wi_sha(_current)not in (_before,_after)or _mode!=0o755:raise RuntimeError('worker_distribution_installed_variant_changed')\n    _backup=base/('.worker-input-backup-'+'3461ebc2f2a87b2ce35e22165b0c86695949953ba05e053da3ae2a3e012de9e7')\n    if not os.path.lexists(_backup):\n        if _wi_sha(_current)!=_before:raise RuntimeError('worker_distribution_original_backup_missing')\n        _backup.mkdir(mode=0o700)\n    directory(_backup)\n    _record_path=_backup/'manifest.json'\n    if not os.path.lexists(_record_path):\n        if _wi_sha(_current)!=_before:raise RuntimeError('worker_distribution_original_backup_missing')\n        _record={}\n        for _name in ('script_host.py',*_WORKER_INPUT_PINS):\n            _path=base/_name\n            if os.path.lexists(_path):\n                _raw,_mode=regular(_path);_record[_name]={'present':True,'sha256':_wi_sha(_raw),'mode':_mode}\n            else:_record[_name]={'present':False}\n        with os.fdopen(os.open(_record_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'w')as _out:\n            json.dump(_record,_out,sort_keys=True);_out.flush();os.fsync(_out.fileno())\n    else:_record=json.loads(regular(_record_path)[0])\n    if set(_record)!={'script_host.py',*_WORKER_INPUT_PINS}or _record['script_host.py']!={'present':True,'sha256':_before,'mode':0o755}:raise RuntimeError('worker_distribution_backup_changed')\n    for _name in ('script_host.py',*_WORKER_INPUT_PINS):\n        _dest=base/_name;_saved=_backup/_name\n        if _record[_name].get('present'):\n            _raw,_mode=regular(_dest)\n            if _name!='script_host.py'and _wi_sha(_raw)!=_WORKER_INPUT_PINS[_name]:raise RuntimeError('worker_distribution_existing_helper_changed')\n            if not os.path.lexists(_saved):\n                if _wi_sha(_raw)!=_record[_name].get('sha256'):raise RuntimeError('worker_distribution_original_backup_missing')\n                with os.fdopen(os.open(_saved,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb')as _out:\n                    _out.write(_raw);_out.flush();os.fsync(_out.fileno())\n            elif _wi_sha(regular(_saved)[0])!=_record[_name].get('sha256'):raise RuntimeError('worker_distribution_backup_changed')\n    sync(_backup)\n"

def sha(value):return hashlib.sha256(value.encode()).hexdigest()
def need(value,reason):
    if not value:raise RuntimeError(reason)

def render_install(source):
    tree=ast.parse(source)
    tests=[node.test for node in ast.walk(tree)if isinstance(node,ast.If)and isinstance(node.test,ast.Compare)
           and ast.get_source_segment(source,node.test).startswith('set(files) !=')]
    need(len(tests)==1,'worker_patch_install_set_changed')
    previous=ast.get_source_segment(source,tests[0]);allowed=previous[len('set(files) != '):]
    output=source.replace(previous,'set(files) not in ('+allowed+', '+allowed+" | {'worker_input.py','waiting_input.py'})",1)
    anchor='    overlays = select_overlays(base, files)\n'
    need(output.count(anchor)==1,'worker_patch_install_overlay_changed')
    output=output.replace(anchor,anchor+'\n'.join('    '+line if line else ''for line in PREAMBLE.splitlines())+'\n',1)
    loop='    for name, content in files.items():\n'
    need(output.count(loop)==1,'worker_patch_install_loop_changed')
    output=output.replace(loop,"    order = sorted(files, key=lambda name: (2 if name=='script_host.py' else 0 if name in _WORKER_INPUT_PINS else 1)) if _WORKER_INPUT_ACTIVE else list(files)\n    for name in order:\n        content = files[name]\n",1)
    output+="""
    if _WORKER_INPUT_ACTIVE:
        for _name in ('script_host.py',*_WORKER_INPUT_PINS):
            _raw,_mode=regular(base/_name)
            if _raw!=files[_name].encode()or _mode!=0o755:raise RuntimeError('worker_distribution_readback_changed')
        sync(base)
"""
    compile(output,'worker-input-INSTALL','exec')
    return output


def patch(source):
    current=sha(source)
    if current==AFTER:return source
    need(current==BEFORE,'worker_patch_controller_not_reviewed')
    tree=ast.parse(source)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign)and any(isinstance(v,ast.Name)and v.id=='INSTALL'for v in n.targets)]
    need(len(nodes)==1 and isinstance(nodes[0].value,ast.Constant)and isinstance(nodes[0].value.value,str),'worker_patch_install_missing')
    node=nodes[0];lines=source.splitlines(True);start=sum(map(len,lines[:node.lineno-1]));end=sum(map(len,lines[:node.end_lineno]))
    output=source[:start]+'INSTALL = '+repr(render_install(node.value.value))+'\n'+source[end:]
    need(output.count(PREPARE)==1,'worker_patch_prepare_changed');output=output.replace(PREPARE,PREPARE+INSERT,1)
    compile(output,'worker-input-controller','exec')
    need(sha(output)==AFTER,'worker_patch_result_changed')
    return output
