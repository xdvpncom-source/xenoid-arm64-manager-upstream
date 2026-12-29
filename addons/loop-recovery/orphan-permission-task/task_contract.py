"""Pure current orphan leaf-task admission; no I/O, transport or claims."""
import re

NOTICE = "com.android.permissioncontroller"
NOTICE_COMPONENT = NOTICE + "/" + NOTICE + ".permission.ui.GrantPermissionsActivity"
PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
TOKEN = r"[a-fA-F0-9]{1,32}"

def integer(value, minimum=1, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum

def component(value):
    if type(value) is not str or value.count('/') != 1:
        return None
    package, name = value.split('/')
    if PACKAGE.fullmatch(package) is None or re.fullmatch(r'[A-Za-z_.$][A-Za-z0-9_.$]*', name) is None:
        return None
    return package + '/' + (package + name if name.startswith('.') else name)

def parse_request(focus, activities, package, uid, main_component):
    """Return only a current assigned orphan-chain, or None on unknown format."""
    if not (type(focus) is str and type(activities) is str and len(focus.encode()) <= 1024 * 1024
            and len(activities.encode()) <= 2 * 1024 * 1024 and type(package) is str
            and PACKAGE.fullmatch(package) and integer(uid, 10000, 19999)
            and type(main_component) is str and component(main_component) == main_component
            and main_component.split('/')[0] == package):
        return None
    windows = re.findall(r'(?m)^\s*mCurrentFocus=(.+?)\s*$', focus)
    focused = re.findall(r'(?m)^\s*mFocusedApp=(.+?)\s*$', focus)
    if len(windows) != 1 or len(focused) != 1:
        return None
    win = re.fullmatch(r'Window\{(' + TOKEN + r') u0 ([\w.$]+/[\w.$]+)\}', windows[0])
    app = re.fullmatch(r'ActivityRecord\{(' + TOKEN + r') u0 ([\w.$]+/[\w.$]+) t([1-9][0-9]*)\}', focused[0])
    if not win or not app or component(win[2]) != NOTICE_COMPONENT or component(app[2]) != NOTICE_COMPONENT:
        return None
    displays = re.split(r'(?m)^Display #([0-9]+) \(activities from top to bottom\):[ \t]*$', activities)
    if len(displays) != 3 or displays[1] != '0':
        return None
    body = displays[2]
    resumed = re.findall(r'(?m)^[ \t]*topResumedActivity=(.+?)\s*$', body)
    if resumed != focused:
        return None
    # Hist has two spaces in the actual installed dump, unlike the old parser.
    headers = list(re.finditer(r'(?m)^[ \t]*\* Hist[ \t]+#([0-9]+):[ \t]+(.+?)\s*$', body))
    if not headers or headers[0][1] != '0' or headers[0][2] != focused[0]:
        return None
    tasks = re.findall(r'(?m)^[ \t]*\* Task\{([^\n]+)\}[ \t]*$', body[:headers[0].start()])
    if not tasks:
        return None
    task = re.fullmatch(r'(' + TOKEN + r') #([1-9][0-9]*) type=standard I=([\w.$]+/[\w.$]+) ([^\n]+)', tasks[-1])
    if (task is None or task[2] != app[3] or component(task[3]) != main_component
            or re.findall(r'\bU=(\S+)', task[4]) != ['0']
            or re.findall(r'\bsz=(\S+)', task[4]) != ['1']):
        return None
    end = headers[1].start() if len(headers) > 1 else len(body)
    # The next Task heading is outside the top permission ActivityRecord.
    next_task = re.search(r'(?m)^[ \t]*\* Task\{', body[headers[0].end():end])
    if next_task:
        end = headers[0].end() + next_task.start()
    block = body[headers[0].end():end]
    def fields(prefix):
        return re.findall(r'(?m)^[ \t]*' + prefix + r'(.+?)[ \t]*$', block)
    launch = fields('launchedFromUid=')
    intents = fields('Intent ')
    results = fields('resultTo=')
    processes = fields('app=')
    states = fields('state=')
    roots = fields('rootOfTask=')
    if not all(len(v) == 1 for v in (launch, intents, results, processes, states, roots)):
        return None
    if re.fullmatch(str(uid) + r' launchedFromPackage=' + re.escape(package)
                    + r' launchedFromFeature=(?:null|[A-Za-z0-9_.]+) userId=0', launch[0]) is None:
        return None
    intent = intents[0]
    if (re.findall(r'\bact=([^\s}]+)', intent) != ['android.content.pm.action.REQUEST_PERMISSIONS']
            or re.findall(r'\bpkg=([^\s}]+)', intent) != [NOTICE]
            or [component(v) for v in re.findall(r'\bcmp=([^\s}]+)', intent)] != [NOTICE_COMPONENT]
            or not intent.startswith('{ ') or not intent.endswith(' }')):
        return None
    result = re.fullmatch(r'ActivityRecord\{(' + TOKEN + r') u0 ([\w.$]+/[\w.$]+) t-1 f\}\}'
                          + r' resultWho=@android:requestPermissions: resultCode=([0-9]+)', results[0])
    if result is None or component(result[2]) != main_component or int(result[3]) > 2**31 - 1:
        return None
    owner = re.fullmatch(r'ProcessRecord\{(' + TOKEN + r') ([1-9][0-9]*):'
                         + re.escape(NOTICE) + r'/u0a([0-9]+)\}', processes[0])
    if owner is None or re.match(r'^RESUMED(?: |$)', states[0]) is None or re.findall(r'\bfinishing=(\S+)', states[0]) != ['false']:
        return None
    root = re.fullmatch(r'true task=Task\{(' + TOKEN + r') #([1-9][0-9]*) type=standard I=([\w.$]+/[\w.$]+)\}', roots[0])
    if root is None or root[1] != task[1] or root[2] != app[3] or component(root[3]) != main_component:
        return None
    # A requester already finished and detached from a task cannot also be
    # retained as a live assigned ActivityRecord elsewhere in the active dump.
    for header in headers[1:]:
        if re.search(r'\bu[0-9]+ ' + re.escape(package) + r'/', header[2]):
            return None
    return {'schema': 'dev.xenoid.owned-orphan-permission-request/v1',
            'display_id': 0, 'user': 0, 'window_token': win[1], 'activity_record': app[1],
            'task_id': int(app[3]), 'component': NOTICE_COMPONENT,
            'permission_process': {'pid': int(owner[2]), 'uid': 10000 + int(owner[3]), 'record': owner[1]},
            'requester': {'package': package, 'uid': uid, 'main_component': main_component},
            'result_to': {'record': result[1], 'main_component': main_component,
                          'task_id': -1, 'finished': True, 'result_who': '@android:requestPermissions:',
                          'request_code_field': int(result[3])},
            'permission_names': 'unknown', 'permission_grant_authorized': False}


def _one(pattern, text):
    values = re.findall(pattern, text, re.M)
    return values[0] if len(values) == 1 else None


def _resolved(raw, identity):
    if not (type(raw) is str and len(raw.encode()) <= 65536):return None
    if len(re.findall(r'^ActivityInfo:[ \t]*$',raw,re.M)) != 1:return None
    applications=list(re.finditer(r'^  ApplicationInfo:[ \t]*$',raw,re.M))
    if len(applications)!=1:return None
    at=applications[0];activity=raw[:at.start()];app=raw[at.end():]
    name=_one(r'^  name=(\S+)[ \t]*$',activity)
    package=_one(r'^  packageName=(\S+)[ \t]*$',activity)
    alias=_one(r'(?<![A-Za-z0-9_.])targetActivity=(\S+)',activity)
    enabled=_one(r'^  enabled=(true|false) exported=(true|false)(?: .*)?$',activity)
    uid=_one(r'^    uid=([0-9]+)(?: .*)?$',app)
    version=_one(r'(?<![A-Za-z0-9_.])versionCode=([0-9]+)(?:\s|$)',app)
    path=_one(r'^    sourceDir=(\S+)[ \t]*$',app)
    app_package=_one(r'^    packageName=(\S+)[ \t]*$',app)
    main=component(package+'/'+name) if type(package)is str and type(name)is str else None
    if (main is None or package!=identity['package'] or app_package!=package or alias!='null'
            or enabled!=('true','true') or uid is None or int(uid)!=identity['uid']
            or version is None or int(version)!=identity['version'] or path!=identity['path']):return None
    for key in ('splitSourceDirs','splitNames'):
        values=re.findall(r'(?<![A-Za-z0-9_.])'+key+r'=(\S+)',app)
        if any(v not in ('null','[]') for v in values):return None
    return {'component':main,'package':package,'uid':int(uid),'version':int(version),
            'source_dir':path,'target_activity':None}


def _uid(value):
    if re.fullmatch(r'[0-9]+',value):return int(value)
    match=re.fullmatch(r'u0a([0-9]+)',value)
    return 10000+int(match[1]) if match else None


def _records(raw):
    if len(re.findall(r'^ACTIVITY MANAGER RECENT TASKS \(dumpsys activity recents\)[ \t]*$',raw,re.M))!=1:return None
    headers=list(re.finditer(r'(?m)^([ \t]*)\* Recent #([0-9]+): Task\{('+TOKEN+r') #([1-9][0-9]*) ([^\n]+)\}[ \t]*$',raw))
    if not headers or len(headers)>128 or len(re.findall(r'(?m)^\s*\* Recent #',raw))!=len(headers):return None
    if [int(x[2]) for x in headers] != list(range(len(headers))):return None
    records={}
    for at,h in enumerate(headers):
        task=int(h[4]);end=headers[at+1].start() if at+1<len(headers) else len(raw)
        lines=[]
        for line in raw[h.end():end].splitlines():
            if line.strip() and len(line)-len(line.lstrip()) <= len(h[1]):break
            lines.append(line)
        body='\n'.join(lines)
        user=_one(r'^\s*userId=([0-9]+) effectiveUid=(\S+)(?: .*)?$',body)
        ids=_one(r'^\s*taskId=([0-9]+) rootTaskId=([0-9]+)[ \t]*$',body)
        activity_line=_one(r'^\s*Activities=\[([^\n]*)\][ \t]*$',body)
        intent=_one(r'^\s*intent=\{([^\n]*)\}[ \t]*$',body)
        main=_one(r'(?<![A-Za-z0-9_.])cmp=([^\s}]+)',intent) if intent is not None else None
        initial=_one(r'(?<![A-Za-z0-9_.])I=([^\s}]+)',h[5])
        kind=_one(r'(?<![A-Za-z0-9_.])type=([A-Za-z_]+)',h[5])
        if task in records or user is None or ids is None or activity_line is None:return None
        activities=re.findall(r'ActivityRecord\{('+TOKEN+r') u([0-9]+) ([\w.$]+/[\w.$]+) t([0-9]+)\}',activity_line)
        remainder=re.sub(r'ActivityRecord\{'+TOKEN+r' u[0-9]+ [\w.$]+/[\w.$]+ t[0-9]+\}','',activity_line)
        if remainder.strip(' ,'):return None
        records[task]={'object':h[3],'kind':kind,'user':int(user[0]),'effective_uid':_uid(user[1]),
                       'task_id':int(ids[0]),'root_task_id':int(ids[1]),'initial':component(initial) if initial else None,
                       'base_component':component(main) if main else None,
                       'activities':[{'record':a,'user':int(u),'component':component(c),'task_id':int(t)} for a,u,c,t in activities]}
    return records


def _infos(raw):
    headers=list(re.finditer(r'(?m)^\s*id=([1-9][0-9]*) userId=([0-9]+) hasTask=(true|false)(?: .*)?$',raw))
    labels=re.findall(r'^\s*\* RecentTaskInfo #([0-9]+):[ \t]*$',raw,re.M)
    if (len(labels)!=len(headers) or len(labels)>128 or list(map(int,labels))!=list(range(len(labels)))
            or len(re.findall(r'^[ \t]*Visible recent tasks \(most recent first\):[ \t]*$',raw,re.M))!=1):return None
    result={}
    for at,h in enumerate(headers):
        task=int(h[1]);body=raw[h.end():headers[at+1].start() if at+1<len(headers) else len(raw)]
        base=_one(r'^\s*baseIntent=Intent \{([^\n]*)\}[ \t]*$',body)
        cmp=_one(r'(?<![A-Za-z0-9_.])cmp=([^\s}]+)',base) if base is not None else None
        real=_one(r'^\s*realActivity=\{([^}\n]+)\}[ \t]*$',body)
        if task in result:return None
        result[task]={'user':int(h[2]),'has_task':h[3]=='true','base_component':component(cmp) if cmp else None,
                      'real_activity':component(real) if real else None}
    return result


def owned_leaf_task(recents,resolved_main,activities,focus,identity):
    """Prove only the exact currently owned orphan leaf task; unknown declines.

    Complete/truncation/exit/runtime/lock/row/age proofs remain the caller's
    responsibility. This pure function grants no transport or action authority.
    """
    if not (type(identity)is dict and type(identity.get('package'))is str and len(identity['package'])<=255 and PACKAGE.fullmatch(identity['package'])
            and integer(identity.get('uid'),10000,19999) and integer(identity.get('version'),0)
            and type(identity.get('user'))is int and identity['user']==0
            and type(identity.get('path'))is str and len(identity['path'])<=4096 and re.fullmatch(r'/data/app/[A-Za-z0-9._+=~/-]+/base\.apk',identity['path'])
            and '..'not in identity['path'] and all(identity['path'].split('/')[1:])
            and type(recents)is str and len(recents.encode())<=262144):return None
    resolved=_resolved(resolved_main,identity)
    if resolved is None:return None
    request=parse_request(focus,activities,identity['package'],identity['uid'],resolved['component'])
    if request is None:return None
    records=_records(recents);infos=_infos(recents)
    if records is None or infos is None:return None
    task=request['task_id'];record=records.get(task);info=infos.get(task)
    activity={'record':request['activity_record'],'user':0,'component':NOTICE_COMPONENT,'task_id':task}
    if (record is None or info is None or record['kind']!='standard' or record['user']!=0
            or record['effective_uid']!=identity['uid'] or record['task_id']!=task or record['root_task_id']!=task
            or record['initial']!=resolved['component'] or record['base_component']!=resolved['component']
            or record['activities']!=[activity] or info!={'user':0,'has_task':True,
                'base_component':resolved['component'],'real_activity':resolved['component']}):return None
    historical=[]
    for number,other in records.items():
        if number==task:continue
        owned=(other['effective_uid']==identity['uid']
               or any(type(other.get(k))is str and other[k].split('/')[0]==identity['package'] for k in ('initial','base_component'))
               or any(a['component'] and a['component'].split('/')[0]==identity['package'] for a in other['activities']))
        if owned:
            prior=infos.get(number)
            if (other['user']!=0 or other['effective_uid']!=identity['uid'] or other['activities']
                    or prior is None or prior['has_task']is not False or prior['user']!=0
                    or prior['base_component']!=resolved['component'] or prior['real_activity']!=resolved['component']):return None
            historical.append(number)
    # A summary-only additional live assigned task must not be hidden by a
    # missing Recent record or a foreign-prefix record.
    for number,other in infos.items():
        if number!=task and other['has_task'] and any(type(other.get(k))is str and other[k].split('/')[0]==identity['package'] for k in ('base_component','real_activity')):return None
    return {'schema':'dev.xenoid.owned-orphan-leaf-task/v1',
            'task':{'task_id':task,'root_task_id':task,'leaf':True,'user':0,'effective_uid':identity['uid'],
                    'base_component':resolved['component'],'only_activity_record':request['activity_record']},
            'request':request,'resolved_main':resolved,'historical_empty_assigned_tasks':sorted(historical)}
