"""Pure current System stale-dialog Close shape. No I/O or input.

Caller separately proves the installed handler/resource generation, current
false error flags and single retained dialog, app absence and ownership/runtime.
A positive shape is not numeric resource-ID proof, handler safety or authority.
No paired app or Wait offer is accepted."""
import re
from xml.etree import ElementTree as ET

SYSTEM_TITLE = 'Application Not Responding: system'
APP_TITLE = 'Application Not Responding: com.foxivpn.company'
ACCESSIBILITY_TITLE = "Process system isn't responding"
LEGACY_DUMPER_SHA = 'fe028aec2965a4c30b99f022e8bef1c41a4779ea6f74db095a3fe40ab90f2a87'
CLOSE_ID = 'android:id/aerr_close'
RECT = r'\[(-?\d{1,6}),(-?\d{1,6})\]\[(-?\d{1,6}),(-?\d{1,6})\]'
TOKEN = r'[0-9a-fA-F]{1,32}'
MAX_TEXT = 1024 * 1024
KNOWN_CONFIG = {'NOT_FOCUSABLE', 'TRUSTED_OVERLAY', 'WATCH_OUTSIDE_TOUCH', 'SLIPPERY',
                'NO_INPUT_CHANNEL', 'NOT_VISIBLE', 'NOT_TOUCHABLE', 'PREVENT_SPLITTING',
                'IS_WALLPAPER', 'SPY', 'DROP_INPUT', 'DROP_INPUT_IF_OBSCURED',
                'DUPLICATE_TOUCH_TO_WALLPAPER', 'DISABLE_USER_ACTIVITY', 'PAUSE_DISPATCHING',
                'INTERCEPTS_STYLUS', 'REPLACE_TOUCHABLE_REGION_WITH_CROP', 'NOT_TOUCH_MODAL', '0x0'}


def _need(value):
    if not value:
        raise ValueError('system_anr_unproved')

def _text(value):
    _need(isinstance(value, str) and 0 < len(value) <= MAX_TEXT and '\0' not in value)
    return value

def _one(pattern, text, flags=0):
    found = list(re.finditer(pattern, text, flags))
    _need(len(found) == 1)
    return found[0]

def _rect(text):
    found = re.fullmatch(RECT, text)
    _need(found is not None)
    box = tuple(map(int, found.groups()))
    _need(box[0] < box[2] and box[1] < box[3])
    return box

def _inside(box, outer):
    return outer[0] <= box[0] < box[2] <= outer[2] and outer[1] <= box[1] < box[3] <= outer[3]

def _display(text):
    _text(text)
    _need(not re.search(r'(?im)^\s*WINDOW MANAGER LAST ANR\b', text))
    _need(len(re.findall(r'(?m)^WINDOW MANAGER DISPLAY CONTENTS\b', text)) <= 1)
    displays = list(re.finditer(r'(?m)^[ \t]*Display: mDisplayId=(-?\d+)\b[^\n]*$', text))
    _need(bool(displays))
    found = [(m.end(), displays[i+1].start() if i+1 < len(displays) else len(text))
             for i, m in enumerate(displays) if m[1] == '0']
    _need(len(found) == 1)
    return text[found[0][0]:found[0][1]]

def _window(entry, body, expected_type, system_pid, geometry):
    _need(entry[2] == '0')
    _need(_one(r'\bmDisplayId=(\d+)\b', body)[1] == '0')
    owner = _one(r'\bmOwnerUid=(\d+)\b[^\n]*\bpackage=android\b', body)
    session = _one(r'\bmSession=Session\{\S+ (\d+):1000\}', body)
    _need(owner[1] == '1000' and int(session[1]) == system_pid)
    _need(_one(r'\bty=([A-Z_]+)\b', body)[1] == expected_type)
    _need(_one(r'\bmViewVisibility=(0x[0-9a-f]+)\b', body)[1] == '0x0')
    for field in ('mHaveFrame', 'mHasSurface', 'isReadyForDisplay()', 'isOnScreen', 'isVisible'):
        _need(_one(re.escape(field)+r'=(true|false)\b', body)[1] == 'true')
    # This installed WM build omits alpha from Surface output. It still
    # reports shown/drawn/hidden state; native input routing later supplies
    # the independent mandatory alpha proof. Never infer alpha from omission.
    surface = _one(r'(?m)^[ \t]*Surface:[^\n]*$', body)[0]
    _need(_one(r'\bshown=(true|false)\b', surface)[1] == 'true')
    alpha = re.findall(r'\balpha=([^\s]+)', surface)
    _need(not re.search(r'\balpha\b', surface) or alpha == ['1.0'])
    _need(_one(r'\bmDrawState=([A-Z_]+)\b', body)[1] == 'HAS_DRAWN')
    _need(_one(r'\bmLastHidden=(true|false)\b', body)[1] == 'false')
    frame = _rect(_one(r'(?m)^\s*Frames:[^\n]*\bframe=(' + RECT + r')', body)[1])
    _need(_inside(frame, (0, 0, geometry[0], geometry[1])))
    return {'token': entry[1], 'frame': list(frame)}

def system_only(display, windows, system_pid):
    """Return one current System ANR and explicitly reject every app ANR."""
    try:
        _need(type(system_pid) is int and 1 < system_pid < 2**31)
        selected = _display(display); _text(windows)
        _need(not re.search(r'(?im)^\s*WINDOW MANAGER LAST ANR\b', windows))
        geometry = tuple(map(int, _one(r'(?m)^\s*DisplayFrames w=(\d+) h=(\d+) r=([0-3])\s*$', selected).groups()))
        _need(0 < geometry[0] <= 16384 and 0 < geometry[1] <= 16384)
        focus = _one(r'(?m)^\s*mCurrentFocus=Window\{(' + TOKEN + r') u0 ' + re.escape(SYSTEM_TITLE) + r'\}\s*$', selected)[1]
        _need(len(re.findall(r'(?m)^\s*mCurrentFocus=', selected)) == 1)
        focused = re.findall(r'(?m)^\s*mFocusedWindow=Window\{(' + TOKEN + r') u0 (.+)\}\s*$', selected)
        _need(not focused or focused == [(focus, SYSTEM_TITLE)])
        entries = list(re.finditer(r'(?m)^  Window #\d+ Window\{(' + TOKEN + r') u(\d+) ([^\n]+)\}:\n', windows))
        _need(0 < len(entries) <= 256 and len(entries) == len(re.findall(r'(?m)^  Window #', windows)))
        _need(len({e[1] for e in entries}) == len(entries))
        anrs = [(e, windows[e.end():entries[i+1].start() if i+1 < len(entries) else len(windows)])
                for i, e in enumerate(entries) if e[3].startswith('Application Not Responding: ')]
        _need(len(anrs) == 1 and anrs[0][0][3] == SYSTEM_TITLE)
        entry, body = anrs[0]
        system = _window(entry, body, 'SYSTEM_ERROR', system_pid, geometry)
        _need(system['token'] == focus)
        return {'schema': 'dev.xenoid.stale-system-anr/v1', 'system_token': focus,
                'system_pid': system_pid, 'system_uid': 1000, 'display_id': 0, 'user': 0,
                'geometry': list(geometry), 'system_frame': system['frame']}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None

def _system(system):
    _need(isinstance(system, dict) and system.get('schema') == 'dev.xenoid.stale-system-anr/v1'
          and type(system.get('system_pid')) is int and 1 < system['system_pid'] < 2**31
          and type(system.get('system_uid')) is int and system['system_uid'] == 1000
          and type(system.get('display_id')) is int and system['display_id'] == 0
          and type(system.get('user')) is int and system['user'] == 0)
    _need(set(system) == {'schema','system_token','system_pid','system_uid','display_id','user','geometry','system_frame'})
    _need(isinstance(system.get('system_token'), str) and re.fullmatch(TOKEN, system['system_token']))
    g = system.get('geometry'); _need(isinstance(g, (list, tuple)) and len(g) == 3 and all(type(v) is int for v in g)
          and 0 < g[0] <= 16384 and 0 < g[1] <= 16384 and g[2] in range(4))
    for key in ('system_frame',):
        box = system.get(key); _need(isinstance(box, (list, tuple)) and len(box) == 4 and all(type(v) is int for v in box)
                                  and _inside(box, (0, 0, g[0], g[1])))

def close_binding(xml, system):
    """Bind one current, visible Close control. Accessibility IDs stay local."""
    try:
        _system(system); _text(xml)
        _need('<!DOCTYPE' not in xml.upper() and '<!ENTITY' not in xml.upper())
        root = ET.fromstring(xml); _need(root.tag == 'displays')
        elements = list(root.iter()); _need(len(elements) <= 4096)
        displays = [x for x in root if x.tag == 'display']; _need(len(displays) == 1 and displays[0].get('id') == '0')
        windows = list(displays[0].iter('window')); _need(0 < len(windows) <= 256)
        ids = [w.get('id', '') for w in windows]
        _need(all(re.fullmatch(r'\d{1,9}', v) for v in ids) and len(ids) == len({int(v) for v in ids}))
        active = [w for w in windows if w.get('active') == 'true' or w.get('focused') == 'true']
        _need(len(active) == 1)
        w = active[0]
        _need(w.get('type') == 'TYPE_SYSTEM' and w.get('title') in (SYSTEM_TITLE, ACCESSIBILITY_TITLE)
              and w.get('active') == w.get('focused') == 'true'
              and _rect(w.get('bounds', '')) == tuple(system['system_frame']))
        layer = w.get('layer', ''); _need(re.fullmatch(r'\d{1,9}', layer) is not None)
        direct = [x for x in w if x.tag == 'node']; wrappers = [x for x in w if x.tag == 'hierarchy']
        _need((len(direct) == 1 and not wrappers) or (not direct and len(wrappers) == 1 and len(list(wrappers[0])) == 1 and list(wrappers[0])[0].tag == 'node'))
        node_root = direct[0] if direct else list(wrappers[0])[0]
        _need(node_root.get('package') == 'android')
        root_box = _rect(node_root.get('bounds', '')); _need(_inside(root_box, system['system_frame']))
        matches = [n for n in elements if n.tag == 'node' and n.get('resource-id') == CLOSE_ID]
        _need(len(matches) == 1 and matches[0] in list(node_root.iter('node')))
        node = matches[0]
        _need(node.get('package') == 'android' and node.get('enabled') == node.get('clickable') == 'true')
        visibility = (node_root.get('visible-to-user'), node.get('visible-to-user'))
        if visibility == ('true', 'true'):
            visibility_source = 'explicit_xml'
        else:
            # Exact pinned legacy dumper omits this attribute. Root is emitted
            # without a visibility filter; require its full native window frame.
            # Every strict descendant is serialized only after isVisibleToUser.
            _need(visibility == (None, None) and node is not node_root
                  and root_box == tuple(system['system_frame']))
            _need(all(n.get('visible-to-user') is None for n in node_root.iter('node')))
            visibility_source = 'pinned_legacy_visible_descendant'
        box = _rect(node.get('bounds', '')); _need(_inside(box, root_box))
        parents = {child: parent for parent in elements for child in parent}
        cursor = node
        while cursor is not node_root:
            cursor = parents[cursor]; _need(cursor.tag != 'window' and cursor.get('visible-to-user') != 'false')
        return {'schema': 'dev.xenoid.stale-system-anr-close/v1', 'system_token': system['system_token'],
                'system_pid': system['system_pid'], 'system_uid': 1000,
                'display_id': 0, 'user': 0, 'geometry': list(system['geometry']),
                'window_type': 'TYPE_SYSTEM', 'window_title': SYSTEM_TITLE,
                'window_layer': int(layer), 'window_bounds': list(system['system_frame']),
                'package': 'android', 'resource_id': CLOSE_ID, 'bounds': list(box),
                'point': [(box[0]+box[2])//2, (box[1]+box[3])//2],
                'visible': True, 'enabled': True, 'clickable': True,
                'accessibility_title': w.get('title'), 'visibility_source': visibility_source,
                'visibility_dumper_sha256': LEGACY_DUMPER_SHA if visibility_source == 'pinned_legacy_visible_descendant' else None}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, ET.ParseError, RecursionError):
        return None

def stable_offer(offer):
    """Offers intentionally contain no cross-connection accessibility ID."""
    return dict(offer) if isinstance(offer, dict) else None

def route(input_dump, system, offer):
    """Qualify only the topmost current System ANR channel at this Close point."""
    try:
        _system(system); _text(input_dump)
        _need(isinstance(offer, dict) and offer.get('schema') == 'dev.xenoid.stale-system-anr-close/v1')
        _need('app_token' not in offer and 'app_frame' not in offer)
        for key in ('system_token', 'system_pid', 'system_uid', 'display_id', 'user', 'geometry'):
            _need(type(offer.get(key)) is type(system[key]) and offer[key] == system[key])
        _need(offer.get('window_bounds') == system['system_frame'] and offer.get('package') == 'android'
              and offer.get('resource_id') == CLOSE_ID and offer.get('window_title') == SYSTEM_TITLE
              and offer.get('window_type') == 'TYPE_SYSTEM' and all(offer.get(k) is True for k in ('visible', 'enabled', 'clickable')))
        box = offer.get('bounds'); _need(isinstance(box, list) and len(box) == 4 and all(type(v) is int for v in box)
                                        and _inside(box, system['system_frame']))
        point = [(box[0]+box[2])//2, (box[1]+box[3])//2]; _need(offer.get('point') == point)
        headers = list(re.finditer(r'(?m)^Input Dispatcher State:[ \t]*$', input_dump)); _need(len(headers) == 1)
        current = input_dump[headers[0].end():]
        boundary = re.search(r'(?m)^[A-Za-z][^\n]*:[ \t]*$', current)
        _need(boundary is not None and boundary[0].strip() == 'Input Dispatcher State at time of last ANR:')
        current = current[:boundary.start()]
        for name, value in (('DispatchEnabled', 'true'), ('DispatchFrozen', 'false'), ('InputFilterEnabled', 'false'), ('Pointer Capture Requested', 'false')):
            _need(_one(r'(?m)^\s*'+re.escape(name)+r': (true|false)[ \t]*$', current)[1] == value)
        def field(text, name):
            value = _one(r'(?<![A-Za-z0-9_.])'+re.escape(name)+r'=(.*?)(?=,\s*[A-Za-z][A-Za-z0-9_.]*=|$)', text)[1].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('\x27', '"'): value = value[1:-1]
            return value
        def integer(value):
            _need(re.fullmatch(r'[0-9]{1,12}', value) is not None); return int(value)
        def unit(value): return re.fullmatch(r'1(?:\.0{1,9})?', value) is not None
        def section(name):
            header = _one(r'(?m)^  '+re.escape(name)+r':[ \t]*$', current)
            value = current[header.end():]
            end = re.search(r'(?m)^  [A-Za-z][^\n]*:[^\n]*$', value)
            return value[:end.start()] if end else value
        wanted = system['system_token']+' '+SYSTEM_TITLE
        rows = list(re.finditer(r'(?m)^      ([0-9]+): name=([^\n]+)$', current))
        _need(0 < len(rows) <= 256 and len(rows) == len(re.findall(r'(?m)^      [0-9]+:', current))
              and len(rows) == len(re.findall(r'(?m)^[ \t]+[0-9]+:[ \t]*name=', current)))
        _need([int(row[1]) for row in rows] == list(range(len(rows))))
        names = [field('name='+row[2], 'name') for row in rows]
        ids = [integer(field('name='+row[2], 'id')) for row in rows]
        _need(len(set(ids)) == len(ids) and all(value > 0 for value in ids))
        _need(all(field('name='+row[2], 'displayId') == '0' for row in rows))
        _need(names.count(wanted) == 1 and names[0] == wanted)
        _need(not any(' Application Not Responding: ' in name and name != wanted for name in names))
        row = 'name='+rows[0][2]
        keys = re.findall(r'(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_.]*)=', row)
        expected = {'name','id','displayId','inputConfig','alpha','frame','globalScale','applicationInfo.name',
                    'applicationInfo.token','touchableRegion','ownerPid','ownerUid','dispatchingTimeout','token','touchOcclusionMode'}
        _need(set(keys) == expected and len(keys) == len(expected))
        _need(field(row, 'inputConfig') == '0x0' and unit(field(row, 'alpha')) and unit(field(row, 'globalScale')))
        frame = _rect(field(row, 'frame')); region = _rect(field(row, 'touchableRegion'))
        token = field(row, 'token')
        _need(re.fullmatch(r'0x[0-9a-fA-F]{1,16}', token) is not None and int(token,16) > 0)
        _need(integer(field(row, 'ownerPid')) == system['system_pid'] and integer(field(row, 'ownerUid')) == 1000
              and frame == tuple(system['system_frame']) and field(row, 'touchOcclusionMode') == 'USE_OPACITY'
              and re.fullmatch(r'[1-9][0-9]{0,8}ms', field(row,'dispatchingTimeout')) is not None)
        contains = lambda rectangle: rectangle[0] <= point[0] < rectangle[2] and rectangle[1] <= point[1] < rectangle[3]
        _need(contains(frame) and contains(region))
        # Only row zero is supported: no higher input/occlusion surface exists.
        # Lower unrelated rows need complete basic identity, not target geometry.
        connections = section('Connections')
        lines = [line.strip() for line in connections.splitlines() if re.search(r'(?<![A-Za-z0-9_.])channelName=',line)]
        _need(0 < len(lines) <= 256)
        selected = [line for line in lines if field(line,'channelName') == wanted]
        _need(len(selected) == 1)
        connection = selected[0]
        keys = re.findall(r'(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_.]*)=',connection)
        _need(set(keys) == {'channelName','status','monitor','responsive'} and len(keys) == 4)
        _need(re.match(r'^(?:[0-9]+:[ \t]*)?channelName=',connection) is not None
              and field(connection,'status') == 'NORMAL' and field(connection,'monitor') == 'false'
              and field(connection,'responsive') == 'true')
        focused = section('FocusedWindows')
        lines = [line.strip() for line in focused.splitlines() if 'displayId=' in line]
        _need(len(lines) == 1 and field(lines[0],'displayId') == '0' and field(lines[0],'name') == wanted)
        keys = re.findall(r'(?<![A-Za-z0-9_.])([A-Za-z][A-Za-z0-9_.]*)=',lines[0])
        _need(set(keys) == {'displayId','name'} and len(keys) == 2)
        return True
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return False


# Separate Stage1 shape only; System-only Close/offer/routing APIs above are unchanged.
def paired_assigned(display, windows, system_pid, package):
    """Return exact paired current ANR metadata, or None for any unproved shape."""
    try:
        _need(type(package) is str and len(package) <= 255
              and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+', package) is not None)
        app_title = 'Application Not Responding: ' + package
        _need(type(system_pid) is int and 1 < system_pid < 2**31)
        selected = _display(display); _text(windows)
        _need(not re.search(r'(?im)^\s*WINDOW MANAGER LAST ANR\b', windows))
        geometry = tuple(map(int, _one(r'(?m)^\s*DisplayFrames w=(\d+) h=(\d+) r=([0-3])\s*$', selected).groups()))
        _need(0 < geometry[0] <= 16384 and 0 < geometry[1] <= 16384)
        focus = _one(r'(?m)^\s*mCurrentFocus=Window\{(' + TOKEN + r') u0 ' + re.escape(SYSTEM_TITLE) + r'\}\s*$', selected)[1]
        _need(len(re.findall(r'(?m)^\s*mCurrentFocus=', selected)) == 1)
        focused = re.findall(r'(?m)^\s*mFocusedWindow=Window\{(' + TOKEN + r') u0 (.+)\}\s*$', selected)
        _need(not focused or focused == [(focus, SYSTEM_TITLE)])
        entries = list(re.finditer(r'(?m)^  Window #\d+ Window\{(' + TOKEN + r') u(\d+) ([^\n]+)\}:\n', windows))
        _need(0 < len(entries) <= 256 and len(entries) == len(re.findall(r'(?m)^  Window #', windows)))
        _need(len({e[1] for e in entries}) == len(entries))
        anrs = [(e, windows[e.end():entries[i+1].start() if i+1 < len(entries) else len(windows)])
                for i, e in enumerate(entries) if e[3].startswith('Application Not Responding: ')]
        _need(len(anrs) == 2 and {e[3] for e, _ in anrs} == {SYSTEM_TITLE, app_title})
        parts = {e[3]: _window(e, b, 'SYSTEM_ERROR' if e[3] == SYSTEM_TITLE else 'SYSTEM_ALERT', system_pid, geometry)
                 for e, b in anrs}
        _need(parts[SYSTEM_TITLE]['token'] == focus and parts[SYSTEM_TITLE]['token'] != parts[app_title]['token'])
        return {'schema': 'dev.xenoid.system-anr-pair/v1', 'system_token': focus,
                'app_token': parts[app_title]['token'], 'system_pid': system_pid, 'system_uid': 1000,
                'display_id': 0, 'user': 0, 'geometry': list(geometry),
                'system_frame': parts[SYSTEM_TITLE]['frame'], 'app_frame': parts[app_title]['frame']}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None
