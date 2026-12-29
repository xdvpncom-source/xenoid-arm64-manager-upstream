"""Ephemeral host-side batch capture. No files or device settings are written."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import re
import shlex
import struct
import subprocess
import sys
import time

PNG_START = b'\x89PNG\r\n\x1a\n'
PNG_END = b'\x00\x00\x00\x00IEND\xaeB`\x82'
SHAPES = {'container_id': r'[0-9a-f]{64}',
          'instance_id': r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',
          'resource_tag': r'[0-9a-f]{12}'}
FORMAT = '{{json .Id}}|{{json .State.Running}}|{{json .State.Paused}}|{{json .State.Pid}}|{{json .State.StartedAt}}|{{json .Image}}|{{json (index .Config.Labels "dev.xenoid.owner")}}|{{json (index .Config.Labels "dev.xenoid.schema")}}|{{json (index .Config.Labels "dev.xenoid.instance_id")}}|{{json (index .Config.Labels "dev.xenoid.resource_tag")}}|{{json (index .Config.Labels "dev.xenoid.instance_name")}}'


def identity(row):
    result = subprocess.run(['docker', 'inspect', '--type=container', '--format', FORMAT,
                             row['container_id']], capture_output=True, timeout=4)
    if result.returncode:
        raise ValueError('device_runtime_unavailable')
    fields = [json.loads(part) for part in result.stdout.decode().strip().split('|')]
    if (len(fields) != 11 or fields[:3] != [row['container_id'], True, False]
            or type(fields[3]) is not int or fields[3] <= 0
            or fields[6:] != ['xenoid', '1', row['instance_id'], row['resource_tag'],
                              'phone-' + str(row['device_id'])]):
        raise ValueError('device_runtime_identity_changed')
    return fields


def checked_edge(value):
    if type(value) is not int or not 64 <= value <= 640:
        raise ValueError('preview_edge_invalid')
    return value


def capture(row, converter, max_edge=320):
    max_edge = checked_edge(max_edge)
    answer = dict(row)
    try:
        before = identity(row)
        # Both producer and complete pipeline have host-enforced deadlines.
        # The converter is passed in RAM, never installed in the guest/host.
        pipeline = shlex.join(['docker', 'exec', row['container_id'], 'timeout', '-s', 'KILL',
                               '8', 'screencap']) + ' | ' + shlex.join(
                                   ['python3', '-c', converter, str(max_edge)])
        captured_at = time.monotonic()
        result = subprocess.run(['timeout', '-s', 'KILL', '12', 'bash', '-o', 'pipefail', '-c',
                                 pipeline], capture_output=True, timeout=15)
        frame = result.stdout
        if (result.returncode or not frame.startswith(PNG_START) or not frame.endswith(PNG_END)
                or not 45 <= len(frame) <= 1_000_000 or frame[8:16] != b'\0\0\0\rIHDR'):
            raise ValueError('device_preview_capture_failed')
        width, height = struct.unpack('>II', frame[16:24])
        if not (1 <= width <= max_edge and 1 <= height <= max_edge):
            raise ValueError('device_preview_dimensions_invalid')
        if identity(row) != before:
            raise ValueError('device_runtime_changed_during_capture')
        answer.update(capture_started_monotonic=captured_at, width=width, height=height,
                      png_base64=base64.b64encode(frame).decode('ascii'))
    except (ValueError, OSError, subprocess.TimeoutExpired, UnicodeError, struct.error):
        # Do not return subprocess stderr, environment, paths, or command text.
        answer['error'] = 'تصویر تازه دریافت نشد؛ دستگاه در حال تغییر یا پاسخ‌گویی است.'
    return answer


def run(request):
    if (not isinstance(request, dict) or not {'devices', 'converter'} <= set(request)
            or set(request) - {'devices', 'converter', 'max_edge', 'single_png'}):
        raise ValueError('preview_request_invalid')
    rows, converter = request['devices'], request['converter']
    single_png = request.get('single_png', False)
    if type(single_png) is not bool:
        raise ValueError('preview_mode_invalid')
    max_edge = checked_edge(request.get('max_edge', 480 if single_png else 320))
    if (not isinstance(rows, list) or not 1 <= len(rows) <= 6
            or single_png and len(rows) != 1
            or not isinstance(converter, str) or len(converter) > 32768):
        raise ValueError('preview_request_invalid')
    ids = []
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {'device_id', *SHAPES} or type(row['device_id']) is not int
                or not 1 <= row['device_id'] <= (1 << 53) - 1
                or any(not isinstance(row[key], str) or re.fullmatch(pattern, row[key]) is None
                       for key, pattern in SHAPES.items())):
            raise ValueError('preview_identity_invalid')
        ids.append(row['device_id'])
    if len(set(ids)) != len(ids):
        raise ValueError('preview_device_duplicate')
    with ThreadPoolExecutor(max_workers=1) as executor:
        frames = list(executor.map(lambda row: capture(row, converter, max_edge), rows))
    if single_png:
        if 'error' in frames[0]:
            raise ValueError('device_preview_capture_failed')
        return base64.b64decode(frames[0]['png_base64'], validate=True)
    completed = time.monotonic()
    for frame in frames:
        if 'error' not in frame:
            frame['capture_age_seconds'] = completed - frame.pop('capture_started_monotonic')
    return {'frames': frames}


def main():
    try:
        raw = sys.stdin.buffer.read(131073)
        if len(raw) > 131072:
            raise ValueError('preview_request_too_large')
        result = run(json.loads(raw))
        if isinstance(result, bytes):
            sys.stdout.buffer.write(result)
            sys.stdout.buffer.flush()
        else:
            print(json.dumps(result, separators=(',', ':')))
        return 0
    except Exception:
        # A failed single capture must not leak its command or runtime details.
        print(json.dumps({'error': 'device_preview_capture_failed'}, separators=(',', ':')),
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
