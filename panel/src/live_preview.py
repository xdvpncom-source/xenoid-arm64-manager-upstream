"""Small, identity-bound screenshots for the panel's fleet grid."""
import base64
import json
import logging
import math
from pathlib import Path
import struct
import time

from jobs import (CONTAINER_ID, INSTANCE_ID, RESOURCE_TAG, InputError, MAX_DEVICE,
                  integer, registry_matches)
from remote import RemoteError

HERE = Path(__file__).resolve().parent
REMOTE = (HERE / 'preview_remote.py').read_text()
CONVERTER = (HERE / 'preview_capture.py').read_text()
PNG_START = b'\x89PNG\r\n\x1a\n'
PNG_END = b'\x00\x00\x00\x00IEND\xaeB`\x82'
LOGGER = logging.getLogger(__name__)


def device_ids(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 6:
        raise InputError('Select between one and six devices for each preview batch')
    result = [integer(value, 'device_id', 1, MAX_DEVICE) for value in values]
    if len(set(result)) != len(result):
        raise InputError('A device may occur only once in a preview batch')
    return result


def binding(device):
    row = {'device_id': device['id']}
    for key, pattern in (('container_id', CONTAINER_ID), ('instance_id', INSTANCE_ID),
                         ('resource_tag', RESOURCE_TAG)):
        value = device.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise InputError('Refresh the device inventory before requesting its preview', 409)
        row[key] = value
    return row


def preview(controller, data):
    host_id = integer(data.get('host_id'), 'host_id', 1, MAX_DEVICE)
    ids = device_ids(data.get('device_ids'))
    if not controller.shots.acquire(blocking=False):
        raise InputError('All frame capture slots are busy', 429)
    lock = controller.jobs.host_lock(host_id)
    locked = False
    try:
        locked = lock.acquire(timeout=2)
        if not locked:
            raise InputError('Host operations are active. Retry the preview after they finish.', 409)
        host = controller.storage.get_host(host_id, private=True)
        if host is None:
            raise InputError('Registered SSH host was not found', 404)
        inventory = {item['id']: item for item in host['devices']}
        if any(device_id not in inventory for device_id in ids):
            raise InputError('A requested device is absent from the host inventory', 404)
        devices, errors = [], []
        for device_id in ids:
            device = inventory[device_id]
            row = binding(device)
            if device.get('status') != 'running':
                errors.append(dict(row, error='دستگاه روشن نیست.'))
            else:
                devices.append(row)
        if devices:
            ssh = controller.pool.get(host)
            current = controller.live_registry(host_id, ssh)
            valid = []
            for row in devices:
                name = 'phone-' + str(row['device_id'])
                matches = [item for item in current if item['instanceName'] == name]
                if (len(matches) != 1 or not registry_matches(matches[0], name, row['instance_id'],
                                                               row['resource_tag'])):
                    errors.append(dict(row, error='هویت دستگاه تغییر کرده؛ فهرست را تازه کنید.'))
                else:
                    valid.append(row)
            devices = valid
            if devices:
                rpc_started = time.monotonic()
                result = ssh.root(['python3', '-c', REMOTE],
                                  stdin=json.dumps({'devices': devices, 'converter': CONVERTER}).encode(),
                                  timeout=40, capture=8_100_000)
                rpc_elapsed = time.monotonic() - rpc_started
                stage = 'response_json'
                try:
                    payload = json.loads(result.stdout)
                    stage = 'response_count_or_exit'
                    frames = payload['frames']
                    expected = {row['device_id']: row for row in devices}
                    if result.code or not isinstance(frames, list) or len(frames) != len(expected):
                        raise ValueError()
                    returned = set()
                    now = time.time()
                    for frame in frames:
                        stage = 'device_runtime_binding'
                        device_id = frame['device_id']
                        if device_id in returned or device_id not in expected:
                            raise ValueError()
                        returned.add(device_id)
                        if any(frame.get(key) != value for key, value in expected[device_id].items()):
                            raise ValueError()
                        if 'error' in frame:
                            stage = 'device_error_shape'
                            if set(frame) != {*expected[device_id], 'error'} or not isinstance(frame['error'], str):
                                raise ValueError()
                            continue
                        stage = 'png_base64'
                        png = base64.b64decode(frame['png_base64'], validate=True)
                        stage = 'png_header_or_age'
                        age = frame['capture_age_seconds']
                        if (not png.startswith(PNG_START) or not png.endswith(PNG_END)
                                or not 45 <= len(png) <= 1_000_000 or png[8:16] != b'\0\0\0\rIHDR'
                                or type(age) not in (int, float) or not math.isfinite(age) or not 0 <= age <= 120):
                            raise ValueError()
                        width, height = struct.unpack('>II', png[16:24])
                        stage = 'png_dimensions'
                        if (not 1 <= width <= 640 or not 1 <= height <= 640
                                or (frame.get('width'), frame.get('height')) != (width, height)):
                            raise ValueError()
                        # A conservative lower bound includes the full RPC time,
                        # so slow transport cannot make the frame look fresher.
                        # Remote host wall-clock skew also cannot affect its age.
                        frame['captured_at'] = now - frame.pop('capture_age_seconds') - rpc_elapsed
                except (ValueError, KeyError, TypeError, UnicodeError) as error:
                    LOGGER.warning('Preview validation failed: host=%s stage=%s exit=%s stdout_bytes=%s stderr_bytes=%s exception=%s',
                                   host_id, stage, result.code, len(result.stdout), len(result.stderr), type(error).__name__)
                    raise InputError('No complete preview batch was returned. Retry at the next interval.', 502) from error
                errors.extend(frames)
        return {'host_id': host_id, 'frames': errors, 'interval_seconds': 10}
    except RemoteError as error:
        raise InputError(str(error), 502) from error
    finally:
        if locked:
            lock.release()
        controller.shots.release()
