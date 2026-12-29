"""Private Unix-socket protocol shared by the controller and its CLI."""

import json
import os
import socket
import struct
import time

DEFAULT_SOCKET = "/run/xenoid-fleet-control/control.sock"
REQUEST_LIMIT = 262_144
RESULT_LIMIT = 16_777_216
PROXY_SOURCE_LIMIT = 65_536
APK_LIMIT = 250 * 1024 * 1024
STREAM_CHUNK = 128 * 1024
SIZE = struct.Struct("!I")


class ControlError(Exception):
    def __init__(self, message, status=503):
        super().__init__(message)
        self.status = status


def socket_path():
    return os.environ.get("FLEET_CONTROL_SOCKET", DEFAULT_SOCKET)


def recv_exact(connection, size):
    value = bytearray()
    while len(value) < size:
        part = connection.recv(size - len(value))
        if not part:
            raise ControlError("Controller connection ended before its response completed")
        value.extend(part)
    return bytes(value)


def receive(connection, limit):
    (length,) = SIZE.unpack(recv_exact(connection, SIZE.size))
    if length > limit:
        raise ControlError("Controller message exceeded its size limit", 413)
    return recv_exact(connection, length)


def transmit(connection, payload, limit):
    if len(payload) > limit:
        raise ControlError("Controller message exceeded its size limit", 413)
    connection.sendall(SIZE.pack(len(payload)))
    connection.sendall(payload)


def decode(payload):
    try:
        obj = json.loads(payload)
    except (ValueError, UnicodeError) as error:
        raise ControlError("Controller received invalid JSON", 400) from error
    if not isinstance(obj, dict):
        raise ControlError("Controller expected a JSON object", 400)
    return obj


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def read_answer(connection):
    answer = decode(receive(connection, RESULT_LIMIT))
    if answer.get("ok") is not True:
        raise ControlError(answer.get("error", "Controller operation failed"), answer.get("status", 503))
    return answer


def request(method, parameters, stream=None):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(50)
            connection.connect(socket_path())
            transmit(connection, encode({"method": method, "parameters": parameters}), REQUEST_LIMIT)
            answer = read_answer(connection)
            if stream is not None:
                if answer.get("type") != "upload":
                    raise ControlError("Controller did not accept the APK stream")
                remaining = parameters["size"]
                deadline = time.monotonic() + 300
                while remaining:
                    if time.monotonic() >= deadline:
                        raise ControlError("APK upload to the controller timed out", 408)
                    chunk = stream.read(min(STREAM_CHUNK, remaining))
                    if not chunk:
                        raise ControlError("APK data ended before its declared size", 400)
                    connection.sendall(chunk)
                    remaining -= len(chunk)
                answer = read_answer(connection)
            if answer.get("type") == "png":
                return receive(connection, RESULT_LIMIT)
            return answer.get("result")
    except OSError as error:
        raise ControlError("Cannot reach the local Fleet controller. Check its service and socket access.") from error
