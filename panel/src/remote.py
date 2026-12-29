"""Authenticated, host-key-pinned SSH transport for registered inventory."""

import base64
import hashlib
import hmac
import select
import shlex
import threading
import time
from dataclasses import dataclass
from io import StringIO

import paramiko
from cryptography.exceptions import UnsupportedAlgorithm


class RemoteError(Exception):
    pass


class Cancelled(RemoteError):
    pass


def key_fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def private_key(value, passphrase):
    for key_type in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return key_type.from_private_key(StringIO(value), password=passphrase)
        except (paramiko.SSHException, UnsupportedAlgorithm, TypeError, ValueError, EOFError, OSError):
            continue
    raise RemoteError("Cannot load the SSH private key. Use a supported OpenSSH or PEM key with its passphrase.")


class PinnedHostKey(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected
        self.seen = None

    def missing_host_key(self, client, hostname, key):
        del client, hostname
        self.seen = key_fingerprint(key)
        if self.expected and not hmac.compare_digest(self.expected, self.seen):
            raise RemoteError("SSH host key does not match the registered fingerprint")


@dataclass
class Result:
    code: int
    stdout: bytes
    stderr: bytes


class Connection:
    def __init__(self, host, storage):
        self.password = host.get("password")
        identity = host.get("identity")
        key = private_key(identity, host.get("identity_passphrase")) if identity is not None else None
        self.client = paramiko.SSHClient()
        policy = PinnedHostKey(host["host_key_fingerprint"])
        self.client.set_missing_host_key_policy(policy)
        try:
            self.client.connect(
                host["hostname"], port=host["port"], username=host["username"], password=self.password, pkey=key,
                allow_agent=False, look_for_keys=False, timeout=10, banner_timeout=12, auth_timeout=15,
                channel_timeout=12,
            )
            if not policy.seen:
                raise RemoteError("SSH did not present a verifiable host key")
            storage.pin_host(host["id"], policy.seen)
            self.client.get_transport().set_keepalive(20)
        except (OSError, paramiko.SSHException, RuntimeError, RemoteError) as error:
            self.close()
            if isinstance(error, (RemoteError, RuntimeError)):
                raise RemoteError(str(error)) from error
            if isinstance(error, paramiko.AuthenticationException):
                method = "private-key" if key is not None else "password"
                raise RemoteError(f"SSH {method} authentication failed") from error
            raise RemoteError(f"SSH connection failed: {type(error).__name__}") from error
        self.sudo_needs_password = None
        self.sudo_lock = threading.Lock()

    def alive(self):
        transport = self.client.get_transport()
        return bool(transport and transport.is_active() and transport.is_authenticated())

    def close(self):
        self.client.close()

    def exec(self, command, *, timeout=120, capture=8_000_000, cancelled=None, log=None, stdin=None):
        transport = self.client.get_transport()
        if not transport or not transport.is_active():
            raise RemoteError("SSH connection closed")
        try:
            channel = transport.open_session(timeout=12)
        except (OSError, paramiko.SSHException) as error:
            raise RemoteError("Could not open an SSH command channel") from error
        channel.settimeout(10)
        stdout = bytearray()
        stderr = bytearray()
        deadline = time.monotonic() + timeout
        try:
            channel.exec_command(command)
            if stdin:
                channel.sendall(stdin)
            channel.shutdown_write()
            while True:
                if cancelled is not None and cancelled.is_set():
                    raise Cancelled("Cancelled locally. Check the remote host for any step already in progress.")
                if time.monotonic() >= deadline:
                    raise RemoteError(f"SSH exceeded its {timeout:g}-second deadline. Remote completion was not confirmed.")
                for ready, receive, buffer in (
                    (channel.recv_ready, channel.recv, stdout),
                    (channel.recv_stderr_ready, channel.recv_stderr, stderr),
                ):
                    if ready():
                        chunk = receive(32768)
                        if log:
                            log(chunk)
                        if capture is not None:
                            if len(buffer) + len(chunk) > capture:
                                raise RemoteError("SSH command output exceeded the capture limit")
                            buffer.extend(chunk)
                # SSH exit-status and EOF are independent messages. The server
                # may report process exit before its final stdout/stderr arrives.
                if channel.closed and not channel.eof_received:
                    raise RemoteError("SSH channel closed before complete output was confirmed.")
                if (channel.exit_status_ready() and channel.eof_received
                        and not (channel.recv_ready() or channel.recv_stderr_ready())):
                    return Result(channel.recv_exit_status(), bytes(stdout), bytes(stderr))
                if not (channel.recv_ready() or channel.recv_stderr_ready()):
                    select.select([channel], [], [], 0.15)
        except (OSError, paramiko.SSHException) as error:
            raise RemoteError("SSH ended unexpectedly. Remote completion was not confirmed.") from error
        finally:
            channel.close()

    def upload(self, local_path, remote_path, check_cancelled, timeout=900):
        transport = self.client.get_transport()
        if not transport or not transport.is_active():
            raise RemoteError("SSH connection closed before file transfer")
        channel = None
        deadline = time.monotonic() + timeout

        def progress(_sent, _total):
            check_cancelled()
            if time.monotonic() > deadline:
                raise RemoteError("File transfer exceeded its SSH deadline")

        try:
            check_cancelled()
            channel = transport.open_session(timeout=12)
            channel.settimeout(20)
            channel.invoke_subsystem("sftp")
            with paramiko.SFTPClient(channel) as sftp:
                sftp.put(str(local_path), remote_path, callback=progress, confirm=True)
        except (OSError, paramiko.SSHException) as error:
            raise RemoteError("Could not transfer the file over SSH SFTP") from error
        finally:
            if channel is not None:
                channel.close()

    def root(self, arguments, **options):
        with self.sudo_lock:
            if self.sudo_needs_password is None:
                result = self.exec("sudo -n -H -- true", timeout=15, cancelled=options.get("cancelled"))
                self.sudo_needs_password = result.code != 0
        if self.sudo_needs_password:
            if self.password is None:
                raise RemoteError("Key-authenticated Fleet operations require root or passwordless sudo on the SSH host")
            stdin = options.pop("stdin", None)
            return self.exec(
                shlex.join(["sudo", "-S", "-p", "", "-H", "--", *arguments]),
                stdin=(self.password + "\n").encode() + (stdin or b""), **options,
            )
        return self.exec(shlex.join(["sudo", "-n", "-H", "--", *arguments]), **options)


class ConnectionPool:
    def __init__(self, storage):
        self.storage = storage
        self.connections = {}
        self.locks = {}
        self.guard = threading.Lock()

    def lock(self, host_id):
        with self.guard:
            return self.locks.setdefault(host_id, threading.Lock())

    def get(self, host):
        host_id = host["id"]
        with self.lock(host_id):
            connection = self.connections.get(host_id)
            if connection is None or not connection.alive():
                if connection is not None:
                    connection.close()
                if self.storage.get_host(host_id) is None:
                    raise RemoteError("SSH host registration was removed")
                connection = Connection(host, self.storage)
                self.connections[host_id] = connection
            return connection

    def forget(self, host_id):
        with self.lock(host_id):
            connection = self.connections.pop(host_id, None)
            if connection is not None:
                connection.close()
