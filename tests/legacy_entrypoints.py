"""Frozen legacy entrypoint assets for historical compatibility tests only.

Current addon tests still load current source. Only requests for the four old
installer/launcher entrypoints use this immutable, local Git snapshot. Missing
history is an error, never a skip or a network fetch. CI fetches full history.
"""
import atexit
from functools import lru_cache
import io
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMIT = '4d6e80441311d50f0d004b2cc62d2a6060416eec'
ENTRYPOINTS = frozenset(('install.sh', 'install-controller.sh',
                         'install-toolchain.sh', 'xenoid-fleet'))
_temporary = None


@lru_cache(maxsize=1)
def legacy_root():
    global _temporary
    result = subprocess.run(['git', '-C', str(ROOT), 'archive', '--format=tar', COMMIT],
                            capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError('Historical entrypoint fixture commit ' + COMMIT +
                           ' is unavailable; fetch full repository history before testing')
    _temporary = tempfile.TemporaryDirectory(prefix='xenoid-legacy-entrypoints-')
    atexit.register(_temporary.cleanup)
    root = Path(_temporary.name).resolve()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:') as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if not parts or member.name.startswith('/') or '..' in parts:
                raise RuntimeError('Unsafe historical fixture path')
            path = root.joinpath(*parts)
            if member.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            total += member.size
            if not member.isreg() or member.size > 16 * 1024 * 1024 or total > 128 * 1024 * 1024:
                raise RuntimeError('Unexpected historical fixture member')
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(archive.extractfile(member).read())
            path.chmod(0o755 if member.mode & 0o111 else 0o644)
    return root


def legacy_entrypoint(name):
    if name not in ENTRYPOINTS:
        raise ValueError('Only frozen legacy entrypoints may use this test fixture')
    return legacy_root() / name
