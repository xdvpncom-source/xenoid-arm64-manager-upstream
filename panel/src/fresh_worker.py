"""Install the complete reviewed worker only on fresh Pixel 6 Pro A15 hosts."""
from hashlib import sha256
from pathlib import Path
import json

from remote import RemoteError

ROOT = Path(__file__).resolve().parent
BASE = 'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa'
FINAL = '7cb698076154974379c5114d4799cfe22721a6761120cb448a9b1724b5e4d30e'
BOOT = '19c0093b44db085e282c281f541ac53f687d447c36182ebda86a9645ae2f53f0'
GRAPHICS = {
    '79c3323514487e692f124abb5eb7ec028e0b37358f3b0fc152a7d83b9122b30e',
    '6aa2d60127f297b380c820dfab1aaec9e9de712ef2a94bb07f6504e662b410c7',
}
EXTRAS = ('worker_input.py', 'waiting_input.py', 'system_contract.py', 'system_anr_close.py')


def digest(value):
    return sha256(value.encode()).hexdigest()


def compose(files):
    """Use the exact original hooks. No host IDs or predecessor receipts are imported."""
    worker = files['script_host.py']
    if digest(worker) != BASE or digest(files['qa_graphics.py']) not in GRAPHICS:
        raise RemoteError('Fresh worker requires the official Pixel 6 Pro A15 runtime')
    helpers = {name: (ROOT / name).read_text(encoding='utf-8') for name in EXTRAS}
    if digest(helpers['worker_input.py']) != BOOT:
        raise RemoteError('Unrecognized boot recovery helper')
    import worker_input as boot
    hook = boot.HOOK_TEMPLATE.replace('@HELPER_SHA@', BOOT).replace('@BASE_SHA@', BASE)
    worker = worker.replace(boot.ORIGINAL_CALL, boot.HOOK_CALL, 1)
    worker = worker.replace('def supervisor(', hook + 'def supervisor(', 1)
    worker = worker.replace('def run_iteration(', boot.GENERIC_LOADER + 'def run_iteration(', 1)
    worker = worker.replace(boot.GENERIC_ANCHOR, boot.GENERIC_CALL + boot.GENERIC_ANCHOR, 1)
    if digest(worker) != FINAL or boot.original_worker(worker, BOOT) != BASE:
        raise RemoteError('Composed recovery worker differs from the release')
    return {**files, **helpers, 'script_host.py': worker}


def stage(ssh, files, *, policy=None):
    result = compose(files)
    pins = json.loads((ROOT / 'native-pins.json').read_bytes())
    actual = {name: digest(raw) for name, raw in result.items()}
    if actual not in pins:
        raise RemoteError('Unexpected helper set for Pixel 6 Pro A15')
    code = (ROOT / 'fresh_install.py').read_text(encoding='utf-8')
    request = {'files': result, 'policy': policy}
    reply = ssh.root(['python3', '-IB', '-c', code, json.dumps(actual)],
                     stdin=json.dumps(request, allow_nan=False).encode(), timeout=35, capture=4096)
    if reply.code or reply.stdout.strip() != FINAL.encode():
        raise RemoteError('Could not verify the fresh worker. Existing or changed installations require separate review.')
