"""Verify fresh provisioning without a real endpoint, host or Android device."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PANEL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PANEL / 'network'))
import sync


class Registry(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root / 'config'
        self.cfg.mkdir()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        (self.cfg / 'registry.key').write_bytes(key.private_bytes_raw())
        (self.cfg / 'registry.pub').write_bytes(key.public_key().public_bytes_raw())
        self.rows = [{'id': 1, 'checked': 'a' * 64, 'digest': 'b' * 64, 'proxy': True}]
        self.service = SimpleNamespace(SLOTS={1: (1,)}, scan=lambda *a, **k: {1: {'items': self.rows}})
        self.endpoint = 'https://registry.invalid/test'
        self.sent = []

    def step(self):
        return sync.synchronize(self.service, self.root, self.cfg, lambda u, b: self.sent.append((u, b)))

    def test_signed_local_never_claims_external_ack(self):
        self.assertEqual(self.step()['state'], 'local')
        signed = base64.b64decode(json.loads((self.root / 'local.json').read_text())['signed'])
        pub = Ed25519PublicKey.from_public_bytes((self.cfg / 'registry.pub').read_bytes())
        pub.verify(signed[:64], signed[64:])
        self.assertEqual(json.loads(signed[64:])['slots'], {'1:1': 'b' * 64})
        self.assertFalse((self.root / 'cache.json').exists())
        self.assertFalse(self.sent)

    def test_expiry_duplicate_and_revocation(self):
        old = {'1:1': dict(digest='b' * 64, checked='a' * 64, seen=1)}
        current = lambda data, now: sync.reconcile({1: [1]}, old, data, now)[0]
        self.assertEqual(current({}, 900), old)
        self.assertFalse(current({}, 901))
        self.assertFalse(current({1: {'items': [{'id': 1, 'error': 'apk-binding'}]}}, 2))
        with self.assertRaises(ValueError):
            sync.reconcile({1: (1, 2)}, {}, {1: {'items': self.rows + [dict(self.rows[0], id=2)]}}, 1)

    def test_remote_ack_rejection_and_mode_change(self):
        (self.cfg / 'network-url').write_text(self.endpoint)
        def reject(*args):
            raise OSError()
        with self.assertRaises(OSError):
            sync.synchronize(self.service, self.root, self.cfg, reject)
        cache = self.root / 'cache.json'
        self.assertFalse(json.loads(cache.read_text())['active'])
        for _ in range(2):
            self.assertTrue(self.step()['active'])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0][0], self.endpoint)
        self.assertEqual(json.loads(cache.read_text())['published'], {'1:1': 'b' * 64})
        (self.cfg / 'network-url').unlink()
        self.assertEqual(self.step()['state'], 'local')
        self.assertFalse(json.loads(cache.read_text())['active'])

    def test_pending_then_accepted_and_invalid_receipt(self):
        envelope = b'simulated-message'
        class Response:
            def __init__(self, state, valid=True):
                self.status = 200
                self.headers = {'X-Xenoid-Active': state}
                self.read = lambda n: hashlib.sha256(envelope).hexdigest().encode() if valid else b'no'
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
        with patch.object(sync.urllib.request, 'build_opener') as make, patch.object(sync.time, 'sleep') as sleep:
            make.return_value.open.side_effect = [Response('pending'), Response('yes'), Response('yes', False)]
            sync.send(self.endpoint, envelope)
            sleep.assert_called_once_with(4)
            with self.assertRaises(OSError):
                sync.send(self.endpoint, envelope)

    def test_empty_and_invalid_inputs(self):
        self.service.SLOTS = {}
        self.assertEqual(self.step()['state'], 'idle')
        for bad in ['http://registry.invalid/api', self.endpoint + '?token=sample', 'https://user@registry.invalid/']:
            (self.cfg / 'network-url').write_text(bad)
            with self.assertRaises(ValueError):
                self.step()
        self.assertFalse(self.sent)
