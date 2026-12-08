"""Tests for the Check Point Harmony Email (Avanan) link-protection parser.

Every value here is synthetic, built to the observed formats.
"""
import base64
import struct
import unittest

from unfurl.core import Unfurl


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _pair(test, key):
    return next(n for n in test.nodes.values()
                if n.data_type == 'url.query.pair' and n.key == key)


def _children(test, parent):
    return [n for n in test.nodes.values() if n.parent_id == parent.node_id]


def _child_values(test, parent):
    return [n.value for n in _children(test, parent)]


def _labels(test):
    return [str(n.label) for n in test.nodes.values()]


def _has(test, **kwargs):
    return any(all(getattr(n, k) == v for k, v in kwargs.items()) for n in test.nodes.values())


def _b64(text):
    return base64.b64encode(text.encode()).decode()


class TestCheckPoint(unittest.TestCase):

    MESSAGE = '0123456789abcdef0123456789abcdef'
    SIGNATURE = 'f' * 64

    def _meta(self, tenant='exampletenant', brand='a', version='6', extra=':p:T:N'):
        text = f'ap3:{tenant}:{brand}:o:{self.MESSAGE}:{version}:1a2b:{self.SIGNATURE}{extra}'
        return base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')

    def test_v2_link_is_decoded(self):
        test = _run(f'https://url.avanan.click/v2/___https://example.com/a/b?x=1&y=2___.{self._meta()}')
        self.assertTrue(_has(test, data_type='url', value='https://example.com/a/b?x=1&y=2'))
        for label in ('Deployment: ap3', 'Customer tenant: exampletenant', 'Brand: a',
                      f'Message ID (suspected): {self.MESSAGE}', 'Format version: 6',
                      'Link ID (unknown): 1a2b', f'Signature (suspected): {self.SIGNATURE}'):
            self.assertTrue(_has(test, data_type='descriptor', value=label), label)

    def test_base64_wrapped_v2_link_is_decoded(self):
        inner = f'https://url.avanan.click/v2/___https://example.com/a/b?x=1___.{self._meta()}'
        test = _run('https://example.net/redirect?target=' + _b64(inner))
        self.assertTrue(_has(test, data_type='url', value='https://example.com/a/b?x=1'))
        self.assertTrue(_has(test, data_type='descriptor', value='Customer tenant: exampletenant'))

    def test_metadata_only_gets_field_labels(self):
        # The decoded metadata is not URL data, so no generic parser should act on it.
        test = _run(f'https://url.avanan.click/v2/___https://example.com/___.{self._meta()}')
        meta = next(n for n in test.nodes.values() if n.data_type == 'checkpoint.metadata')
        self.assertTrue(all(n.data_type == 'descriptor' for n in _children(test, meta)))

    def test_metadata_is_shown_decoded_before_its_fields(self):
        test = _run(f'https://url.avanan.click/v2/___https://example.com/___.{self._meta()}')
        meta = next(n for n in test.nodes.values() if n.data_type == 'checkpoint.metadata')
        self.assertTrue(meta.value.startswith('ap3:exampletenant:a:o:'))
        self.assertIn('Customer tenant: exampletenant', _child_values(test, meta))

    def test_collapsed_scheme_is_kept_and_repaired(self):
        meta = self._meta(brand='c', version='7')
        test = _run(f'https://protect.checkpoint.com/v2/r04/___https:/example.com/path___.{meta}')
        found = next(n for n in test.nodes.values() if n.data_type == 'checkpoint.wrapped')
        self.assertEqual('https:/example.com/path', found.value)
        repaired = [n for n in _children(test, found) if n.data_type == 'url']
        self.assertEqual(['https://example.com/path'], [n.value for n in repaired])
        self.assertTrue(_has(test, data_type='descriptor', value='Route: r04'))

    def test_not_a_v2_link(self):
        test = _run('https://url.avanan.click/?domain=https://example.com')
        self.assertFalse(any(n.data_type == 'checkpoint.metadata' for n in test.nodes.values()))

    def test_v1_fernet_link_is_labeled(self):
        payload = b'\x80' + struct.pack('>Q', 1700000000) + b'\x00' * 16 + b'\x01' * 16 + b'\x02' * 32
        token = base64.urlsafe_b64encode(payload).decode()
        test = _run(f'https://av-encrypt-production-1-us.avanan.net/v1/link?id={token}')
        self.assertIn('Avanan link token (Fernet, encrypted)', _child_values(test, _pair(test, 'id')))
