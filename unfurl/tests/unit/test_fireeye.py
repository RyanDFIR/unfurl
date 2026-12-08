"""Tests for the FireEye link-protection parser.

Every value here is synthetic, built to the observed formats.
"""
import base64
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


class TestFireEye(unittest.TestCase):

    @staticmethod
    def _key(mask, seconds, customer, device, signature='0123456789abcdef'):
        return f'{mask:08x}-{mask ^ seconds:08x}-{mask ^ customer:08x}-{device}-{signature}'

    def test_appliance_key_is_decoded(self):
        key = self._key(0x13572468, 1600000000, 0x1234, '0cc47a000001')
        test = _run(f'https://protect2.fireeye.com/v1/url?k={key}&q=1&e=00000000-0000-4000-8000-000000000000'
                    '&u=https%3A%2F%2Fexample.com%2F')
        k = _pair(test, 'k')
        self.assertIn('FireEye link key', _child_values(test, k))
        self.assertTrue(_has(test, data_type='epoch-seconds', value=1600000000))
        self.assertTrue(_has(test, data_type='timestamp.epoch-seconds', value='2020-09-13 12:26:40+00:00'))
        self.assertIn('Customer ID (suspected): 00001234', _child_values(test, k))
        self.assertTrue(_has(test, data_type='mac-address', value='0c:c4:7a:00:00:01'))
        self.assertTrue(_has(test, data_type='url', value='https://example.com/'))

    def test_cloud_key_is_decoded(self):
        key = self._key(0x2468ace0, 1630000000, 0x99, 'EDUSW2'.encode().hex())
        test = _run(f'https://protect2.fireeye.com/url?k={key}&u=https://example.com/')
        self.assertIn('Cloud deployment: EDUSW2', _child_values(test, _pair(test, 'k')))
        self.assertFalse(any(n.data_type == 'mac-address' for n in test.nodes.values()))

    def test_fragment_pairs_are_ignored(self):
        key = self._key(0x13572468, 1600000000, 0x1234, '0cc47a000001')
        test = _run(f'https://protect2.fireeye.com/page#k={key}&u=https://example.com/')
        self.assertNotIn('FireEye link key', _labels(test))
        self.assertFalse(any(n.data_type == 'mac-address' for n in test.nodes.values()))

    def test_other_hosts_are_ignored(self):
        test = _run('https://example.com/url?k=13572468-4d8f1c68-1357365c-0cc47a000001-0123456789abcdef')
        self.assertNotIn('FireEye link key', _labels(test))
