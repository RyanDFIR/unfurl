"""Tests for the INKY link-protection parser.

Every value here is synthetic, built to the observed formats.
"""
import base64
import json
import unittest
import zlib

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


class TestInky(unittest.TestCase):

    KEY = 'exampleteam/recipient@example.com/0123456789abcdef0123456789abcdef/1700000000.123'

    def _h_token(self, payload):
        data = base64.urlsafe_b64encode(zlib.compress(json.dumps(payload).encode())).decode().rstrip('=')
        return f'h.{data}.MEUCIQ'

    def test_h_token_is_decoded(self):
        payload = {'url': 'https://example.org/landing', 'k': self.KEY, 'e': 'sender@example.net',
                   'd': 'example.net', 'tl': 1}
        test = _run('https://shared.outlook.inky.com/link?domain=example.org&t=' + self._h_token(payload))
        t = _pair(test, 't')
        self.assertIn('INKY link token', _child_values(test, t))
        decoded = next(n for n in _children(test, t) if n.data_type == 'string')
        self.assertEqual(payload, json.loads(decoded.value))
        self.assertTrue(_has(test, data_type='url', value='https://example.org/landing'))
        self.assertIn('Sender email address (suspected)', _labels(test))
        self.assertIn('Threat level', _labels(test))

    def test_key_is_split(self):
        payload = {'url': 'https://example.org/', 'k': self.KEY, 'e': 'a@example.net', 'd': 'example.net'}
        test = _run('https://shared.outlook.inky.com/link?domain=example.org&t=' + self._h_token(payload))
        self.assertIn('INKY team: exampleteam', _labels(test))
        self.assertTrue(_has(test, data_type='string', value='recipient@example.com'))
        self.assertTrue(_has(test, data_type='epoch-seconds', value=1700000000))
        self.assertTrue(_has(test, data_type='timestamp.epoch-seconds', value='2023-11-14 22:13:20+00:00'))

    def test_details_id_is_split(self):
        test = _run('https://shared.outlook.inky.com/details?id=' + _b64(self.KEY))
        self.assertIn('INKY team: exampleteam', _labels(test))

    def test_bad_token_does_not_crash(self):
        test = _run('https://shared.outlook.inky.com/link?domain=example.org&t=h.not-zlib.MEUCIQ')
        self.assertIn('INKY link token', _child_values(test, _pair(test, 't')))
