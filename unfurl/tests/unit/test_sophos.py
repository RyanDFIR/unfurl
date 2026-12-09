"""Tests for the Sophos link-protection parser.

Every value here is synthetic, built to the observed formats.
"""
import base64
import unittest
import urllib.parse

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


class TestSophos(unittest.TestCase):

    def _url(self, d='example.com', destination='https://www.example.com/page'):
        params = [
            ('d', d), ('u', _b64(destination)), ('p', 'm'),
            ('i', _b64('5f3a1b2c9d8e7f6a5b4c3d2e')),
            ('t', _b64(base64.b64encode(b'\x00' * 32).decode())),
            ('h', '0123456789ab4def8123456789abcdef'),
            ('s', base64.urlsafe_b64encode(b'\x01SOPHTOCENCRYPTIV' + b'\x00' * 32).decode()),
        ]
        return 'https://eu-west-1.protection.sophos.com/?' + urllib.parse.urlencode(params)

    def test_fields_are_labeled(self):
        test = _run(self._url())
        expected = {
            'd': 'Domain of the original link',
            'u': 'Original link (wrapped by Sophos)',
            'i': 'Sophos customer ID (suspected)',
            't': 'Link token (suspected signature)',
            'h': 'Message ID (suspected)',
            's': 'Encrypted link data',
            'p': 'Unknown parameter',
        }
        for key, label in expected.items():
            self.assertIn(label, _child_values(test, _pair(test, key)), key)

    def test_original_link_is_decoded(self):
        test = _run(self._url())
        self.assertTrue(_has(test, data_type='url', value='https://www.example.com/page'))

    def test_customer_id_time_is_decoded(self):
        test = _run(self._url())
        self.assertTrue(_has(test, data_type='mongo.objectid'))

    def test_domain_mismatch_is_flagged(self):
        test = _run(self._url(d='example.org'))
        self.assertTrue(any(str(v).startswith('Does not match the original link')
                            for v in _child_values(test, _pair(test, 'd'))))

    def test_matching_domain_is_not_flagged(self):
        test = _run(self._url())
        self.assertFalse(any(str(v).startswith('Does not match the original link')
                             for v in _child_values(test, _pair(test, 'd'))))

    def _flags(self, test):
        return [str(v) for v in _child_values(test, _pair(test, 'd'))
                if str(v).startswith(('Does not match the original link', 'Not checked against u'))]

    def test_mailto_domain_is_not_flagged(self):
        test = _run(self._url(d='info@example.com', destination='mailto:info@example.com'))
        self.assertEqual([], self._flags(test))

    def test_escaped_mailto_is_not_flagged(self):
        # No literal "@" in the decoded link, so no host can match by accident.
        test = _run(self._url(d='info@example.com', destination='mailto:info%40example.com'))
        self.assertEqual([], self._flags(test))

    def test_scheme_relative_destination_keeps_its_host(self):
        test = _run(self._url(d='example.com', destination='//other.example.org/path'))
        self.assertEqual(['Does not match the original link\'s host (other.example.org)'], self._flags(test))

    def test_repeated_destination_is_not_compared(self):
        url = self._url() + '&u=' + urllib.parse.quote(_b64('https://other.example.org/'))
        test = _run(url)
        self.assertEqual(['Not checked against u: the link has 2 u values'], self._flags(test))

    def test_escaped_destination_is_still_compared(self):
        # u carries an extra layer of percent escapes ("%3D" for the padding "=").
        twice = urllib.parse.quote(urllib.parse.quote(_b64('https://other.example.org/'), safe=''), safe='')
        url = 'https://eu-west-1.protection.sophos.com/?d=example.com&u=' + twice
        test = _run(url)
        self.assertEqual(['Does not match the original link\'s host (other.example.org)'], self._flags(test))

    def test_undecodable_destination_is_reported(self):
        test = _run('https://eu-west-1.protection.sophos.com/?d=example.com&u=@@@@')
        self.assertEqual(['Not checked against u: u could not be decoded'], self._flags(test))

    def test_older_recipient_email(self):
        url = ('https://us-east-2.protection.sophos.com/?d=example.com&u=' + _b64('https://example.com/')
               + '&e=' + _b64('someone@example.net') + '&h=' + '1' * 32)
        test = _run(url)
        self.assertIn('Recipient email address (older links)', _child_values(test, _pair(test, 'e')))
        self.assertTrue(_has(test, value='someone@example.net'))
