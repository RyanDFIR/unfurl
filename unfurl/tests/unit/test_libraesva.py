"""Tests for the Libraesva link-protection parser.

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


class TestLibraesva(unittest.TestCase):

    DIGITS = '0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz'

    def _encode(self, n, base, width):
        out = ''
        while n:
            n, r = divmod(n, base)
            out = self.DIGITS[r] + out
        return out.rjust(width, '0')

    def _queue_id(self, seconds, microseconds, inode):
        return self._encode(seconds, 52, 6) + self._encode(microseconds, 52, 4) + 'z' + self._encode(inode, 51, 1)

    def test_fields_are_labeled_and_queue_id_dated(self):
        queue_id = self._queue_id(1780000000, 123456, 1835073)
        test = _run('https://urlsand.esvalabs.com/?u=https%3A%2F%2Fexample.com%2F&e=0a1b2c3d&h=4e5f6a7b'
                    f'&f=y&p=n&m={queue_id}')
        for key, label in (('u', 'Original link (wrapped by Libraesva)'), ('e', 'Message ID (suspected)'),
                           ('h', 'Link signature (suspected)'), ('m', 'Postfix queue ID')):
            self.assertIn(label, _child_values(test, _pair(test, key)), key)
        self.assertTrue(_has(test, data_type='epoch-microseconds', value=1780000000123456))
        self.assertTrue(_has(test, data_type='timestamp.epoch-microseconds',
                             value='2026-05-28 20:26:40.123456+00:00'))
        self.assertIn('Queue file inode: 1835073', _labels(test))

    def test_bad_queue_id_is_only_labeled(self):
        test = _run('https://urlsand.esvalabs.com/?u=https%3A%2F%2Fexample.com%2F&m=AEIOUaeiouzzzz')
        self.assertIn('Postfix queue ID', _child_values(test, _pair(test, 'm')))
        self.assertFalse(any(n.data_type == 'epoch-microseconds' for n in test.nodes.values()))


if __name__ == '__main__':
    unittest.main()
