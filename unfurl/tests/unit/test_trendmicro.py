"""Tests for the Trend Micro link-protection parser.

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


class TestTrendMicro(unittest.TestCase):

    CAS = ('https://cas5-0-urlprotect.trendmicro.com/wis/clicktime/v1/query?'
           'url=https%3a%2f%2fexample.com%2fpage%3fid%3d7'
           '&umid=0c2488f0-dc1e-11f0-90f0-0123456789ab&rct=1766068205'
           '&auth=' + 'a' * 40 + '-' + 'b' * 40)

    def test_fields_are_labeled(self):
        test = _run(self.CAS)
        expected = {
            'url': 'Original link (wrapped by Trend Micro)',
            'umid': 'Trend Micro message ID',
            'rct': 'Time the link was rewritten (suspected)',
            'auth': 'Link signature (suspected)',
        }
        for key, label in expected.items():
            self.assertIn(label, _child_values(test, _pair(test, key)), key)

    def test_original_link_and_time_are_decoded(self):
        test = _run(self.CAS)
        self.assertTrue(_has(test, data_type='url', value='https://example.com/page?id=7'))
        self.assertTrue(_has(test, data_type='timestamp.epoch-seconds', value='2025-12-18 14:30:05+00:00'))

    def test_v1_umid_is_still_decoded(self):
        # A Cloud App Security time-based umid is a real UUID, so its time is decoded.
        test = _run(self.CAS)
        self.assertTrue(_has(test, data_type='uuid-parsed', label='Version 1 UUID is based on time and MAC address'))

    def test_appliance_umid_is_not_read_as_v1_uuid(self):
        # Upper case, third group ending in 06, version digit 1 by chance.
        url = ('https://imsva91-ctp.trendmicro.com/wis/clicktime/v1/query?url=https%3a%2f%2fexample.com'
               '&umid=D00DFEED-2C25-1A06-8000-0123456789AB&auth=' + 'c' * 40 + '-' + 'd' * 40)
        test = _run(url)
        self.assertIn('Not a standard UUID (Trend Micro appliance message ID)', _labels(test))
        self.assertFalse(any(n.data_type == 'uuid-parsed' for n in test.nodes.values()))
        self.assertFalse(any(n.data_type == 'timestamp.uuid-time' for n in test.nodes.values()))

    def test_appliance_umid_note_for_every_version_digit(self):
        # Digits 1-8 get a 'uuid' child from parse_uuid; 0 and 9-F do not. Either way the
        # note appears exactly once, on the umid pair.
        for digit in '019F':
            url = ('https://imsva91-ctp.trendmicro.com/wis/clicktime/v1/query?url=https%3a%2f%2fexample.com'
                   f'&umid=D00DFEED-2C25-{digit}A06-8000-0123456789AB')
            test = _run(url)
            notes = [n for n in test.nodes.values()
                     if n.value == 'Not a standard UUID (Trend Micro appliance message ID)']
            self.assertEqual(1, len(notes), digit)
            self.assertEqual(_pair(test, 'umid').node_id, notes[0].parent_id, digit)

    def test_appliance_layout_off_trendmicro_is_untouched(self):
        test = _run('https://example.com/?umid=D00DFEED-2C25-1A06-8000-0123456789AB')
        self.assertNotIn('Not a standard UUID (Trend Micro appliance message ID)', _labels(test))
        self.assertTrue(any(n.data_type == 'uuid-parsed' for n in test.nodes.values()))

    def test_other_trendmicro_pages_are_ignored(self):
        test = _run('https://www.trendmicro.com/en_us/search.html?url=https%3a%2f%2fexample.com')
        self.assertNotIn('Original link (wrapped by Trend Micro)', _labels(test))
