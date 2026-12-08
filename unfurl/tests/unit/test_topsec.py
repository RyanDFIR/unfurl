import base64
import urllib.parse
from unfurl.core import Unfurl
import unittest

DEST = 'https://www.example.com/news?id=7'
TOKEN = '0123456789abcdef0123456789abcdef01234567'


def _topsec(dest=DEST, host='scanner.topsec.com', bc=False, order=('d', 'r', 'u', 't')):
    values = {'d': '1234', 'r': 'show', 'u': dest, 't': TOKEN}
    params = [(k, values[k]) for k in order]
    if bc:
        params.append(('bc', base64.b64encode(dest.encode()).decode()))
    return f'https://{host}/?' + urllib.parse.urlencode(params)


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _pair(test, key):
    return next(n for n in test.nodes.values() if n.data_type == 'url.query.pair' and n.key == key)


def _child_labels(test, parent):
    return [n.label for n in test.nodes.values() if n.parent_id == parent.node_id]


class TestTopsec(unittest.TestCase):

    def test_fields_are_labelled(self):
        test = _run(_topsec(bc=True))
        expected = {
            'd': 'Topsec customer ID: 1234',
            'r': 'Link mode: show',
            'u': 'Original link (wrapped by Topsec)',
            't': 'Topsec link token',
            'bc': 'Original link (base64 copy)',
        }
        for key, label in expected.items():
            with self.subTest(key=key):
                self.assertIn(label, _child_labels(test, _pair(test, key)))

    def test_parameter_order_does_not_matter(self):
        test = _run(_topsec(order=('t', 'u', 'd', 'r')))
        self.assertIn('Topsec customer ID: 1234', _child_labels(test, _pair(test, 'd')))

    def test_destination_is_unfurled(self):
        test = _run(_topsec())
        self.assertTrue(any(n.data_type == 'url.hostname' and n.value == 'www.example.com'
                            for n in test.nodes.values()))

    def test_nextgen_host(self):
        test = _run(_topsec(host='scanner.nextgen.topsec.com'))
        self.assertIn('Topsec customer ID: 1234', _child_labels(test, _pair(test, 'd')))

    def test_other_hosts_are_not_labelled(self):
        test = _run(_topsec(host='www.example.com'))
        self.assertFalse(any('Topsec' in str(n.label) for n in test.nodes.values()))

    def test_wrapped_inside_another_link(self):
        inner = _topsec()
        outer = 'https://www.example.org/redirect?' + urllib.parse.urlencode({'target': inner})
        test = _run(outer)
        self.assertTrue(any(n.label == 'Topsec customer ID: 1234' for n in test.nodes.values()))

    def test_destination_parameters_are_not_labelled(self):
        dest = 'https://www.example.com/news?d=99&t=abc'
        test = _run(_topsec(dest=dest))
        self.assertFalse(any(n.label == 'Topsec customer ID: 99' for n in test.nodes.values()))


if __name__ == '__main__':
    unittest.main()
