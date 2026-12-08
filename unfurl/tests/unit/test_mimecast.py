import base64
import json
import zlib
from unfurl.core import Unfurl
import unittest


def _redirect_token(payload, ensure_ascii=True):
    raw = json.dumps(payload, separators=(',', ':'), ensure_ascii=ensure_ascii).encode('utf-8')
    return base64.urlsafe_b64encode(zlib.compress(raw)).decode().rstrip('=')


REDIRECT_PAYLOAD = {
    'rcpt': 'recipient@example.com', 'rt': 2, 'pac': 'CUSA00X0', 'esid': 1234567890,
    'ip': '192.0.2.10', 'customercode': 'CUSA00X0', 'pid': 73,
    'sndr': 'sender@example.org', 'region': 'protect-us.mimecast.com',
    'subj': 'Quarterly report', 'url': 'https://example.com/report?id=7',
    'et': 'ER_US000-00_CUSA00X0_20170801_23_1234567890'}


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _children(test, node):
    return [n for n in test.nodes.values() if n.parent_id == node.node_id]


def _child_values(test, node):
    return [n.value for n in _children(test, node)]


def _node(test, data_type, key=None, value=None):
    return next(n for n in test.nodes.values()
                if n.data_type == data_type
                and (key is None or n.key == key)
                and (value is None or n.value == value))


def _host(test):
    root = _node(test, 'url')
    return next(n for n in _children(test, root) if n.data_type == 'url.hostname')


class TestMimecast(unittest.TestCase):

    def test_new_host_region_and_link_id(self):
        test = _run('https://url.uk.m.mimecastprotect.com/s/AbCdCxYz12345678abcdtEfGh'
                    '?domain=example.com')
        host_children = _child_values(test, _host(test))
        self.assertIn('Matches Mimecast URL Protect link format', host_children)
        self.assertIn('Mimecast region: United Kingdom (uk)', host_children)

        segment = _node(test, 'url.path.segment', key=2)
        self.assertIn('Mimecast URL Protect link ID', _child_values(test, segment))

    def test_lowercased_link_id_is_flagged(self):
        test = _run('https://url.us.m.mimecastprotect.com/s/abcdcxyz12345678abcdtefgh'
                    '?domain=example.com')
        segment = _node(test, 'url.path.segment', key=2)
        self.assertIn('Link ID looks lowercased (altered copy?)', _child_values(test, segment))

        test = _run('https://url.us.m.mimecastprotect.com/s/AbCdCxYz12345678abcdtEfGh')
        segment = _node(test, 'url.path.segment', key=2)
        self.assertNotIn('Link ID looks lowercased (altered copy?)', _child_values(test, segment))

    def test_legacy_host_region(self):
        test = _run('https://protect-au.mimecast.com/s/AbCdCxYz12345678abcd?domain=example.com')
        self.assertIn('Mimecast region: Australia (au)', _child_values(test, _host(test)))

    def test_unknown_region_code_is_shown_raw(self):
        test = _run('https://url.xx.m.mimecastprotect.com/s/AbCdCxYz12345678abcd')
        self.assertIn('Mimecast region code: xx', _child_values(test, _host(test)))

    def test_domain_parameter_is_unfurled_as_hostname(self):
        test = _run('https://protect-us.mimecast.com/s/AbCdCxYz12345678abcd'
                    '?domain=files.example.com')
        pair = _node(test, 'url.query.pair', key='domain')
        self.assertIn("Original link's hostname (shown by Mimecast)", _child_values(test, pair))

        hostname = next(n for n in _children(test, pair) if n.data_type == 'url.hostname')
        self.assertEqual('files.example.com', hostname.value)
        sub = _node(test, 'url.subdomain', value='files')
        self.assertEqual(hostname.node_id, sub.parent_id)

    def test_domain_trailing_slash_is_shown(self):
        test = _run('https://url.us.m.mimecastprotect.com/s/AbCdCxYz12345678abcd'
                    '?domain=example.com/')
        pair = _node(test, 'url.query.pair', key='domain')
        self.assertEqual('example.com/', pair.value)
        hostname = next(n for n in _children(test, pair) if n.data_type == 'url.hostname')
        self.assertEqual('example.com', hostname.value)
        self.assertIn('trailing "/" removed', hostname.label)

    def test_domain_naming_mimecast_host_is_not_relabelled(self):
        test = _run('https://url.uk.m.mimecastprotect.com/s/AbCdCxYz12345678abcd'
                    '?domain=url.us.m.mimecastprotect.com')
        pair = _node(test, 'url.query.pair', key='domain')
        hostname = next(n for n in _children(test, pair) if n.data_type == 'url.hostname')
        self.assertNotIn('Matches Mimecast URL Protect link format', _child_values(test, hostname))

    def test_long_form_token(self):
        test = _run('https://url.us.m.mimecastprotect.com/r/' + 'Q' * 300)
        segment = _node(test, 'url.path.segment', key=2)
        self.assertIn('Mimecast URL Protect link token (long form)', _child_values(test, segment))

    def test_legacy_redirect_token_is_decoded_and_labelled(self):
        test = _run('https://protect-us.mimecast.com/redirect/' + _redirect_token(REDIRECT_PAYLOAD))

        segment = _node(test, 'url.path.segment', key=2)
        self.assertIn('Legacy Mimecast URL Protect token', _child_values(test, segment))

        expected = {
            'rcpt': 'Recipient',
            'sndr': 'Sender',
            'subj': 'Email subject',
            'customercode': 'Mimecast account code',
            'et': 'Message reference',
        }
        for key, label in expected.items():
            self.assertIn(label, _child_values(test, _node(test, 'json', key=key)), key)

        original = _node(test, 'url', key='url')
        self.assertEqual('https://example.com/report?id=7', original.value)
        self.assertIn('Original link', _child_values(test, original))
        self.assertIn('/report', _child_values(test, original))

        et = _node(test, 'json', key='et')
        self.assertIn('2017-08-01', _child_values(test, et))

    def test_legacy_redirect_token_with_non_ascii_text(self):
        # Raw UTF-8 in the JSON (not \u escapes), so the generic decompression
        # parser emits bytes and this parser has to decode them.
        payload = dict(REDIRECT_PAYLOAD, subj='Invoice for £250')
        test = _run('https://protect-eu.mimecast.com/redirect/'
                    + _redirect_token(payload, ensure_ascii=False))
        subj = _node(test, 'json', key='subj')
        decoded = test.nodes[subj.parent_id]
        self.assertEqual('string', decoded.data_type)
        self.assertEqual('bytes', test.nodes[decoded.parent_id].data_type)
        self.assertEqual('Invoice for £250', subj.value)
        self.assertIn('Email subject', _child_values(test, subj))
        self.assertEqual('https://example.com/report?id=7', _node(test, 'url', key='url').value)

    def test_static_file_under_s_is_not_a_link_id(self):
        test = _run('https://protect-us.mimecast.com/s/inf_139.js?h=0123456789abcdef0123')
        segment = _node(test, 'url.path.segment', key=2)
        self.assertNotIn('Mimecast URL Protect link ID', _child_values(test, segment))

    def test_redirect_fields_not_labelled_elsewhere(self):
        token = _redirect_token(REDIRECT_PAYLOAD)
        test = _run(f'https://example.com/redirect/{token}')
        rcpt = _node(test, 'json', key='rcpt')
        self.assertNotIn('Recipient', _child_values(test, rcpt))

    def test_warning_page_token(self):
        test = _run('https://security-us.mimecast.com/ttpwp?tkn=' + 'A' * 64)
        self.assertIn('Matches Mimecast TTP warning page format', _child_values(test, _host(test)))
        pair = _node(test, 'url.query.pair', key='tkn')
        self.assertIn('TTP warning page token', _child_values(test, pair))

    def test_non_mimecast_host_untouched(self):
        test = _run('https://example.com/s/AbCdCxYz12345678abcd?domain=example.org')
        pair = _node(test, 'url.query.pair', key='domain')
        self.assertFalse([n for n in _children(test, pair) if n.data_type == 'url.hostname'])
        self.assertNotIn('Mimecast URL Protect link ID',
                         _child_values(test, _node(test, 'url.path.segment', key=2)))

    def test_nested_in_safelinks(self):
        inner = ('https%3A%2F%2Fprotect-us.mimecast.com%2Fs%2FAbCdCxYz12345678abcd'
                 '%3Fdomain%3Dexample.com')
        test = _run(f'https://nam01.safelinks.protection.outlook.com/?url={inner}&reserved=0')
        self.assertTrue([n for n in test.nodes.values()
                         if n.value == 'Mimecast URL Protect link ID'])
        self.assertTrue([n for n in test.nodes.values()
                         if n.data_type == 'url.hostname' and n.value == 'example.com'
                         and test.nodes[n.parent_id].key == 'domain'])


if __name__ == '__main__':
    unittest.main()
