import base64
import urllib.parse
from unfurl.core import Unfurl
import unittest


def _token(n_bytes=288, seed=7):
    """A synthetic token shaped like real ones: "1" then base64url of n_bytes bytes."""
    raw = bytes((seed * 31 + i * 17) % 256 for i in range(n_bytes))
    return '1' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


def _rewritten(original, token=None, host='secure-web.cisco.com', scheme='https', encode=True):
    tail = urllib.parse.quote(original, safe='') if encode else original
    return f'{scheme}://{host}/{token or _token()}/{tail}'


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _node(test, data_type, **attrs):
    return next(n for n in test.nodes.values() if n.data_type == data_type
                and all(getattr(n, k) == v for k, v in attrs.items()))


def _children(test, parent):
    return [n for n in test.nodes.values() if n.parent_id == parent.node_id]


def _child_values(test, parent):
    return [n.value for n in _children(test, parent)]


def _hover(node):
    """The node's hover text with Unfurl's display line breaks turned back into spaces."""
    return node.hover.replace('<br>', ' ')


def _wrapper_path(test):
    return next(n for n in test.nodes.values()
                if n.data_type == 'url.path' and n.parent_id == 1)


class TestCiscoSecureEmail(unittest.TestCase):

    def test_encoded_original_is_decoded_and_unfurled(self):
        original = 'https://example.com/some/page?a=1&b=2'
        test = _run(_rewritten(original))

        path = _wrapper_path(test)
        descriptor = _node(test, 'descriptor', parent_id=path.node_id,
                           value='Matches Cisco Secure Email rewritten link format')
        # Matching the format is not proof that Cisco issued the link.
        self.assertIn('does not show that Cisco issued the link', _hover(descriptor))

        decoded = [n for n in _children(test, path) if n.data_type == 'url']
        self.assertEqual([original], [n.value for n in decoded])
        self.assertEqual(f'Recovered destination (percent-decoded): {original}', decoded[0].label)
        # The encoded form, as written in the path, is shown with the decoding step.
        self.assertIn(urllib.parse.quote(original, safe=''), _hover(decoded[0]))
        # The decoded URL is unfurled further.
        self.assertIn('/some/page', _child_values(test, decoded[0]))

    def test_token_is_annotated(self):
        token = _token(304)
        test = _run(_rewritten('https://example.com/', token=token))

        segment = _node(test, 'url.path.segment', key=1)
        self.assertEqual(token, segment.value)
        descriptor = _node(test, 'descriptor', value='Token (Cisco rewrite format)')
        self.assertEqual(segment.node_id, descriptor.parent_id)
        self.assertIn('304 bytes (19 blocks of 16)', _hover(descriptor))

    def test_token_not_whole_blocks_is_flagged(self):
        test = _run(_rewritten('https://example.com/', token=_token(100)))
        descriptor = _node(test, 'descriptor', value='Token (Cisco rewrite format)')
        self.assertIn('<b>not</b> a whole number of 16-byte blocks', _hover(descriptor))

    def test_unescaped_original_with_query_is_rebuilt(self):
        original = 'http://example.com/page?id=5&ref=mail'
        test = _run(_rewritten(original, encode=False))

        path = _wrapper_path(test)
        rebuilt = [n for n in _children(test, path) if n.data_type == 'url']
        self.assertEqual([original], [n.value for n in rebuilt])
        self.assertIn('joins them back on', _hover(rebuilt[0]))

        query = _node(test, 'url.query', parent_id=1)
        self.assertEqual('id=5&ref=mail', query.value)
        self.assertIn('Part of the recovered destination (not a Cisco parameter)', _child_values(test, query))

    def test_unescaped_original_without_query(self):
        test = _run(_rewritten('https://example.com/a/b', encode=False))
        path = _wrapper_path(test)
        self.assertIn('https://example.com/a/b', _child_values(test, path))

    def test_unescaped_original_keeps_its_fragment(self):
        original = 'https://example.com/app?x=1#/route'
        test = _run(_rewritten(original, encode=False))

        path = _wrapper_path(test)
        rebuilt = [n for n in _children(test, path) if n.data_type == 'url']
        self.assertEqual([original], [n.value for n in rebuilt])
        fragment = _node(test, 'url.fragment', parent_id=1)
        self.assertIn('Part of the recovered destination (not a Cisco parameter)',
                      _child_values(test, fragment))

    def test_unescaped_original_with_fragment_only(self):
        test = _run(_rewritten('https://example.com/page#top', encode=False))
        self.assertIn('https://example.com/page#top', _child_values(test, _wrapper_path(test)))

    def test_fragment_not_added_to_encoded_original(self):
        url = _rewritten('https://example.com/page') + '#extra'
        test = _run(url)
        path = _wrapper_path(test)
        self.assertIn('https://example.com/page', _child_values(test, path))
        self.assertNotIn('https://example.com/page#extra', _child_values(test, path))
        fragment = _node(test, 'url.fragment', parent_id=1)
        self.assertNotIn('Part of the recovered destination (not a Cisco parameter)',
                         _child_values(test, fragment))

    def test_encoded_original_query_on_wrapper_is_not_joined(self):
        url = _rewritten('https://example.com/') + '?utm_source=x'
        test = _run(url)
        path = _wrapper_path(test)
        self.assertIn('https://example.com/', _child_values(test, path))
        query = _node(test, 'url.query', parent_id=1)
        self.assertNotIn('Part of the recovered destination (not a Cisco parameter)',
                         _child_values(test, query))

    def test_older_auth_form(self):
        token = '11' + 'AbCdEfGhIjKlMnOpQrStUvWx-_yz'
        url = (f'http://secure-web.cisco.com/auth={token}&url='
               + urllib.parse.quote('http://example.com/news?id=1', safe=''))
        test = _run(url)

        path = _wrapper_path(test)
        descriptor = _node(test, 'descriptor', value='Matches Cisco Secure Email rewritten link format')
        self.assertIn('older form', _hover(descriptor))
        auth = _node(test, 'string', key='auth')
        self.assertEqual(token, auth.value)
        self.assertEqual(path.node_id, auth.parent_id)
        self.assertIn('http://example.com/news?id=1', _child_values(test, path))

    def test_older_auth_form_variants(self):
        token = '11' + 'AbCdEfGhIjKlMnOpQrStUvWx-_yz'
        cases = [
            (f'http://secure-web.cisco.com/auth={token}&url=http://example.com/p?x=1&y=2',
             'http://example.com/p?x=1&y=2'),
            (f'http://secure-web.cisco.com/auth={token}%26url=https://example.com/p',
             'https://example.com/p'),
            (f'http://secure-web.cisco.com/auth={token}&amp;url=http%3A%2F%2Fexample.com%2F',
             'http://example.com/'),
        ]
        for url, original in cases:
            test = _run(url)
            self.assertIn(original, _child_values(test, _wrapper_path(test)), url)

    def test_port_in_authority(self):
        url = _rewritten('http://example.com/', host='secure-web.cisco.com:80', scheme='http')
        test = _run(url)
        self.assertIn('http://example.com/', _child_values(test, _wrapper_path(test)))

    def test_token_only(self):
        token = _token()
        test = _run(f'https://secure-web.cisco.com/{token}')
        path = _wrapper_path(test)
        self.assertIn('Matches Cisco Secure Email rewritten link format', _child_values(test, path))
        self.assertFalse([n for n in _children(test, path) if n.data_type == 'url'])
        _node(test, 'descriptor', value='Token (Cisco rewrite format)')

    def test_tail_without_scheme_is_not_claimed_as_url(self):
        test = _run(f'https://secure-web.cisco.com/{_token()}/l236%3Ahttps%3A%2F%2Fexample.com%2F')
        path = _wrapper_path(test)
        text = _node(test, 'descriptor', parent_id=path.node_id, value='l236:https://example.com/')
        self.assertIn('may have been altered', _hover(text))
        self.assertFalse([n for n in _children(test, path) if n.data_type == 'url'])

    def test_scheme_less_tail_is_not_reclassified_as_url(self):
        """"//example.com/path" has a host, so as a 'string' parse_url would make it a 'url'."""
        test = _run(f'https://secure-web.cisco.com/{_token()}/%2F%2Fexample.com%2Fpath')
        path = _wrapper_path(test)
        text = _node(test, 'descriptor', parent_id=path.node_id, value='//example.com/path')
        self.assertEqual('Destination text (not a URL): //example.com/path', text.label)
        self.assertFalse([n for n in test.nodes.values()
                          if n.data_type == 'url' and n.value == '//example.com/path'])
        self.assertFalse(_children(test, text))

    def test_truncated_original_is_not_claimed_as_url(self):
        token = '11' + 'AbCdEfGhIjKlMnOpQrStUvWx-_yz'
        test = _run(f'http://secure-web.cisco.com/auth={token}&url=http%3A')
        path = _wrapper_path(test)
        text = _node(test, 'descriptor', parent_id=path.node_id, value='http:')
        self.assertEqual('Destination text (incomplete): http:', text.label)
        self.assertFalse([n for n in _children(test, path) if n.data_type == 'url'])

    def test_userinfo_without_host_is_not_claimed_as_url(self):
        test = _run(f'https://secure-web.cisco.com/{_token()}/https%3A%2F%2Fuser%40')
        path = _wrapper_path(test)
        text = _node(test, 'descriptor', parent_id=path.node_id, value='https://user@')
        self.assertEqual('Destination text (incomplete): https://user@', text.label)
        self.assertFalse([n for n in _children(test, path) if n.data_type == 'url'])
        self.assertFalse([n for n in test.nodes.values()
                          if n.data_type == 'url' and n.value == 'https://user@'])

    def test_static_paths_are_not_annotated(self):
        test = _run('https://secure-web.cisco.com/static/css/style.css')
        self.assertNotIn('Matches Cisco Secure Email rewritten link format', _child_values(test, _wrapper_path(test)))

    def test_same_shape_on_other_host_not_annotated(self):
        url = _rewritten('https://example.com/', host='secure-web.example.net')
        test = _run(url)
        path = _wrapper_path(test)
        self.assertNotIn('Matches Cisco Secure Email rewritten link format', _child_values(test, path))
        self.assertFalse([n for n in test.nodes.values()
                          if n.data_type == 'descriptor' and n.value == 'Token (Cisco rewrite format)'])

    def test_nested_wrapper_is_unfurled(self):
        inner = ('https://nam12.safelinks.protection.outlook.com/?url='
                 + urllib.parse.quote('https://example.com/', safe='') + '&data=05')
        test = _run(_rewritten(inner))
        self.assertIn('Wrapped destination URL (decoded by Safe Links)',
                      [n.value for n in test.nodes.values() if n.data_type == 'descriptor'])


if __name__ == '__main__':
    unittest.main()
