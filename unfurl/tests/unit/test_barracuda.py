import base64
import urllib.parse
from unfurl.core import Unfurl
import unittest


def _token(n_bytes=80):
    """A synthetic token: base64url of n_bytes bytes, "=" padding written as ","."""
    encoded = base64.urlsafe_b64encode(bytes(range(n_bytes))).decode()
    return encoded.replace('=', ',')


def _barracuda_url(destination, token=None, typo='1', extra=()):
    c = 'E,1,' + (token if token is not None else _token())
    query = f'a={urllib.parse.quote(destination, safe="").lower()}&c={c}'
    if typo is not None:
        query += f'&typo={typo}'
    for key, value in extra:
        query += f'&{key}={value}'
    return f'https://linkprotect.cudasvc.com/url?{query}'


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


class TestBarracudaLinkProtection(unittest.TestCase):

    def test_destination_is_labelled_and_unfurled(self):
        test = _run(_barracuda_url('https://example.com/some/page?x=1&y=2'))

        a = _pair(test, 'a')
        self.assertEqual('https://example.com/some/page?x=1&y=2', a.value)
        self.assertIn('Original link (wrapped by Barracuda Link Protection)',
                      _child_values(test, a))
        url = next(n for n in _children(test, a) if n.data_type == 'url')
        self.assertEqual('https://example.com/some/page?x=1&y=2', url.value)
        self.assertIn('/some/page', _child_values(test, url))

    def test_token_fields(self):
        token = _token(79)  # 79 bytes -> 106 characters and two padding commas
        self.assertTrue(token.endswith(',,'))
        test = _run(_barracuda_url('https://example.com/', token=token))

        values = _child_values(test, _pair(test, 'c'))
        self.assertIn('Barracuda Link Protection token', values)
        self.assertIn('Token marker: E', values)
        self.assertIn('Token version: 1', values)
        # The token data is kept as written, commas included.
        self.assertIn(token, values)

        data = next(n for n in _children(test, _pair(test, 'c')) if n.value == token)
        self.assertEqual('descriptor', data.data_type)
        self.assertIn('to 79 bytes', data.hover)
        self.assertIn('2 trailing comma(s)', data.hover)

    def test_token_without_padding(self):
        token = _token(78)  # 78 bytes -> 104 characters, no padding
        self.assertNotIn(',', token)
        test = _run(_barracuda_url('https://example.com/', token=token))
        data = next(n for n in _children(test, _pair(test, 'c')) if n.value == token)
        self.assertIn('to 78 bytes', data.hover)

    def test_truncated_token(self):
        test = _run(_barracuda_url('https://example.com/', token='AbCdE'))
        data = next(n for n in _children(test, _pair(test, 'c')) if n.value == 'AbCdE')
        self.assertIn('may be truncated', data.hover)

    def test_unrecognized_token_form(self):
        url = 'https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fexample.com%2f&c=E&typo=1'
        test = _run(url)
        self.assertIn('Barracuda Link Protection token (unrecognized form)',
                      _child_values(test, _pair(test, 'c')))

    def test_percent_encoded_token(self):
        url = _barracuda_url('https://example.com/').replace('c=E,1,', 'c=E%2C1%2C')
        test = _run(url)
        self.assertIn('Token version: 1', _child_values(test, _pair(test, 'c')))

    def test_typo_flag(self):
        test = _run(_barracuda_url('https://example.com/', typo='0'))
        self.assertIn('Typosquatting check flag: 0', _child_values(test, _pair(test, 'typo')))

    def test_ancr_add(self):
        test = _run(_barracuda_url('https://www.example.com', extra=[('ancr_add', '1')]))
        self.assertIn('Link added by Barracuda (suspected): 1',
                      _child_values(test, _pair(test, 'ancr_add')))

    def test_warning_page_video_link(self):
        url = ('https://linkprotect.cudasvc.com/security-videos.html?r=phishing-sites'
               '&a=http%3A%2F%2Fwww.example.com&c=E%2C1%2C' + _token())
        test = _run(url)
        self.assertIn('Threat category on warning page: phishing-sites',
                      _child_values(test, _pair(test, 'r')))
        a = _pair(test, 'a')
        self.assertIn('http://www.example.com',
                      [n.value for n in _children(test, a) if n.data_type == 'url'])

    def test_r_only_labelled_on_warning_video_page(self):
        test = _run(_barracuda_url('https://example.com/', extra=[('r', 'spam')]))
        self.assertFalse([n for n in _children(test, _pair(test, 'r'))
                          if n.data_type == 'descriptor'])

    def test_other_domains_ignored(self):
        url = 'https://example.com/url?a=https%3a%2f%2fexample.org%2f&c=E,1,' + _token() + '&typo=1'
        test = _run(url)
        labels = [n.value for n in test.nodes.values() if n.data_type == 'descriptor']
        self.assertNotIn('Barracuda Link Protection token', labels)
        self.assertNotIn('Original link (wrapped by Barracuda Link Protection)', labels)

    def test_unescaped_original_link_is_rebuilt(self):
        """A copy with a unescaped: the original link's own parameters (including
        one also named c) spill into the Barracuda URL's query."""
        original = 'http://news.example.net/tn.jsp?f=001abc==&c=Xyz123==&ch=q1=='
        url = (f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{_token()}'
               '&typo=1')
        test = _run(url)

        a = _pair(test, 'a')
        rebuilt = [n for n in _children(test, a)
                   if n.label == f'Rebuilt original link: {original}']
        self.assertEqual(1, len(rebuilt))
        self.assertEqual('url', rebuilt[0].data_type)
        self.assertEqual(original, rebuilt[0].value)
        self.assertIn('news.example.net', _child_values(test, rebuilt[0]))

        c_pairs = [n for n in test.nodes.values()
                   if n.data_type == 'url.query.pair' and n.key == 'c']
        spilled = next(n for n in c_pairs if n.value == 'Xyz123==')
        own = next(n for n in c_pairs if n.value.startswith('E,1,'))
        self.assertEqual(['Part of the original link (not a Barracuda parameter)'],
                         _child_values(test, spilled))
        self.assertIn('Token version: 1', _child_values(test, own))
        self.assertIn('Part of the original link (not a Barracuda parameter)',
                      _child_values(test, _pair(test, 'ch')))

    def test_destination_c_with_comma_is_not_the_token(self):
        """A destination "c" that starts with a letter and a comma, but is not a
        whole Barracuda token, stays part of the rebuilt original link."""
        original = 'https://news.example.net/?x=1&c=X,Y&y=2'
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{_token()}&typo=1')

        self.assertTrue([n for n in _children(test, _pair(test, 'a'))
                         if n.label == f'Rebuilt original link: {original}'])
        c_pairs = [n for n in test.nodes.values()
                   if n.data_type == 'url.query.pair' and n.key == 'c']
        spilled = next(n for n in c_pairs if n.value == 'X,Y')
        self.assertEqual(['Part of the original link (not a Barracuda parameter)'],
                         _child_values(test, spilled))
        self.assertIn('Part of the original link (not a Barracuda parameter)',
                      _child_values(test, _pair(test, 'y')))

    def test_bare_flag_without_equals_stays_in_original_link(self):
        """A destination's own bare "typo" (no "=") is not a Barracuda boundary."""
        original = 'https://news.example.net/?x=1&y=2&typo&z=3'
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{_token()}&typo=1')

        self.assertTrue([n for n in _children(test, _pair(test, 'a'))
                         if n.label == f'Rebuilt original link: {original}'])

    def test_spilled_a_is_not_the_wrapper_a(self):
        original = 'https://news.example.net/?x=1&a=b'
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{_token()}&typo=1')

        a_pairs = [n for n in test.nodes.values()
                   if n.data_type == 'url.query.pair' and n.key == 'a']
        wrapper = next(n for n in a_pairs if n.value == 'https://news.example.net/?x=1')
        spilled = next(n for n in a_pairs if n.value == 'b')
        self.assertEqual(['Part of the original link (not a Barracuda parameter)'],
                         _child_values(test, spilled))
        rebuilt = [n for n in test.nodes.values()
                   if str(n.label).startswith('Rebuilt original link')]
        self.assertEqual([wrapper.node_id], [n.parent_id for n in rebuilt])
        self.assertEqual(original, rebuilt[0].value)

    def test_spilled_a_with_same_value_as_wrapper(self):
        """The wrapper "a" is picked by position, so a spilled "a" with the very
        same value is still marked as part of the original link."""
        first = 'https://news.example.net/?x=1'
        original = f'{first}&a={first}'
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{_token()}&typo=1')

        # The Barracuda URL's own query is the first one; the rebuilt link has its own.
        query = min((n for n in test.nodes.values() if n.data_type == 'url.query'),
                    key=lambda n: n.node_id)
        a_pairs = sorted((n for n in test.nodes.values()
                          if n.data_type == 'url.query.pair' and n.key == 'a'
                          and n.parent_id == query.node_id),
                         key=lambda n: n.node_id)
        self.assertEqual([first, first], [n.value for n in a_pairs])
        self.assertIn('Original link (wrapped by Barracuda Link Protection)',
                      _child_values(test, a_pairs[0]))
        second = _child_values(test, a_pairs[1])
        self.assertIn('Part of the original link (not a Barracuda parameter)', second)
        self.assertNotIn('Original link (wrapped by Barracuda Link Protection)', second)
        rebuilt = [n for n in test.nodes.values()
                   if str(n.label).startswith('Rebuilt original link')]
        self.assertEqual([a_pairs[0].node_id], [n.parent_id for n in rebuilt])
        self.assertEqual(original, rebuilt[0].value)

    def test_percent_encoded_token_ends_unescaped_original_link(self):
        original = 'https://news.example.net/?x=1&y=2'
        token = '%41' + 'A' * 103  # decodes to 104 base64url characters
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=E,1,{token}')

        self.assertTrue([n for n in _children(test, _pair(test, 'a'))
                         if n.label == f'Rebuilt original link: {original}'])
        self.assertIn('Token version: 1', _child_values(test, _pair(test, 'c')))

    def test_token_shaped_c_with_other_marker_stays_in_original_link(self):
        """Only the "E" marker (or "e") ends the original link."""
        original = f'https://news.example.net/?x=1&c=X,1,{"B" * 20}&y=2'
        test = _run(f'https://linkprotect.cudasvc.com/url?a={original}&c=e,1,{_token(78)}&typo=1')

        self.assertTrue([n for n in _children(test, _pair(test, 'a'))
                         if n.label == f'Rebuilt original link: {original}'])

    def test_warning_video_r_ends_unescaped_original_link(self):
        original = 'http://news.example.net/?x=1&y=2'
        test = _run('https://linkprotect.cudasvc.com/security-videos.html'
                    f'?a={original}&r=spam&c=E%2C1%2C{_token(78)}')

        self.assertTrue([n for n in _children(test, _pair(test, 'a'))
                         if n.label == f'Rebuilt original link: {original}'])
        self.assertEqual(['Threat category on warning page: spam'],
                         _child_values(test, _pair(test, 'r')))

    def test_escaped_original_link_not_rebuilt(self):
        test = _run(_barracuda_url('https://example.com/?x=1&y=2'))
        self.assertFalse([n for n in test.nodes.values()
                          if str(n.label).startswith('Rebuilt original link')])

    def test_nested_in_safelinks(self):
        inner = _barracuda_url('https://example.com/landing')
        outer = ('https://nam12.safelinks.protection.outlook.com/?url='
                 + urllib.parse.quote(inner, safe='') + '&data=05%7C01%7C%7C&reserved=0')
        test = _run(outer)

        labels = [n.value for n in test.nodes.values() if n.data_type == 'descriptor']
        self.assertIn('Original link (wrapped by Barracuda Link Protection)', labels)
        self.assertIn('Token version: 1', labels)
        self.assertIn('https://example.com/landing',
                      [n.value for n in test.nodes.values() if n.data_type == 'url'])


if __name__ == '__main__':
    unittest.main()
