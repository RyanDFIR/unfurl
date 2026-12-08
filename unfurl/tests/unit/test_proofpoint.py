import base64
import urllib.parse
import zlib
from unfurl.core import Unfurl
import unittest

# The v1, v2 and v3 examples are from Proofpoint's URL Decoder API documentation
# (https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation/URL_Decoder_API).
# The others are synthetic.
DOC_V1 = (
    'https://urldefense.proofpoint.com/v1/url?u=http://www.bouncycastle.org/'
    '&amp;k=oIvRg1%2BdGAgOoM1BIlLLqw%3D%3D%0A'
    '&amp;r=IKM5u8%2B%2F%2Fi8EBhWOS%2BqGbTqCC%2BrMqWI%2FVfEAEsQO%2F0Y%3D%0A'
    '&amp;m=Ww6iaHO73mDQpPQwOwfLfN8WMapqHyvtu8jM8SjqmVQ%3D%0A'
    '&amp;s=d3583cfa53dade97025bc6274c6c8951dc29fe0f38830cf8e5a447723b9f1c9a')
DOC_V2 = (
    'https://urldefense.proofpoint.com/v2/url?u=http-3A__links.mkt3337.com_ctt-3Fkn-3D3'
    '-26ms-3DMzQ3OTg3MDQS1-26r-3DMzkxNzk3NDkwMDA0S0-26b-3D0-26j-3DMTMwMjA1ODYzNQS2-26mt'
    '-3D1-26rt-3D0&d=DwMFaQ&c=Vxt5e0Osvvt2gflwSlsJ5DmPGcPvTRKLJyp031rXjhg'
    '&r=MujLDFBJstxoxZI_GKbsW7wxGM7nnIK__qZvVy6j9Wc'
    '&m=QJGhloAyfD0UZ6n8r6y9dF-khNKqvRAIWDRU_K65xPI'
    '&s=ew-rOtBFjiX1Hgv71XQJ5BEgl9TPaoWRm_Xp9Nuo8bk&e=')
DOC_V2_DECODED = ('http://links.mkt3337.com/ctt?kn=3&ms=MzQ3OTg3MDQS1&r=MzkxNzk3NDkwMDA0S0'
                  '&b=0&j=MTMwMjA1ODYzNQS2&mt=1&rt=0')
DOC_V3 = (
    'https://urldefense.com/v3/__https://google.com:443/search?q=a*test&gs=ps__;Kw'
    '!-612Flbf0JvQ3kNJkRi5Jg!Ue6tQudNKaShHg93trcdjqDP8se2ySE65jyCIe2K1D_uNjZ1Lnf6YLQERujngZv9'
    'UWf66ujQIQ$')

V3_TRAILER = '!!AbCdEfGh12!c2lnbmF0dXJlLW5vdC1yZWFs$'


def _v3(wrapped, replaced=b''):
    enc = base64.urlsafe_b64encode(replaced).decode().rstrip('=')
    return f'https://urldefense.com/v3/__{wrapped}__;{enc}{V3_TRAILER}'


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _pp_nodes(test):
    return [n for n in test.nodes.values()
            if (n.incoming_edge_config or {}).get('title') == 'Proofpoint URL Defense Parsing Functions']


def _decoded(test):
    """The decoded original URL nodes, in order."""
    return [n for n in _pp_nodes(test)
            if n.data_type == 'url' and (n.label or '').startswith(('Original URL', 'Blocked URL'))]


def _pair(test, key):
    return next(n for n in test.nodes.values()
                if n.data_type == 'url.query.pair' and n.key == key)


def _child_values(test, parent):
    return [n.value for n in test.nodes.values() if n.parent_id == parent.node_id]


def _partial(test):
    """The partially decoded (damaged) v3 results, in order."""
    return [n for n in _pp_nodes(test)
            if n.data_type == 'descriptor' and (n.label or '').startswith('Partially decoded URL')]


def _labels(test):
    return [n.label or n.value for n in _pp_nodes(test)]


class TestProofpointV2(unittest.TestCase):

    def test_doc_example_is_decoded(self):
        test = _run(DOC_V2)
        decoded = _decoded(test)
        self.assertEqual([DOC_V2_DECODED], [n.value for n in decoded])
        self.assertEqual(_pair(test, 'u').node_id, decoded[0].parent_id)

    def test_decoded_url_is_unfurled(self):
        test = _run(DOC_V2)
        self.assertIn('links.mkt3337.com', _child_values(test, _decoded(test)[0]))

    def test_escaping_step_is_shown(self):
        test = _run(DOC_V2)
        steps = [n for n in _pp_nodes(test)
                 if n.data_type == 'descriptor' and n.value.startswith('http%3A//links.mkt3337.com/')]
        self.assertEqual(1, len(steps))
        self.assertTrue(steps[0].label.startswith('Step 1: Proofpoint escaping undone'))

    def test_version_is_labelled(self):
        test = _run(DOC_V2)
        self.assertIn('Proofpoint URL Defense link (v2)', _labels(test))

    def test_fields_are_annotated(self):
        test = _run(DOC_V2)
        expected = {
            'd': 'URL Defense field d (meaning unknown)',
            'c': 'Suspected Proofpoint customer ID',
            'r': 'Suspected recipient ID',
            'm': 'Suspected message ID',
            's': 'Suspected signature',
            'e': 'Suspected end marker',
        }
        for key, label in expected.items():
            self.assertIn(label, _child_values(test, _pair(test, key)), key)

    def test_html_escaped_url_gets_unescape_step(self):
        test = _run('https://urldefense.proofpoint.com/v2/url?'
                    'u=https-3A__example.com_a-2Db-5Fc-3Fx-3D1-26amp-3By-3D2'
                    '&d=DwMFaQ&c=AAAAAAAAAAAAAAAAAAAAAA&r=BBBBBBBBBBBBBBBBBBBBBB'
                    '&m=CCCCCCCCCCCCCCCCCCCCCC&s=DDDDDDDDDDDDDDDDDDDDDD&e=')
        self.assertEqual(['https://example.com/a-b_c?x=1&y=2'], [n.value for n in _decoded(test)])
        step_values = [n.value for n in _pp_nodes(test) if n.data_type == 'descriptor']
        self.assertIn('https%3A//example.com/a%2Db%5Fc%3Fx%3D1%26amp%3By%3D2', step_values)
        self.assertIn('https://example.com/a-b_c?x=1&amp;y=2', step_values)

    def test_jblocked_page(self):
        test = _run('https://urldefense.proofpoint.com/jblocked?u=http-3A__example.com_bad'
                    '&d=DwMFaQ&c=AAAAAAAAAAAAAAAAAAAAAA')
        decoded = _decoded(test)
        self.assertEqual(['http://example.com/bad'], [n.value for n in decoded])
        self.assertTrue(decoded[0].label.startswith('Blocked URL'))

    def test_urldefense_com_v2(self):
        test = _run('https://urldefense.com/v2/url?u=https-3A__example.com_&d=DwMFaQ&c=AAAA')
        self.assertEqual(['https://example.com/'], [n.value for n in _decoded(test)])

    def test_fragment_pairs_are_not_proofpoint_fields(self):
        # parse_url splits a fragment into pairs too, but only the query is Proofpoint's.
        test = _run('https://urldefense.proofpoint.com/v2/url?u=https-3A__example.com_&d=DwMFaQ'
                    '#u=https-3A__other.example_&c=AAAA')
        self.assertEqual(['https://example.com/'], [n.value for n in _decoded(test)])
        fragment_c = next(n for n in test.nodes.values()
                          if n.data_type == 'url.query.pair' and n.key == 'c')
        self.assertNotIn('Suspected Proofpoint customer ID', _child_values(test, fragment_c))

    def test_other_hosts_are_ignored(self):
        test = _run('https://example.com/v2/url?u=https-3A__example.org_&d=DwMFaQ&c=AAAA')
        self.assertEqual([], _pp_nodes(test))


class TestProofpointV1(unittest.TestCase):

    def test_doc_example(self):
        test = _run(DOC_V1)
        self.assertIn('Proofpoint URL Defense link (v1)', _labels(test))
        u = _pair(test, 'u')
        self.assertIn('Original URL (wrapped by URL Defense v1)', _child_values(test, u))
        # parse_url unfurls the original URL; this parser does not duplicate it.
        self.assertIn('http://www.bouncycastle.org/', _child_values(test, u))
        self.assertEqual([], _decoded(test))

    def test_html_escaped_keys_are_annotated(self):
        test = _run(DOC_V1)
        self.assertIn('Suspected key ID', _child_values(test, _pair(test, 'amp;k')))
        self.assertIn('Suspected signature', _child_values(test, _pair(test, 'amp;s')))


class TestProofpointV3(unittest.TestCase):

    def test_doc_example_is_decoded(self):
        test = _run(DOC_V3)
        decoded = _decoded(test)
        self.assertEqual(['https://google.com:443/search?q=a+test&gs=ps'], [n.value for n in decoded])
        self.assertEqual(1, decoded[0].parent_id)

    def test_doc_example_steps_and_trailer(self):
        test = _run(DOC_V3)
        labels = _labels(test)
        self.assertIn('Proofpoint URL Defense link (v3)', labels)
        self.assertIn('Step 1: Embedded URL as written: https://google.com:443/search?q=a*test&gs=ps',
                      labels)
        self.assertIn('Replaced characters: +', labels)
        self.assertIn('Suspected Proofpoint customer ID: -612Flbf0JvQ3kNJkRi5Jg', labels)
        self.assertTrue(any(v.startswith('Suspected signature and message data: Ue6tQ')
                            for v in labels))

    def test_decoded_url_is_unfurled(self):
        test = _run(DOC_V3)
        decoded = _decoded(test)[0]
        query = next(n for n in test.nodes.values()
                     if n.parent_id == decoded.node_id and n.data_type == 'url.query')
        self.assertEqual('q=a+test&gs=ps', query.value)

    def test_no_replacements(self):
        test = _run(_v3('https://example.com/page?x=1'))
        decoded = _decoded(test)
        self.assertEqual(['https://example.com/page?x=1'], [n.value for n in decoded])
        self.assertTrue(decoded[0].label.startswith('Original URL (decoded from URL Defense v3)'))
        self.assertIn('Suspected Proofpoint customer ID: AbCdEfGh12', _labels(test))
        self.assertFalse(any(v.startswith('Replaced characters') for v in _labels(test)))

    def test_run_token(self):
        # "**B" is a run of 3 replaced bytes.
        test = _run(_v3('https://example.com/a**Bb', b'%%%'))
        self.assertEqual(['https://example.com/a%%%b'], [n.value for n in _decoded(test)])

    def test_run_token_counts_utf8_bytes(self):
        # "é" is two bytes in UTF-8, so it takes a run token ("**A").
        test = _run(_v3('https://example.com/caf**A?q=*', 'é+'.encode()))
        self.assertEqual(['https://example.com/café?q=+'], [n.value for n in _decoded(test)])

    def test_invisible_characters_are_flagged(self):
        # A soft hyphen (U+00AD) hidden in the host.
        test = _run(_v3('https://exam**Aple.com/', '­'.encode()))
        decoded = _decoded(test)
        self.assertEqual(['https://exam­ple.com/'], [n.value for n in decoded])
        self.assertIn('U+00AD', decoded[0].hover)

    def test_single_slash_after_scheme_is_restored(self):
        test = _run(_v3('https:/example.com/a'))
        decoded = _decoded(test)
        self.assertEqual(['https://example.com/a'], [n.value for n in decoded])
        self.assertIn('collapse', decoded[0].hover)
        self.assertIn('https:/example.com/a', [n.value for n in _pp_nodes(test)
                                               if n.data_type == 'descriptor'])

    def test_single_slash_and_tokens_are_separate_steps(self):
        test = _run(_v3('https:/example.com/a*b', b'%'))
        self.assertEqual(['https://example.com/a%b'], [n.value for n in _decoded(test)])
        self.assertTrue(any(v.startswith('Step 2: Restored "//" after the scheme')
                            for v in _labels(test)))

    def test_percent_encoded_delimiters(self):
        url = ('https://urldefense.com/v3/__https://example.com/a*b__%3BJQ%21%21AbCdEfGh12'
               '%21c2lnbmF0dXJl%24')
        test = _run(url)
        self.assertEqual(['https://example.com/a%b'], [n.value for n in _decoded(test)])
        self.assertIn('Suspected Proofpoint customer ID: AbCdEfGh12', _labels(test))

    def test_text_after_closing_dollar_is_ignored(self):
        test = _run(_v3('https://example.com/') + '>')
        self.assertIn('Suspected signature and message data: c2lnbmF0dXJlLW5vdC1yZWFs',
                      _labels(test))

    def test_too_many_tokens_is_reported(self):
        test = _run(_v3('https://example.com/a*b*c', b'%'))
        self.assertEqual([], _decoded(test))
        partial = _partial(test)
        self.assertEqual(['https://example.com/a%b*c'], [n.value for n in partial])
        self.assertIn('did not match', partial[0].hover)

    def test_unused_replacement_bytes_are_reported(self):
        # The trailer holds a "%", but the URL has no "*" token for it.
        test = _run(_v3('https://example.com/', b'%'))
        self.assertEqual([], _decoded(test))
        partial = _partial(test)
        self.assertEqual(['https://example.com/'], [n.value for n in partial])
        self.assertIn('trailer holds replaced bytes', partial[0].hover.replace('<br>', ' '))

    def test_truncated_link_without_trailer(self):
        test = _run('https://urldefense.com/v3/__https://example.com/a*b')
        self.assertEqual([], _decoded(test))
        partial = _partial(test)
        self.assertEqual(['https://example.com/a*b'], [n.value for n in partial])
        self.assertIn('could not be decoded', partial[0].hover)
        self.assertIn('truncated', partial[0].hover)

    def test_damaged_result_is_not_unfurled(self):
        # A damaged result is a descriptor, so nothing (such as a short-link
        # expander) treats it as a URL.
        test = _run('https://urldefense.com/v3/__https://bit.ly/abc*d')
        partial = _partial(test)
        self.assertEqual(['https://bit.ly/abc*d'], [n.value for n in partial])
        self.assertEqual([], _child_values(test, partial[0]))
        self.assertFalse(any(n.data_type == 'url' and n.value == 'https://bit.ly/abc*d'
                             for n in test.nodes.values()))

    def test_trailer_ending_after_first_bang_is_flagged(self):
        test = _run('https://urldefense.com/v3/__https://example.com/page__;!')
        self.assertEqual(['https://example.com/page'], [n.value for n in _decoded(test)])
        self.assertIn('v3 link has no closing "$"', _labels(test))

    def test_undecodable_replacements_without_tokens_are_damage(self):
        # "A" alone is not valid base64url, and the URL has no "*" tokens.
        test = _run('https://urldefense.com/v3/__https://example.com/__;A!!customer!signature$')
        self.assertEqual([], _decoded(test))
        self.assertEqual(['https://example.com/'], [n.value for n in _partial(test)])

    def test_empty_replacements_without_tokens_are_clean(self):
        test = _run('https://urldefense.com/v3/__https://example.com/__;!!customer!signature$')
        self.assertEqual(['https://example.com/'], [n.value for n in _decoded(test)])
        self.assertEqual([], _partial(test))

    def test_v3_prefix_split_by_newline_is_not_extracted(self):
        # urlsplit drops the newline, so the path looks like v3, but the raw value
        # has no "/v3/__" right after the host. The later literal prefix must not be
        # used as the start of the embedded URL.
        test = _run('https://urldefense.com/v3/\n__https://real.example/__;!!c!s$'
                    '/v3/__https://other.example/__;!!c!s$')
        values = [n.value for n in test.nodes.values()]
        self.assertNotIn('https://other.example/', values)
        self.assertEqual([], _decoded(test))

    def test_nested_proofpoint_link_is_not_used_as_the_outer_path(self):
        # The newline hides the outer "/v3/__"; a nested link with the same host must
        # not be taken as the start of the outer embedded URL.
        test = _run('https://urldefense.com/v3/\n__https://real.example/?next='
                    'https://urldefense.com/v3/__https://other.example/__;!!c!s$')
        outer = next(n for n in test.nodes.values() if n.parent_id is None)
        self.assertEqual([], [n for n in _decoded(test) if n.parent_id == outer.node_id])
        # The nested link in "next" is a real Proofpoint link and is decoded under its
        # own node.
        nested = [n for n in _decoded(test) if n.value == 'https://other.example/']
        self.assertEqual(1, len(nested))
        self.assertNotEqual(outer.node_id, nested[0].parent_id)

    def test_upper_case_scheme_and_host_still_decode(self):
        test = _run('HTTPS://URLDEFENSE.COM/v3/__https://example.com/__;!!c!s$')
        self.assertEqual(['https://example.com/'], [n.value for n in _decoded(test)])

    def test_many_repeated_prefixes_without_trailer(self):
        # Anchored matching keeps this linear; search() from each "/v3/__" was not.
        url = 'https://urldefense.com' + '/v3/__' * 4000
        test = _run(url)
        self.assertIn('Proofpoint URL Defense link (v3)', _labels(test))
        self.assertEqual(1, len(_partial(test)))

    def test_urldefense_us(self):
        test = _run(_v3('https://example.com/').replace('urldefense.com', 'urldefense.us'))
        self.assertEqual(['https://example.com/'], [n.value for n in _decoded(test)])

    def test_other_paths_are_ignored(self):
        test = _run('https://urldefense.us/jasset/images/warning.png')
        self.assertEqual([], _pp_nodes(test))


class TestProofpointNested(unittest.TestCase):

    def test_inside_safelinks(self):
        inner = _v3('https://example.com/x?a=*', b'+')
        outer = ('https://nam04.safelinks.protection.outlook.com/?url='
                 + urllib.parse.quote(inner, safe='') + '&reserved=0')
        test = _run(outer)
        self.assertEqual(['https://example.com/x?a=+'], [n.value for n in _decoded(test)])

    def test_decoded_by_another_parser(self):
        # A v3 link inside an Egress Defend link reaches this parser as a 'string'
        # (decompressed by parse_compressed), before parse_url relabels it 'url'.
        inner = _v3('https://example.com/y')
        packed = base64.urlsafe_b64encode(zlib.compress(inner.encode(), 9)).decode()
        outer = ('https://links.us1.defend.egress.com/Warning?crId=6a3a8a884923cccddaebcfe8'
                 '&Domain=example.org&Base64Url=' + urllib.parse.quote(packed))
        test = _run(outer)
        self.assertEqual(['https://example.com/y'], [n.value for n in _decoded(test)])


if __name__ == '__main__':
    unittest.main()
