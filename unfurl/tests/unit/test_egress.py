import base64
import urllib.parse
import zlib
from unfurl.core import Unfurl
import unittest


def _b64zip(text):
    return base64.urlsafe_b64encode(zlib.compress(text.encode(), 9)).decode()


def _egress_url(destination, host='links.us1.defend.egress.com', threat='External',
                sender='example.org', crid='6a3a8a884923cccddaebcfe8', lang='en',
                original_link=True):
    params = [('crId', crid), ('Domain', sender)]
    if threat is not None:
        params.append(('Threat', _b64zip(threat)))
    if lang is not None:
        params.append(('Lang', lang))
    params.append(('Base64Url', _b64zip(destination)))
    if original_link:
        params.append(('@OriginalLink', urllib.parse.urlsplit(destination).hostname))
    return f'https://{host}/Warning?{urllib.parse.urlencode(params)}'


def _full_original_link_url(destination, base64url_destination=None):
    """A 2024-style link: @OriginalLink is the full original URL, not escaped."""
    url = _egress_url(base64url_destination or destination, threat=None, original_link=False)
    return url + '&@OriginalLink=' + destination


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _pair(test, key):
    return next(n for n in test.nodes.values()
                if n.data_type == 'url.query.pair' and n.key == key)


def _child_values(test, parent):
    return [n.value for n in test.nodes.values() if n.parent_id == parent.node_id]


def _query(test):
    return next(n for n in test.nodes.values() if n.data_type == 'url.query')


class TestEgressDefend(unittest.TestCase):

    def test_fields_are_annotated(self):
        test = _run(_egress_url('https://example.com/some/page?x=1'))

        expected = {
            'crId': 'Egress message ID',
            'Domain': 'Recipient organization domain',
            'Threat': 'Threat indicator(s) shown on the warning page',
            'Lang': 'Warning page language',
            'Base64Url': 'Original link (wrapped by Egress Defend)',
            '@OriginalLink': 'Original link (as shown on the warning page)',
        }
        for key, label in expected.items():
            self.assertIn(label, _child_values(test, _pair(test, key)), key)

    def test_original_link_is_decoded_and_unfurled(self):
        test = _run(_egress_url('https://example.com/some/page?x=1'))

        base64url = _pair(test, 'Base64Url')
        decoded = [n for n in test.nodes.values()
                   if n.parent_id == base64url.node_id and n.data_type == 'url']
        self.assertEqual(['https://example.com/some/page?x=1'], [n.value for n in decoded])
        self.assertIn('/some/page', _child_values(test, decoded[0]))

    def test_threat_is_decoded(self):
        test = _run(_egress_url('https://example.com/'))
        self.assertIn('External', _child_values(test, _pair(test, 'Threat')))

    def test_crid_timestamp(self):
        test = _run(_egress_url('https://example.com/'))
        oid = next(n for n in test.nodes.values() if n.data_type == 'mongo.objectid')
        self.assertEqual('6a3a8a884923cccddaebcfe8', oid.value)
        self.assertIn(1782221448, _child_values(test, oid))

    def test_other_region_without_threat(self):
        test = _run(_egress_url('https://example.com/', host='links.uk.defend.egress.com',
                                threat=None))
        self.assertIn('Egress message ID', _child_values(test, _pair(test, 'crId')))
        self.assertFalse([n for n in test.nodes.values()
                          if n.data_type == 'url.query.pair' and n.key == 'Threat'])

    def test_unescaped_full_original_link(self):
        """Some 2024 links put the full original URL in @OriginalLink without
        escaping it; Base64Url still decodes to the intact original."""
        destination = 'https://scanner.example.net/?d=1&r=show&u=http%3A%2F%2Fexample.com'
        test = _run(_full_original_link_url(destination))

        self.assertIn('Original link (as shown on the warning page)',
                      _child_values(test, _pair(test, '@OriginalLink')))
        base64url = _pair(test, 'Base64Url')
        self.assertIn(destination, _child_values(test, base64url))

    def test_full_original_link_is_rebuilt(self):
        destination = 'https://scanner.example.net/?d=1&r=show&u=http%3A%2F%2Fexample.com'
        test = _run(_full_original_link_url(destination))

        rebuilt = [n for n in test.nodes.values()
                   if n.parent_id == _pair(test, '@OriginalLink').node_id
                   and n.label == f'Rebuilt @OriginalLink: {destination}']
        self.assertEqual(1, len(rebuilt))
        # It matches Base64Url, which is unfurled already, so it is not unfurled again.
        self.assertEqual('descriptor', rebuilt[0].data_type)
        self.assertEqual(destination, rebuilt[0].value)
        self.assertFalse([n for n in test.nodes.values()
                          if n.parent_id == rebuilt[0].node_id])

    def test_spilled_parameters_are_marked(self):
        destination = 'https://scanner.example.net/?d=1&r=show&u=http%3A%2F%2Fexample.com'
        test = _run(_full_original_link_url(destination))

        for key in ('r', 'u'):
            self.assertIn('Part of @OriginalLink (not an Egress parameter)',
                          _child_values(test, _pair(test, key)), key)
        # The spilled pairs are kept as they were split, not replaced.
        self.assertEqual('show', _pair(test, 'r').value)

    def test_rebuilt_original_link_not_matching_base64url_is_unfurled(self):
        destination = 'https://scanner.example.net/?d=1&r=show'
        test = _run(_full_original_link_url(
            destination, base64url_destination='https://other.example.net/'))

        rebuilt = next(n for n in test.nodes.values()
                       if n.label == f'Rebuilt @OriginalLink: {destination}')
        self.assertEqual('url', rebuilt.data_type)
        self.assertIn('does <b>not</b> match', rebuilt.hover)
        self.assertIn('scanner.example.net', _child_values(test, rebuilt))

    def test_parameters_appended_after_hostname_form_are_not_spilled(self):
        url = _egress_url('https://example.com/page') + '&utm_source=newsletter'
        test = _run(url)

        self.assertNotIn('Part of @OriginalLink (not an Egress parameter)',
                         _child_values(test, _pair(test, 'utm_source')))
        self.assertFalse([n for n in test.nodes.values()
                          if (n.label or '').startswith('Rebuilt @OriginalLink')])

    def test_hostname_with_url_glued_on_is_not_full_form(self):
        """A capture can join two URLs, e.g. "...&@OriginalLink=host;https://...".
        The hostname form followed by junk is not the full-URL form."""
        first = _egress_url('https://example.com/page')
        test = _run(first + ';' + first)

        self.assertFalse([n for n in test.nodes.values()
                          if (n.label or '').startswith('Rebuilt @OriginalLink')])
        self.assertIn('Link format: 2025-02-28 or later', _child_values(test, _query(test)))

    def test_format_era(self):
        cases = [
            (_egress_url('https://example.com/'), 'Link format: 2025-02-28 or later'),
            (_egress_url('https://example.com/', threat=None),
             'Link format: Feb 2024 to Feb 2025'),
            (_full_original_link_url('https://example.com/?a=1&b=2'),
             'Link format: about Feb to Apr 2024'),
            (_egress_url('https://example.com/', threat=None, original_link=False),
             'Link format: Nov 2022 to Feb 2024'),
            (_egress_url('https://example.com/', threat=None, original_link=False, lang=None),
             'Link format: before Nov 2022'),
        ]
        for url, label in cases:
            test = _run(url)
            self.assertIn(label, _child_values(test, _query(test)), url)

    def test_format_era_with_percent_encoded_at(self):
        url = _egress_url('https://example.com/', threat=None).replace(
            '%40OriginalLink', '@OriginalLink').replace('@OriginalLink', '%40OriginalLink')
        test = _run(url)
        self.assertIn('Link format: Feb 2024 to Feb 2025', _child_values(test, _query(test)))

    def test_same_params_on_other_host_not_annotated(self):
        url = _egress_url('https://example.com/').replace(
            'links.us1.defend.egress.com', 'links.example.net')
        test = _run(url)
        self.assertNotIn('Egress message ID', _child_values(test, _pair(test, 'crId')))


if __name__ == '__main__':
    unittest.main()
