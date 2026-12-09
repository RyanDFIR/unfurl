import base64
import urllib.parse
import zlib
from unfurl.core import Unfurl
import unittest

# Synthetic values throughout: example.* domains and made-up IDs.
DEST = 'https://www.example.com/page?id=42'


def _data(fields):
    text = urllib.parse.urlencode(fields)
    return base64.urlsafe_b64encode(zlib.compress(text.encode(), 9)).decode().rstrip('=')


def _old_fields(dest=DEST):
    return [('c', '62716eea81501'), ('d', 'example.org'), ('m', 'AbCdEfGh_jK-'),
            ('s', 'bounces@example.net'), ('r', 'bob@example.org'), ('u', dest)]


def _new_fields(dest=DEST):
    return [('c', '3f2a9c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b'), ('d', '*'),
            ('m', '<20260101120000.abc123@mail.example.net>'),
            ('s', 'alice@example.net'), ('r', 'bob@example.org'), ('u', dest)]


def _linklock(data, host='linklock.titanhq.com', dest=DEST):
    return f'https://{host}/analyse?' + urllib.parse.urlencode({'url': dest, 'data': data})


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _pairs(test, key):
    return [n for n in test.nodes.values() if n.data_type == 'url.query.pair' and n.key == key]


def _children(test, parent):
    return [n for n in test.nodes.values() if n.parent_id == parent.node_id]


def _child_values(test, parent):
    return [n.value for n in _children(test, parent)]


def _data_children(test):
    return _child_values(test, _pairs(test, 'data')[0])


def _recovered(test):
    return [n for n in test.nodes.values()
            if n.data_type == 'descriptor' and str(n.value).startswith('Recovered data: ')]


class TestTitanHQLinkLock(unittest.TestCase):

    def test_outer_fields_are_annotated(self):
        test = _run(_linklock(_data(_old_fields())))
        self.assertIn('Original link (wrapped by TitanHQ Link Lock)',
                      _child_values(test, _pairs(test, 'url')[0]))
        self.assertIn('Link Lock message data', _child_values(test, _pairs(test, 'data')[0]))

    def test_inner_fields_are_annotated(self):
        test = _run(_linklock(_data(_old_fields())))
        expected = {
            'c': 'Link Lock ID (uniqid format)',
            'd': 'Recipient domain',
            'm': 'SpamTitan message ID',
            's': 'Sender address',
            'r': 'Recipient address',
            'u': 'Original link (as stored in data)',
        }
        for key, label in expected.items():
            with self.subTest(key=key):
                pair = _pairs(test, key)[0]
                self.assertIn(label, _child_values(test, pair))

    def test_uniqid_is_decoded_to_a_timestamp(self):
        test = _run(_linklock(_data(_old_fields())))
        c = _pairs(test, 'c')[0]
        micros = next(n for n in _children(test, c) if n.data_type == 'epoch-microseconds')
        # 0x62716eea seconds, 0x81501 microseconds
        self.assertEqual(0x62716eea * 1_000_000 + 0x81501, micros.value)
        self.assertTrue(any(
            n.data_type == 'timestamp.epoch-microseconds'
            and str(n.value).startswith('2022-05-03 18:05:30.529665')
            for n in _children(test, micros)))

    def test_uniqid_with_impossible_microseconds_is_not_decoded(self):
        fields = _old_fields()
        fields[0] = ('c', '62716eeaf4240')  # 0xf4240 = 1,000,000 microseconds
        test = _run(_linklock(_data(fields)))
        c = _pairs(test, 'c')[0]
        self.assertFalse(any(n.data_type == 'epoch-microseconds' for n in _children(test, c)))

    def test_newer_format_with_message_id(self):
        test = _run(_linklock(_data(_new_fields())))
        self.assertIn('Link Lock ID (UUID format)', _child_values(test, _pairs(test, 'c')[0]))
        self.assertIn('Message-ID header', _child_values(test, _pairs(test, 'm')[0]))
        self.assertIn('Recipient domain', _child_values(test, _pairs(test, 'd')[0]))

    def test_destination_is_unfurled(self):
        test = _run(_linklock(_data(_old_fields())))
        self.assertTrue(any(n.data_type == 'url.hostname' and n.value == 'www.example.com'
                            for n in test.nodes.values()))

    def test_data_with_trailing_junk_is_recovered(self):
        data = _data(_old_fields()) + '%'
        test = _run(_linklock(data))
        recovered = _recovered(test)
        self.assertEqual(1, len(recovered))
        self.assertTrue(recovered[0].value.startswith('Recovered data: c=62716eea81501&d=example.org'))
        self.assertIn('<code>%</code>', recovered[0].hover)
        self.assertNotIn('incomplete', recovered[0].hover)
        # The recovered fields are labelled, as text.
        fields = _data_children(test)
        self.assertIn('Recipient domain: example.org', fields)
        self.assertIn('Link Lock ID (uniqid format): 62716eea81501', fields)
        self.assertIn(0x62716eea * 1_000_000 + 0x81501, fields)
        # Even a complete u is not unfurled, since it came from damaged data.
        self.assertIn('Original link (as stored in data): ' + DEST, fields)
        self.assertEqual([], _pairs(test, 'u'))

    def test_truncated_data_is_recovered_and_flagged(self):
        data = _data(_old_fields())
        data = data[:len(data) * 2 // 3] + '%'
        test = _run(_linklock(data))
        recovered = _recovered(test)
        self.assertEqual(1, len(recovered))
        self.assertTrue(recovered[0].value.startswith('Recovered data: c=62716eea81501'))
        self.assertIn('incomplete', recovered[0].hover)

    def test_truncated_data_without_junk_is_flagged(self):
        # Cut short on a base64 boundary with nothing after it: the value decodes and
        # inflates without error, but the compressed stream does not end.
        data = _data(_old_fields())
        data = data[:len(data) - 8]
        test = _run(_linklock(data))
        recovered = _recovered(test)
        self.assertEqual(1, len(recovered))
        self.assertIn('incomplete', recovered[0].hover)
        # The generic decoder does not also add the partial text as if it were whole.
        data_pair = _pairs(test, 'data')[0]
        self.assertFalse(any(n.data_type == 'string' for n in _children(test, data_pair)))

    def test_partial_link_is_not_unfurled(self):
        data = _data(_old_fields('https://www.example.com/some/long/path/to/a/page?id=42'))
        data = data[:len(data) - 8]
        test = _run(_linklock(data, dest='https://www.example.net/'))
        partial = [v for v in _data_children(test)
                   if str(v).startswith('Original link (partial, not unfurled): https://www.exa')]
        self.assertEqual(1, len(partial))
        # Only the outer url parameter's destination is unfurled, not the partial u.
        hosts = {n.value for n in test.nodes.values() if n.data_type == 'url.hostname'}
        self.assertNotIn('www.example.com', hosts)
        self.assertIn('www.example.net', hosts)

    def test_doubly_encoded_truncated_data_is_not_unfurled(self):
        # Escaped twice, the value ends in "%253D". After query decoding it ends in "%3D",
        # and parse_url adds an unquoted copy ending in "=". That copy must not be
        # inflated by the generic decoder and split into pairs either.
        data = _data(_old_fields('https://www.example.com/some/long/path/to/a/page?id=42'))
        data = data[:len(data) - 8]
        data += '=' * (-len(data) % 4)
        url = _linklock('', dest='https://www.example.net/') + urllib.parse.quote(urllib.parse.quote(data))
        self.assertTrue(url.endswith('%253D'))
        test = _run(url)
        recovered = _recovered(test)
        self.assertEqual(1, len(recovered))
        self.assertIn('incomplete', recovered[0].hover)
        hosts = {n.value for n in test.nodes.values() if n.data_type == 'url.hostname'}
        self.assertNotIn('www.example.com', hosts)
        self.assertIn('www.example.net', hosts)
        self.assertEqual([], _pairs(test, 'u'))

    def _truncated_with_escaped_first_char(self, layers):
        data = _data(_old_fields('https://www.example.com/some/long/path/to/a/page?id=42'))
        data = data[:len(data) - 8]
        value = f'%{ord(data[0]):02X}' + data[1:]
        for _ in range(layers):
            value = urllib.parse.quote(value)
        return _linklock('', dest='https://www.example.net/') + value

    def _assert_recovered_once_and_not_unfurled(self, test):
        recovered = _recovered(test)
        self.assertEqual(1, len(recovered))
        self.assertIn('incomplete', recovered[0].hover)
        hosts = {n.value for n in test.nodes.values() if n.data_type == 'url.hostname'}
        self.assertNotIn('www.example.com', hosts)
        self.assertEqual([], _pairs(test, 'u'))

    def test_escaped_base64_character_is_still_recovered(self):
        # The first base64 character is itself %-escaped, so the data pair's value is
        # not base64 until unquoted. Recovery works from the unquoted value.
        test = _run(self._truncated_with_escaped_first_char(layers=1))
        self._assert_recovered_once_and_not_unfurled(test)

    def test_deeply_encoded_truncated_data_is_not_unfurled(self):
        # Four layers of escaping: parse_url adds a chain of unquoted string copies, and
        # the claim must follow the whole chain back to the data pair.
        url = self._truncated_with_escaped_first_char(layers=4)
        # After query decoding, the data pair's value starts with "%25252565".
        self.assertIn('data=%2525252565', url)
        test = _run(url)
        self._assert_recovered_once_and_not_unfurled(test)

    def test_many_escape_layers_do_not_reach_the_generic_inflater(self):
        # There is no layer limit to get past: twelve layers are still claimed, and
        # no undescribed partial text appears anywhere in the graph.
        test = _run(self._truncated_with_escaped_first_char(layers=12))
        self._assert_recovered_once_and_not_unfurled(test)
        # The inflated text starts with the "c" field; no string node may hold it.
        self.assertFalse(any(n.data_type == 'string' and str(n.value).startswith('c=62716eea81501')
                             for n in test.nodes.values()))

    def test_too_many_escape_layers_are_rejected_not_released(self):
        # Past the layer limit the value stays claimed and is rejected with a note:
        # nothing is inflated, by this parser or the generic one.
        test = _run(self._truncated_with_escaped_first_char(layers=40))
        notes = [n for n in test.nodes.values()
                 if str(n.value).startswith('Not decoded: more than')]
        self.assertEqual(1, len(notes))
        self.assertEqual([], _recovered(test))
        self.assertFalse(any(n.data_type == 'string' and str(n.value).startswith('c=62716eea81501')
                             for n in test.nodes.values()))
        self.assertEqual([], _pairs(test, 'u'))

    def test_doubly_encoded_whole_data_is_decoded(self):
        # A whole blob escaped twice is decoded from its unquoted copy, and labelled.
        data = _data(_old_fields())
        data += '=' * (-len(data) % 4)
        url = _linklock('') + urllib.parse.quote(urllib.parse.quote(data))
        test = _run(url)
        self.assertEqual([], _recovered(test))
        self.assertIn('Recipient domain', _child_values(test, _pairs(test, 'd')[0]))
        hosts = {n.value for n in test.nodes.values() if n.data_type == 'url.hostname'}
        self.assertIn('www.example.com', hosts)

    def test_data_over_the_size_limit_is_not_recovered(self):
        text = 'c=62716eea81501&u=' + 'a' * 1_100_000
        data = base64.urlsafe_b64encode(zlib.compress(text.encode(), 9)).decode().rstrip('=')
        test = _run(_linklock(data + '%'))
        self.assertEqual([], _recovered(test))
        data_pair = _pairs(test, 'data')[0]
        self.assertFalse(any(n.data_type in ('string', 'bytes') for n in _children(test, data_pair)))

    def test_clean_data_is_not_decoded_twice(self):
        test = _run(_linklock(_data(_old_fields())))
        data_pair = _pairs(test, 'data')[0]
        strings = [n for n in _children(test, data_pair) if n.data_type == 'string']
        self.assertEqual(1, len(strings))
        self.assertFalse(strings[0].label and strings[0].label.startswith('Recovered data'))

    def test_url_only_link_is_labelled(self):
        test = _run('https://linklock.titanhq.com/analyse?url=https%3A%2F%2Fwww.example.com%2F')
        self.assertIn('Original link (wrapped by TitanHQ Link Lock)',
                      _child_values(test, _pairs(test, 'url')[0]))

    def test_other_hosts_are_not_labelled(self):
        test = _run(_linklock(_data(_old_fields()), host='www.example.com'))
        labels = {n.value for n in test.nodes.values() if n.data_type == 'descriptor'}
        self.assertNotIn('Recipient domain', labels)
        self.assertNotIn('Link Lock message data', labels)
        self.assertFalse(any(n.data_type == 'epoch-microseconds' for n in test.nodes.values()))

    def test_destination_parameters_are_not_labelled(self):
        dest = 'https://www.example.com/page?c=62716eea81501&d=example.org&r=x'
        test = _run(_linklock(_data(_old_fields(dest)), dest=dest))
        for pair in _pairs(test, 'd'):
            parent = test.get_predecessor_node(pair)[0]
            if parent.data_type == 'url.query':
                self.assertNotIn('Recipient domain', _child_values(test, pair))


if __name__ == '__main__':
    unittest.main()
