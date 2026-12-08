import base64
import uuid
from unfurl.core import Unfurl
from unfurl.parsers.parse_edgepilot import decode_link_id
import unittest

# A made-up GUID whose EdgePilot encoding contains both "_" and "-", the two
# characters where EdgePilot's alphabet differs from standard base64url.
GUID = uuid.UUID('fbefbefb-3ea6-4f2c-bffe-40456eb34735')


def _encode(guid):
    """Encode a GUID the way EdgePilot does: .NET byte order, base64 with
    "+" -> "_" and "/" -> "-", no padding."""
    b64 = base64.b64encode(guid.bytes_le).decode().rstrip('=')
    return b64.translate(str.maketrans({'+': '_', '/': '-'}))


LINK_ID = _encode(GUID)


def _run(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def _segment(test, position):
    return next(n for n in test.nodes.values()
                if n.data_type == 'url.path.segment' and n.key == position)


def _children(test, parent):
    return [n for n in test.nodes.values() if n.parent_id == parent.node_id]


class TestEdgePilot(unittest.TestCase):

    def test_fixture_exercises_the_swapped_alphabet(self):
        self.assertIn('_', LINK_ID)
        self.assertIn('-', LINK_ID)
        # Standard base64url decoding gives a different (wrong) GUID.
        wrong = uuid.UUID(bytes_le=base64.urlsafe_b64decode(LINK_ID + '=='))
        self.assertNotEqual(GUID, wrong)

    def test_decode_link_id(self):
        self.assertEqual(GUID, decode_link_id(LINK_ID))
        self.assertIsNone(decode_link_id('tooShort'))
        self.assertIsNone(decode_link_id('not base64 at all!!!!!'))

    def test_link_is_parsed(self):
        test = _run(f'https://link.edgepilot.com/s/1a2b3c4d/{LINK_ID}?u=https://www.example.com/page')

        check = _children(test, _segment(test, 2))
        self.assertIn('EdgePilot link check value', [n.value for n in check])

        link_id = [n for n in _children(test, _segment(test, 3)) if n.data_type == 'uuid']
        self.assertEqual(1, len(link_id))
        self.assertEqual(GUID.hex, link_id[0].value)
        self.assertEqual(f'EdgePilot link ID: {GUID}', link_id[0].label)
        self.assertTrue(any(n.data_type == 'uuid-parsed' and 'Version 4' in str(n.label)
                            for n in _children(test, link_id[0])))

        u = next(n for n in test.nodes.values() if n.data_type == 'url.query.pair' and n.key == 'u')
        self.assertIn('Original link (wrapped by EdgePilot)', [n.value for n in _children(test, u)])
        self.assertTrue(any(n.data_type == 'url.hostname' and n.value == 'www.example.com'
                            for n in test.nodes.values()))

    def test_other_paths_are_not_labelled(self):
        test = _run(f'https://link.edgepilot.com/x/1a2b3c4d/{LINK_ID}')
        self.assertFalse(any(n.data_type == 'uuid' for n in test.nodes.values()))
        self.assertFalse(any(n.value == 'EdgePilot link check value' for n in test.nodes.values()))

    def test_other_hosts_are_not_labelled(self):
        test = _run(f'https://www.example.com/s/1a2b3c4d/{LINK_ID}?u=https://www.example.org/')
        self.assertFalse(any(n.data_type == 'uuid' for n in test.nodes.values()))
        self.assertFalse(any(n.data_type == 'descriptor' and 'EdgePilot' in str(n.value)
                             for n in test.nodes.values()))

    def test_link_id_is_not_read_as_an_ordered_uuid(self):
        # A random v4 GUID starting 8a to 9f matches parse_uuid's Laravel "Ordered UUID"
        # heuristic, which would show a timestamp. An EdgePilot link ID has none.
        guid = uuid.UUID('9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d')
        test = _run(f'https://link.edgepilot.com/s/1a2b3c4d/{_encode(guid)}?u=https://www.example.com/')

        link_id = [n for n in test.nodes.values() if n.data_type == 'uuid']
        self.assertEqual(1, len(link_id))
        self.assertEqual(guid.hex, link_id[0].value)
        children = _children(test, link_id[0])
        self.assertTrue(any(n.data_type == 'uuid-parsed' and 'Version 4' in str(n.label)
                            for n in children))
        self.assertFalse(any(n.data_type == 'epoch-ten-microseconds' for n in children))
        self.assertFalse(any('Ordered UUID' in str(n.value) for n in children))
        self.assertFalse(any(n.data_type.startswith('timestamp') for n in test.nodes.values()))

    def test_other_uuids_still_get_the_generic_notes(self):
        # The same GUID in plain form on another site is left to parse_uuid.
        test = _run('https://www.example.com/item/9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d')
        self.assertTrue(any(n.data_type == 'epoch-ten-microseconds' for n in test.nodes.values()))

    def test_truncated_link_id_is_not_decoded(self):
        test = _run(f'https://link.edgepilot.com/s/1a2b3c4d/{LINK_ID[:12]}')
        self.assertFalse(any(n.data_type == 'uuid' for n in test.nodes.values()))
        # The check value is still labelled.
        self.assertIn('EdgePilot link check value',
                      [n.value for n in _children(test, _segment(test, 2))])


if __name__ == '__main__':
    unittest.main()
