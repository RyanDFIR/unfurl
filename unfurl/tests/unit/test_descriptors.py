from unfurl.core import Unfurl
import unittest


def _children(test, node_id):
    return [n for n in test.nodes.values() if n.parent_id == node_id]


class TestDescriptorsAreNotParsed(unittest.TestCase):
    """A descriptor explains its parent; its text is not input for the parsers."""

    def _descriptor(self, value):
        test = Unfurl(remote_lookups=False)
        test.add_to_queue(data_type='descriptor', key=None, value=value)
        test.parse_queue()
        descriptor = next(n for n in test.nodes.values() if n.data_type == 'descriptor')
        return test, descriptor

    def test_url_value_is_not_unfurled(self):
        test, descriptor = self._descriptor('https://example.com/a/b?x=1')
        self.assertEqual('descriptor', descriptor.data_type)
        self.assertEqual([], _children(test, descriptor.node_id))

    def test_escaped_value_is_not_unquoted(self):
        test, descriptor = self._descriptor('Name: caf%C3%A9%20menu')
        self.assertEqual([], _children(test, descriptor.node_id))

    def test_hex_value_is_not_decoded(self):
        test, descriptor = self._descriptor('551a3fcfda')
        self.assertEqual([], _children(test, descriptor.node_id))

    def test_same_value_as_other_type_is_still_parsed(self):
        test = Unfurl(remote_lookups=False)
        test.add_to_queue(data_type='url', key=None, value='https://example.com/a/b?x=1')
        test.parse_queue()
        self.assertTrue([n for n in test.nodes.values() if n.data_type == 'url.query.pair'])


if __name__ == '__main__':
    unittest.main()
