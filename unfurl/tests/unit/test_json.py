from urllib.parse import quote

from unfurl.core import Unfurl
import unittest


def json_children(unfurl_instance, parent_id):
    return [n for n in unfurl_instance.nodes.values()
            if n.data_type == 'json' and n.parent_id == parent_id]


class TestJsonArrays(unittest.TestCase):

    def unfurl_without_errors(self, value):
        test = Unfurl(remote_lookups=False)
        test.add_to_queue(data_type='url', key=None, value=value)
        with self.assertNoLogs('unfurl', level='ERROR'):
            test.parse_queue()
        return test

    def query_value_node(self, test, value):
        return next(n for n in test.nodes.values()
                    if n.data_type == 'url.query.pair' and n.value == value)

    def test_top_level_array_of_mixed_items(self):
        """Every item becomes a node, labeled by type: nulls and numbers used to raise."""

        array = '[null,1,"a",{"k":2},[3,4],true]'
        test = self.unfurl_without_errors(f'https://example.com/?x={quote(array)}')

        items = json_children(test, self.query_value_node(test, array).node_id)
        self.assertEqual(
            [(None, 'null'), (1, '1'), ('a', 'a'), ({'k': 2}, '{1 keys}'),
             ([3, 4], '[2 items]'), (True, 'true')],
            [(n.value, n.label) for n in sorted(items, key=lambda n: n.node_id)])

    def test_nested_array_items_are_labeled(self):
        obj = '{"a":[null,{"b":1}]}'
        test = self.unfurl_without_errors(f'https://example.com/?x={quote(obj)}')

        a_node = next(n for n in test.nodes.values() if n.data_type == 'json' and n.key == 'a')
        items = json_children(test, a_node.node_id)
        self.assertEqual(['null', '{1 keys}'],
                         [n.label for n in sorted(items, key=lambda n: n.node_id)])


if __name__ == '__main__':
    unittest.main()
