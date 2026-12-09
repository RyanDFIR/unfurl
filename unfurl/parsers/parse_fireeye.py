# Copyright 2026 Ryan Benson
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# FireEye (now Trellix) Email Security rewrites links in inbound email so the
# destination is checked when the link is clicked. Rewritten links look like:
#
#   https://protect2.fireeye.com/url?k=<key>&q=1&u=<original URL>
#   https://protect2.fireeye.com/v1/url?k=<key>&q=1&e=<UUID>&u=<original URL>
#
# The URL format is not publicly documented. The field meanings below come from
# real examples and are marked as observed or suspected accordingly.
#
# The k value has five hex groups: A-B-C-D-E (8, 8, 8, 12 and 16 characters).
# Observed in real links:
#   - A XOR B is the same for every link from one appliance (one D value), and
#     reads as a Unix time between 2019 and 2021, never later than the link's
#     first archive capture.
#   - A XOR C is the same for groups of appliances, so suspected to identify the
#     customer.
#   - D is a MAC address on on-premises appliances (mostly Super Micro hardware),
#     and ASCII text such as "EDUSW2" or "EDEUW1" (an AWS-style region) on cloud
#     deployments.
#   - E looks like a truncated signature.

import functools
import re
import urllib.parse

fireeye_edge = {
    'color': {
        'color': '#C8102E'
    },
    'title': 'FireEye / Trellix Email Security Parsing Functions',
    'label': '🛡️'
}

FIREEYE_DOMAIN = 'protect2.fireeye.com'

# The rewritten-link pages. Other pages on the host (images, Cloudflare pages) are not links.
REWRITE_PATHS = ('/url', '/v1/url')

KEY_RE = re.compile(r'^([0-9a-f]{8})-([0-9a-f]{8})-([0-9a-f]{8})-([0-9a-f]{12})-([0-9a-f]{16})$')

FIELDS = {
    'k': (
        'FireEye link key',
        'Five hex groups. Their parts are decoded below. The meanings are inferred from '
        'real links, not documented.'),
    'u': (
        'Original link (wrapped by FireEye)',
        'The destination URL from the email. It is often inserted without escaping, so '
        'any "<code>&</code>" parameters of the original URL appear as extra parameters of '
        'the FireEye link.'),
    'q': (
        'Unknown parameter',
        'Observed only with the value <code>1</code>. Meaning unknown.'),
    'e': (
        'Event or message ID (suspected)',
        'Observed on <code>/v1/url</code> links as a UUID. Meaning unknown.'),
}


def _field(unfurl, node, data_type, value, label, hover):
    unfurl.add_to_queue(
        data_type=data_type, key=None, value=value, label=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=fireeye_edge)


def _decode_key(unfurl, node):
    m = KEY_RE.match(node.value)
    if not m:
        return
    a, b, c = (int(g, 16) for g in m.groups()[:3])
    device, signature = m.group(4), m.group(5)

    seconds = a ^ b
    _field(unfurl, node, 'epoch-seconds', seconds,
           f'Appliance time (1st XOR 2nd group): {seconds}',
           'The first and second groups XORed together. Observed to be the same for every '
           'link from one appliance, and to read as a Unix time between 2019 and 2021, never '
           'later than a link\'s first archive capture. Suspected to be when the appliance\'s '
           'link-rewriting key was set up, not when this link was made.')

    _field(unfurl, node, 'descriptor', f'Customer ID (suspected): {a ^ c:08x}',
           f'Customer ID (suspected, 1st XOR 3rd group): {a ^ c:08x}',
           'The first and third groups XORed together. Observed to be the same across several '
           'appliances, so suspected to identify the customer.')

    try:
        text = bytes.fromhex(device).decode('ascii')
    except UnicodeDecodeError:
        text = ''
    if text.isalnum() and text.isupper():
        _field(unfurl, node, 'descriptor', f'Cloud deployment: {text}',
               f'Cloud deployment (4th group as text): {text}',
               'The fourth group is ASCII text on links from FireEye\'s cloud service. Observed '
               'values look like <code>ED</code> followed by a region, such as '
               '<code>EDUSW2</code> (US West 2) or <code>EDEUW1</code> (EU West 1).')
    else:
        mac = ':'.join(device[i:i + 2] for i in range(0, 12, 2))
        _field(unfurl, node, 'mac-address', mac, f'Appliance MAC address (4th group): {mac}',
               'On links from on-premises appliances the fourth group is observed to be a MAC '
               'address, mostly from Super Micro Computer, the maker of FireEye appliance '
               'hardware. It identifies the appliance that rewrote the link.')

    _field(unfurl, node, 'descriptor', f'Signature (suspected): {signature}',
           f'Signature (suspected, 5th group): {signature}',
           'The last group varies with every link. Suspected to be a truncated keyed signature '
           'that stops the link being altered.')


def _parent_query(unfurl, node):
    """The raw query string a pair was split from, or None for a fragment or path-parameter pair."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.query':
            return parent.value
    return None


@functools.lru_cache(maxsize=32)
def split_query(query):
    """Split a FireEye query into (wrapper pairs, spilled pairs, raw original link).

    FireEye puts u last, and often inserts the original link without escaping it.
    Everything after the first "u=" in the raw query is then the original link, and
    any "&" parameters in it were split off as if they were FireEye's own. Pairs are
    decoded as parse_url decodes them, so they can be compared with its nodes.
    """
    tokens = query.split('&')
    for i, token in enumerate(tokens):
        if urllib.parse.unquote_plus(token.split('=', 1)[0]) == 'u':
            break
    else:
        return frozenset(urllib.parse.parse_qsl(query, keep_blank_values=True)), frozenset(), None
    wrapper = frozenset(urllib.parse.parse_qsl('&'.join(tokens[:i + 1]), keep_blank_values=True))
    spilled = frozenset(urllib.parse.parse_qsl('&'.join(tokens[i + 1:]), keep_blank_values=True))
    raw_link = '&'.join(tokens[i:]).partition('=')[2] if spilled else None
    return wrapper, spilled, raw_link


def _label_spilled(unfurl, node, ambiguous):
    if ambiguous:
        label = 'Ambiguous: FireEye parameter or part of the original link'
        hover = ('The same parameter appears both before <code>u</code> and after it, where the '
                 'original link\'s own parameters end up when FireEye does not escape it. Which '
                 'one this is cannot be told, so it is not decoded as a FireEye field.')
    else:
        label = 'Part of the original link in u (not a FireEye parameter)'
        hover = ('FireEye put the original link last, in <code>u</code>, without escaping it, so '
                 'its own "<code>&</code>" parameters were split off as if they were FireEye\'s. '
                 'This one comes after <code>u</code>. See the rebuilt original link under '
                 '<code>u</code>.')
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=fireeye_edge)


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    if not unfurl.preceding_domain_matches(node, FIREEYE_DOMAIN):
        return

    # Only the rewritten-link pages, and only real query pairs (not a fragment's).
    query = _parent_query(unfurl, node)
    if query is None or unfurl.find_preceding_path(node) not in REWRITE_PATHS:
        return

    wrapper, spilled, raw_link = split_query(query)
    pair = (node.key, node.value)
    if pair in spilled:
        _label_spilled(unfurl, node, ambiguous=pair in wrapper)
        return

    if node.key not in FIELDS:
        return

    label, hover = FIELDS[node.key]
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=fireeye_edge)

    if node.key == 'k':
        _decode_key(unfurl, node)
    elif node.key == 'u' and raw_link:
        unfurl.add_to_queue(
            data_type='url', key=None, value=raw_link, label=f'Rebuilt original link: {raw_link}',
            hover='Everything after <code>u=</code> in the FireEye link, as written. FireEye did not '
                  'escape the original link, so <code>u</code> alone holds only the part before its '
                  'first "<code>&</code>". This assumes, as observed, that <code>u</code> is the '
                  'last FireEye parameter.',
            parent_id=node.node_id, incoming_edge_config=fireeye_edge)
