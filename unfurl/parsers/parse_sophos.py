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

# Sophos Email (Sophos Central) rewrites links in inbound email so the
# destination is checked when the link is clicked ("Time-of-Click" protection).
# Rewritten links look like:
#
#   https://<aws-region>.protection.sophos.com/?d=<domain>&u=<base64 URL>&p=m&i=<base64 ID>
#       &t=<token>&h=<hex>&s=<encrypted blob>
#
# Older links carry e=<base64 email address> in place of i, and no s.
#
# The URL format is not publicly documented. The field meanings below come from
# real examples and are marked as observed or suspected accordingly. The base64
# values (u, e, i, t) are decoded by the generic parsers; this parser says what
# each one is, and checks d against the decoded u.

import base64
import binascii
import functools
import urllib.parse

sophos_edge = {
    'color': {
        'color': '#005BC8'
    },
    'title': 'Sophos Time-of-Click Parsing Functions',
    'label': '🛡️'
}

SOPHOS_DOMAIN = 'protection.sophos.com'

FIELDS = {
    'd': (
        'Domain of the original link',
        'Observed to be the registered domain (or the host name) of the URL in <code>u</code>. '
        'It is what the Sophos warning page shows the user.'),
    'u': (
        'Original link (wrapped by Sophos)',
        'The destination URL from the email, base64-encoded. It is decoded and unfurled '
        'separately below, and may itself be wrapped by another link-protection service.'),
    'e': (
        'Recipient email address (older links)',
        'Base64-encoded email address of the recipient whose mailbox received the link. '
        'Observed on links archived from 2019 on; newer links carry <code>i</code> instead.'),
    'i': (
        'Sophos customer ID (suspected)',
        'Base64-encoded 24-hex-character MongoDB ObjectID. One value is observed with links '
        'to many unrelated sites, across years, so it is suspected to identify the Sophos '
        'Central customer (the recipient\'s organization) rather than the email. The time '
        'in the ObjectID is then when that ID was created, which can be years before the '
        'link was; it was never later than an archived link\'s capture time.'),
    't': (
        'Link token (suspected signature)',
        'Base64 of a base64 string of 32 bytes (the length of a SHA-256 digest). Suspected '
        'to be a keyed signature that stops the link being altered.'),
    'h': (
        'Message ID (suspected)',
        '32 hex characters, observed to be shared by different links from the same email '
        'and never across customers, so suspected to identify the email.'),
    's': (
        'Encrypted link data',
        'Base64 of a version byte (<code>0x01</code>), the marker '
        '<code>SOPHTOCENCRYPTIV</code> ("Sophos time-of-click encrypt IV"), and encrypted '
        'data. It cannot be read without Sophos\' key.'),
    'p': (
        'Unknown parameter',
        'Observed only with the value <code>m</code>. Meaning unknown.'),
}


def _b64decode_text(value):
    value = value.replace('-', '+').replace('_', '/').replace('\\', '')
    try:
        return base64.b64decode(value + '=' * (-len(value) % 4)).decode('utf-8')
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _host_of(url):
    # A bare host ("example.com/path") gets a "//" so urlsplit reads it as the host; a
    # full or scheme-relative ("//example.com/path") URL is parsed as it is.
    if '://' not in url and not url.startswith('//'):
        url = f'//{url}'
    try:
        return (urllib.parse.urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''


def _parent_query(unfurl, node):
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.query':
            return parent.value
    return None


@functools.lru_cache(maxsize=32)
def destination_host(query):
    """Read the original link's host out of a Sophos query, once per query.

    Returns (host, reason): a host to compare d with, or None and why not.
    """
    pairs = urllib.parse.parse_qsl(query.replace('&amp;', '&'), keep_blank_values=True)
    destinations = [value for key, value in pairs if key in ('u', 'amp;u')]
    if not destinations:
        return None, None
    if len(destinations) > 1:
        return None, (f'Not checked against u: the link has {len(destinations)} u values',
                      '<code>d</code> is normally the domain of the URL in <code>u</code>, but this '
                      'link carries <code>u</code> more than once, so there is no single original '
                      'link to compare it with. Each <code>u</code> value is unfurled separately.')
    value = destinations[0]
    # Base64 never contains "%", so a "%" is a layer of escaping left on the value.
    if '%' in value:
        value = urllib.parse.unquote(value)
    decoded = _b64decode_text(value)
    if not decoded:
        return None, ('Not checked against u: u could not be decoded',
                      '<code>d</code> is normally the domain of the URL in <code>u</code>, but '
                      '<code>u</code> did not base64-decode to text, so they were not compared.')
    # An email link has no host to compare (d is then the email address).
    if decoded.lower().startswith('mailto:'):
        return None, None
    return _host_of(decoded) or None, None


def _check_domain(unfurl, node):
    """Say whether d matches the host of the decoded u."""
    query = _parent_query(unfurl, node)
    if not query:
        return
    host, reason = destination_host(query)
    if reason:
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=reason[0], hover=reason[1],
            parent_id=node.node_id, incoming_edge_config=sophos_edge)
        return
    domain = node.value.lower()
    if not host:
        return
    if host == domain or host.endswith('.' + domain):
        return
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=f'Does not match the original link\'s host ({host})',
        hover='<code>d</code> is normally the domain of the URL in <code>u</code>. Here it is not, '
              'so one of them may have been altered after Sophos created the link.',
        parent_id=node.node_id, incoming_edge_config=sophos_edge)


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    key = node.key[4:] if isinstance(node.key, str) and node.key.startswith('amp;') else node.key
    if key not in FIELDS:
        return

    if not unfurl.preceding_domain_matches(node, SOPHOS_DOMAIN):
        return

    label, hover = FIELDS[key]
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=sophos_edge)

    if key == 'd':
        _check_domain(unfurl, node)
