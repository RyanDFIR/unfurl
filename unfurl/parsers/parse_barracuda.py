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

# Barracuda Link Protection (part of Barracuda Email Gateway Defense, formerly
# Email Security Service) rewrites links in inbound email to
# linkprotect.cudasvc.com/url?a=<original link>&c=<token>&typo=<flag>, so the
# destination can be checked when the link is clicked.
#
# Barracuda documents the feature and shows one rewritten link, but does not
# explain the parameters. The meanings below come from that example and from
# real links, and each hover says how well it is supported.
#
# References:
#   Barracuda, Understanding Link Protection (shows a rewritten link):
#     https://documentation.campus.barracuda.com/wiki/spaces/EGD/pages/2850935/Understanding+Link+Protection
#   IRONSCALES write-up of a lure chaining Egress Defend and Barracuda links:
#     https://ironscales.com/threat-intelligence/regions-benefits-lure-egress-barracuda-redirect-laundering

import base64
import binascii
import re
import urllib.parse

barracuda_edge = {
    'color': {
        'color': '#0067B1'
    },
    'title': 'Barracuda Link Protection Parsing Functions',
    'label': '🛡️'
}

BARRACUDA_DOMAIN = 'linkprotect.cudasvc.com'

# The warning page links to Barracuda's security awareness videos, carrying the
# original link and the category of threat it was flagged for.
WARNING_VIDEO_PATH = '/security-videos.html'

# c = <marker>,<version>,<token><padding>. The token is base64url; its "="
# padding is written as ",". Observed markers are "E" (and "e" in copies that
# were lowercased), and the only observed version is "1".
C_RE = re.compile(r'^(?P<marker>[A-Za-z]),(?P<version>[^,]*),(?P<token>[A-Za-z0-9_-]+)(?P<padding>,{0,2})$')

# Barracuda escapes the original link in a, but some copies have it unescaped
# ("a=https://..."), so the link's own "&" parameters spill into the Barracuda
# URL's query (a Constant Contact link even brings its own "c").
UNESCAPED_A_RE = re.compile(r'(?:^|&)a=(?=[A-Za-z][A-Za-z0-9+.-]*://)')

# Where an unescaped original link ends: the next Barracuda parameter. A "c" only
# counts if its whole value, once percent-decoded, has the token shape: the marker
# "E" (or "e" in lowercased copies, the only markers seen), a version, at least 16
# base64url characters and up to two padding commas. A destination's own "c" that
# merely starts with a letter and a comma is kept as part of the link.
BARRACUDA_TOKEN_RE = re.compile(r'^[Ee],[A-Za-z0-9]{1,4},[A-Za-z0-9_-]{16,},{0,2}$')
BOUNDARY_KEYS = ('typo', 'ancr_add')
# On the warning page's video link, "r" (the threat category) is also Barracuda's.
WARNING_VIDEO_BOUNDARY_KEYS = BOUNDARY_KEYS + ('r',)

A_HOVER = (
    'The original link from the email, which Barracuda Link Protection checks when it '
    'is clicked. It is unfurled separately. It may itself be another wrapped link (for '
    'example a mail tracking redirect or another link-protection service), and the '
    'Barracuda link may in turn be wrapped by another service, such as Microsoft Safe '
    'Links or Egress Defend.')

C_HOVER = (
    'Barracuda Link Protection token. The format is not documented. In real links it '
    'is <code>E,1,</code> followed by a base64url value whose "<code>=</code>" padding '
    'is written as "<code>,</code>" (zero to two trailing commas, always matching the '
    'value\'s length). The decoded value is 78 to 93 bytes with no visible structure, '
    'no constant bytes and no embedded timestamp, so it is suspected to be encrypted or '
    'signed data about the link or message. Links to the same destination carry '
    'different tokens.')

TYPO_HOVER = (
    'Suspected to be whether Barracuda\'s Typosquatting Protection applies to this '
    'link. Barracuda\'s own example link has <code>typo=1</code>, and its documentation '
    'says that when Link Protection and Typosquatting Protection are both on, a click '
    'on a link to a typosquatted domain shows a warning page instead of redirecting. '
    'Observed values: <code>1</code> and <code>0</code>. The parameter is absent from '
    'some links.')

ANCR_ADD_HOVER = (
    'Not documented. Observed only as <code>ancr_add=1</code>, on a small share of '
    'links. The destinations it appears with are mostly bare site addresses (such as '
    '<code>https://www.example.gov</code>), so it is suspected to mean Barracuda added '
    'the link (an HTML anchor) itself, around a web address written as plain text in '
    'the email. This is a guess and is not confirmed.')

R_HOVER = (
    'Category of threat shown on the Barracuda warning page, passed to the security '
    'video page it links to. Observed values: <code>phishing-sites</code>, '
    '<code>infected-sites</code>, <code>malicious</code>, <code>mobile-malicious</code>, '
    '<code>spam</code> and <code>spyware</code>.')


def _decoded_length(token, padding):
    """Byte length of the token decoded as base64url, or None if it does not decode."""
    if (len(token) + len(padding)) % 4:
        return None
    try:
        return len(base64.urlsafe_b64decode(token + '=' * len(padding)))
    except (binascii.Error, ValueError):
        return None


def _parse_c(unfurl, node):
    common = dict(key=None, parent_id=node.node_id, incoming_edge_config=barracuda_edge)
    m = C_RE.match(node.value)
    if not m:
        unfurl.add_to_queue(
            data_type='descriptor', value='Barracuda Link Protection token (unrecognized form)',
            hover=C_HOVER + '<br><br>This value does not have the usual '
                            '<code>E,1,&lt;token&gt;</code> form. It may be truncated or '
                            'altered.',
            **common)
        return

    unfurl.add_to_queue(
        data_type='descriptor', value='Barracuda Link Protection token', hover=C_HOVER, **common)

    marker, version = m.group('marker'), m.group('version')
    unfurl.add_to_queue(
        data_type='descriptor', value=f'Token marker: {marker}',
        hover='First field of the token. Every complete real token observed starts with '
              '<code>E</code> (sometimes <code>e</code>, in copies that were lowercased). '
              'Its meaning is not known.',
        **common)
    unfurl.add_to_queue(
        data_type='descriptor', value=f'Token version: {version}',
        hover='Second field of the token. The only value observed is <code>1</code>. It is '
              'suspected to be a format or key version.',
        **common)

    token, padding = m.group('token'), m.group('padding')
    length = _decoded_length(token, padding)
    if length is None:
        detail = ('It does not decode as base64url with the trailing commas read as '
                  'padding, so it may be truncated.')
    else:
        detail = (f'It decodes as base64url (with {len(padding)} trailing comma(s) read as '
                  f'"<code>=</code>" padding) to {length} bytes with no visible structure.')
    # A descriptor, not a string: the bytes look random, so letting the generic
    # parsers decode them would only produce noise.
    unfurl.add_to_queue(
        data_type='descriptor', value=token + padding, label=f'Token data: {token}{padding}',
        hover=f'Opaque token data, suspected to be encrypted or signed. {detail}',
        **common)


def _parent_query(unfurl, node):
    """The raw query string a query pair was split from, or None."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.query':
            return parent.value
    return None


def _is_boundary(raw_pair, boundary_keys):
    """Whether a raw "key=value" segment is a Barracuda parameter. Key and value
    are percent-decoded before checking, so an encoded token still counts."""
    key, sep, value = raw_pair.partition('=')
    if not sep:
        # A bare "typo" (no "=") is a destination parameter, not Barracuda's.
        return False
    key = urllib.parse.unquote(key).lower()
    if key in boundary_keys:
        return True
    return key == 'c' and bool(BARRACUDA_TOKEN_RE.match(urllib.parse.unquote(value)))


def _spilled_a(query, path=''):
    """Return (original, wrapper_index) if the original link was inserted without
    escaping and its "&" parameters were split off into the Barracuda URL's own
    query; else (None, None).

    original is the link as written in the raw query: from "a=" up to the first
    Barracuda parameter after it (a complete token, typo, ancr_add, or on the
    warning page's video link r). wrapper_index says which "a" pair (counting
    from 0, in query order) is the Barracuda URL's own.
    """
    m = UNESCAPED_A_RE.search(query)
    if not m:
        return None, None
    rest = query[m.end():]
    boundary_keys = WARNING_VIDEO_BOUNDARY_KEYS if path == WARNING_VIDEO_PATH else BOUNDARY_KEYS
    segments = rest.split('&')
    for i in range(1, len(segments)):
        if _is_boundary(segments[i], boundary_keys):
            original = '&'.join(segments[:i])
            break
    else:
        original = rest
    if '&' not in original:
        return None, None
    before = urllib.parse.parse_qsl(query[:m.start()], keep_blank_values=True)
    return original, sum(1 for k, _ in before if k == 'a')


def _a_occurrence(unfurl, node):
    """Which "a" pair (counting from 0, in query order) this node is. parse_url
    adds a query's pairs in order, so node IDs follow query order."""
    siblings = [n for n in unfurl.nodes.values()
                if n.parent_id == node.parent_id and n.data_type == 'url.query.pair'
                and n.key == 'a']
    return sorted(n.node_id for n in siblings).index(node.node_id)


def _spilled_pairs(original):
    """The (key, value) pairs that urllib split out of an unescaped original link,
    decoded as parse_url decodes query pairs."""
    if not original:
        return []
    return urllib.parse.parse_qsl(original.split('&', 1)[1], keep_blank_values=True)


def _rebuild_a(unfurl, node, original):
    unfurl.add_to_queue(
        data_type='url', key=None, value=original,
        label=f'Rebuilt original link: {original}',
        hover='The original link in <code>a</code> was not escaped, so its '
              '"<code>&</code>" parameters were split off as if they were parameters of '
              'the Barracuda URL. This is the value rebuilt from the URL as written: '
              'everything from <code>a=</code> up to the next Barracuda parameter. '
              'Real Barracuda links escape <code>a</code>, so this copy was probably '
              'unescaped after Barracuda made it.',
        parent_id=node.node_id, incoming_edge_config=barracuda_edge)


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    if not unfurl.preceding_domain_matches(node, BARRACUDA_DOMAIN):
        return

    common = dict(key=None, parent_id=node.node_id, incoming_edge_config=barracuda_edge)
    path = unfurl.find_preceding_path(node)
    original, wrapper_index = _spilled_a(_parent_query(unfurl, node) or '', path)

    # With an unescaped original link, only the "a" pair at the position where it
    # starts is Barracuda's; any other "a" belongs to the original link and is
    # handled below, even if its value is the same.
    if node.key == 'a' and (not original or _a_occurrence(unfurl, node) == wrapper_index):
        unfurl.add_to_queue(
            data_type='descriptor', value='Original link (wrapped by Barracuda Link Protection)',
            hover=A_HOVER, **common)
        if original:
            _rebuild_a(unfurl, node, original)
        return

    if (node.key, node.value) in _spilled_pairs(original):
        unfurl.add_to_queue(
            data_type='descriptor', value='Part of the original link (not a Barracuda parameter)',
            hover='This parameter belongs to the original link in <code>a</code>, which was '
                  'not escaped, so its "<code>&</code>" parameters were split off as if they '
                  'were parameters of the Barracuda URL. See the rebuilt original link node.',
            **common)
        return

    if node.key == 'c':
        _parse_c(unfurl, node)

    elif node.key == 'typo':
        unfurl.add_to_queue(
            data_type='descriptor', value=f'Typosquatting check flag: {node.value}',
            hover=TYPO_HOVER, **common)

    elif node.key == 'ancr_add':
        unfurl.add_to_queue(
            data_type='descriptor', value=f'Link added by Barracuda (suspected): {node.value}',
            hover=ANCR_ADD_HOVER, **common)

    elif node.key == 'r' and path == WARNING_VIDEO_PATH:
        unfurl.add_to_queue(
            data_type='descriptor', value=f'Threat category on warning page: {node.value}',
            hover=R_HOVER, **common)
