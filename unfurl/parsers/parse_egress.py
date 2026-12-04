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

# Egress Defend (now part of KnowBe4) rewrites links in inbound email to
# links.<region>.defend.egress.com, so the destination can be checked when the
# link is clicked. The "/Warning" page is the interstitial shown to the user.
#
# The URL format is not publicly documented. The field meanings below come from
# decoding real examples and are marked as observed or suspected accordingly.
#
# References:
#   KnowBe4 Defend link scanning (describes behavior, not URL format):
#     https://support.knowbe4.com/hc/en-us/articles/35666055286931-Defend-Link-Scanning-Overview
#   IRONSCALES write-up of a lure using a Defend /Warning link:
#     https://ironscales.com/threat-intelligence/regions-benefits-lure-egress-barracuda-redirect-laundering

import base64
import re
import urllib.parse
import zlib

egress_edge = {
    'color': {
        'color': '#6A1B9A'
    },
    'title': 'Egress Defend Parsing Functions',
    'label': '🛡️'
}

EGRESS_DOMAIN = 'defend.egress.com'

# Query parameter -> (label, hover). The values are decoded by the generic
# parsers (crId by parse_mongo, Threat and Base64Url by parse_compressed, the
# decoded URL by parse_url); this parser only says what each one is.
FIELDS = {
    'crId': (
        'Egress message ID',
        'Suspected per-message identifier: different links from the same email '
        'share one <code>crId</code>. The value is a MongoDB ObjectID, so its first '
        '4 bytes are a Unix timestamp. Observed timestamps always predate the URL\'s '
        'capture, consistent with the time Egress processed the message.'),
    'Domain': (
        'Recipient organization domain',
        'Suspected to be the domain of the Egress Defend customer whose mailbox '
        'received the email (not the sender). One <code>Domain</code> value is '
        'observed with links from many unrelated senders, and with organizations '
        'that later republished the rewritten links on their own sites.'),
    'Threat': (
        'Threat indicator(s) shown on the warning page',
        'Base64url-encoded, zlib-compressed text naming why the warning was shown. '
        'Observed values: <code>External</code> (the email came from outside the '
        'recipient\'s organization) and <code>Suspicious</code>. Only present on '
        'links whose <code>crId</code> dates from late February 2025 or later.'),
    'Lang': (
        'Warning page language',
        'Language used for the Egress Defend warning page.'),
    'Base64Url': (
        'Original link (wrapped by Egress Defend)',
        'The destination URL from the email, base64url-encoded and zlib-compressed. '
        'It is decoded and unfurled separately below. It may itself be wrapped by '
        'another link-protection service.'),
    '@OriginalLink': (
        'Original link (as shown on the warning page)',
        'The original link\'s hostname. On some 2024 links it is instead the full '
        'original URL, inserted without escaping, so any "<code>&</code>" '
        'parameters of that URL appear as extra top-level parameters of the Egress '
        'URL. <code>Base64Url</code> holds the original link intact.'),
}

# Where @OriginalLink starts in the raw query. Some copies percent-encode the '@'.
ORIGINAL_LINK_MARKERS = ('@OriginalLink=', '%40OriginalLink=')

# The full-URL form of @OriginalLink starts with a scheme. Checking only for "://"
# anywhere would also match a hostname with something glued on after it (one real
# capture has two Egress URLs joined by ";").
FULL_URL_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://')

# Format eras, dated by the crId timestamps of real links. Each parameter was
# added on a fixed date for every customer, so the set present dates the link.
ERA_HOVER_COMMON = (
    '<br><br>Dated from the <code>crId</code> timestamps of real links: '
    '<code>Lang</code> was added between 2022-11-10 and 2022-11-28, '
    '<code>@OriginalLink</code> between 2024-02-02 and 2024-02-06 (as the full '
    'original URL until about April 2024, then as just the hostname), and '
    '<code>Threat</code> on 2025-02-28, for every customer at once. '
    'The <code>crId</code> timestamp, when present, is the more precise clock.')
ERA_TRUNCATION_NOTE = (
    '<br><br>A link copied incompletely can lose its last parameters and so look '
    'older than it is. <code>@OriginalLink</code> is usually last.')


def _inflate(value):
    """Decode a base64url, zlib-compressed value to text, or return None."""
    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
        return zlib.decompress(raw).decode('utf-8')
    except (ValueError, zlib.error, UnicodeDecodeError):
        return None


def _key(raw_key):
    """Normalize a raw query key: unescape it, and drop an "amp;" left by copying
    the URL out of HTML source without unescaping it."""
    key = urllib.parse.unquote(raw_key)
    return key[4:] if key.startswith('amp;') else key


def _raw_original_link(query):
    """Return @OriginalLink as Egress wrote it, or None if it is absent.

    In the full-URL form Egress inserted the original URL without escaping it, so
    the value runs past the next "&". It ends at the next Egress parameter, or at
    the end of the query.
    """
    for marker in ORIGINAL_LINK_MARKERS:
        idx = query.find(marker)
        if idx >= 0:
            break
    else:
        return None
    rest = query[idx + len(marker):]
    cuts = [rest.find(f'&{k}=') for k in FIELDS]
    cuts = [c for c in cuts if c >= 0]
    return rest[:min(cuts)] if cuts else rest


def _spilled_original_link(query):
    """The raw full-URL @OriginalLink, if it has "&" parameters that spilled into
    the Egress URL's own query; otherwise None."""
    original_link = _raw_original_link(query)
    if original_link and FULL_URL_RE.match(original_link) and '&' in original_link:
        return original_link
    return None


def _spilled_pairs(query):
    """The (key, value) pairs that urllib split out of an unescaped full-URL
    @OriginalLink, decoded as parse_url decodes query pairs."""
    original_link = _spilled_original_link(query)
    if not original_link:
        return []
    return urllib.parse.parse_qsl(original_link.split('&', 1)[1], keep_blank_values=True)


def _format_era(keys, full_original_link):
    """Return (label, hover) for the format era the present parameters fit."""
    if 'Threat' in keys:
        return ('Link format: 2025-02-28 or later',
                '<code>Threat</code> is present. It was added to every Egress '
                'Defend link from 2025-02-28 on, and no earlier link carries it.')
    if '@OriginalLink' in keys:
        if full_original_link:
            return ('Link format: about Feb to Apr 2024',
                    '<code>@OriginalLink</code> holds the full original URL (not just '
                    'the hostname) and <code>Threat</code> is absent. That form was '
                    'seen from 2024-02-06 to about April 2024.')
        return ('Link format: Feb 2024 to Feb 2025',
                '<code>@OriginalLink</code> is present and <code>Threat</code> is not.')
    if 'Lang' in keys:
        return ('Link format: Nov 2022 to Feb 2024',
                '<code>Lang</code> is present, and <code>@OriginalLink</code> and '
                '<code>Threat</code> are not.' + ERA_TRUNCATION_NOTE)
    return ('Link format: before Nov 2022',
            '<code>Lang</code>, <code>@OriginalLink</code> and <code>Threat</code> are '
            'all absent.' + ERA_TRUNCATION_NOTE)


def _parent_query(unfurl, node):
    """The raw query string a query pair was split from, or None."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.query':
            return parent.value
    return None


def _label_format_era(unfurl, node):
    """Add a descriptor dating the link from which parameters it carries."""
    pairs = urllib.parse.parse_qsl(node.value, keep_blank_values=True)
    keys = {_key(k) for k, _ in pairs}
    # Only label what looks like a /Warning link, not any other Egress page.
    if not keys & {'crId', 'Base64Url'}:
        return
    original_link = _raw_original_link(node.value)
    label, hover = _format_era(keys, bool(original_link and FULL_URL_RE.match(original_link)))
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover + ERA_HOVER_COMMON,
        parent_id=node.node_id, incoming_edge_config=egress_edge)


def _rebuild_original_link(unfurl, node, query):
    """For a full-URL @OriginalLink whose parameters spilled into the Egress URL,
    add a node with the value as Egress wrote it, checked against Base64Url."""
    original_link = _spilled_original_link(query)
    if not original_link:
        return

    base64url = dict(urllib.parse.parse_qsl(query, keep_blank_values=True)).get('Base64Url')
    decoded = _inflate(base64url) if base64url else None
    hover = ('Egress inserted the full original URL here without escaping it, so its '
             '"<code>&</code>" parameters were split off as top-level parameters of the '
             'Egress URL. This is the value rebuilt from the Egress URL as written: '
             'everything from <code>@OriginalLink=</code> up to the next Egress parameter.')

    if decoded is not None and urllib.parse.unquote(decoded) == urllib.parse.unquote(original_link):
        # Base64Url already holds this link and is unfurled, so don't unfurl it twice.
        # A descriptor, which nothing parses further, rather than a 'url' node.
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=original_link,
            label=f'Rebuilt @OriginalLink: {original_link}',
            hover=hover + '<br><br>It matches the decoded <code>Base64Url</code>, which '
                          'is unfurled there.',
            parent_id=node.node_id, incoming_edge_config=egress_edge)
        return

    if decoded is None:
        note = 'There is no decodable <code>Base64Url</code> to check it against.'
    else:
        note = ('It does <b>not</b> match the decoded <code>Base64Url</code>, so the URL '
                'may have been altered after Egress made it (truncated, reordered, or '
                'with parameters appended).')
    unfurl.add_to_queue(
        data_type='url', key=None, value=original_link,
        label=f'Rebuilt @OriginalLink: {original_link}',
        hover=f'{hover}<br><br>{note}',
        parent_id=node.node_id, incoming_edge_config=egress_edge)


def run(unfurl, node):
    if node.data_type not in ('url.query', 'url.query.pair'):
        return

    if not unfurl.preceding_domain_matches(node, EGRESS_DOMAIN):
        return

    if node.data_type == 'url.query':
        _label_format_era(unfurl, node)
        return

    query = _parent_query(unfurl, node)

    if node.key in FIELDS:
        label, hover = FIELDS[node.key]
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=label, hover=hover,
            parent_id=node.node_id, incoming_edge_config=egress_edge)
        if node.key == '@OriginalLink' and query:
            _rebuild_original_link(unfurl, node, query)
        return

    if query and (node.key, node.value) in _spilled_pairs(query):
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value='Part of @OriginalLink (not an Egress parameter)',
            hover='This parameter belongs to the original URL in <code>@OriginalLink</code>. '
                  'Egress inserted that URL without escaping it, so its "<code>&</code>" '
                  'parameters were split off as if they were parameters of the Egress URL. '
                  'See the rebuilt <code>@OriginalLink</code> node.',
            parent_id=node.node_id, incoming_edge_config=egress_edge)
