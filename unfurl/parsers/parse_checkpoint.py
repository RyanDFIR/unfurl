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

# Check Point Harmony Email & Collaboration (formerly Avanan) rewrites links in
# protected mailboxes so the destination is checked when the link is clicked.
# Rewritten links look like:
#
#   https://url.avanan.click/v2/___<original URL>___.<base64url metadata>
#   https://protect.checkpoint.com/v2/r04/___<original URL>___.<base64url metadata>
#
# The original URL is inserted as-is (not escaped), so any query string it has
# is split by a URL parser as if it belonged to the outer link. The metadata is
# colon-separated text. Older (v1) links instead carry a single Fernet token
# (av-encrypt-*.avanan.net/v1/link?id=gAAAAA...); its mint time is decoded by
# parse_fernet.
#
# The format is not publicly documented. The field meanings below come from real
# examples and are marked as observed, suspected or unknown accordingly.

import base64
import binascii
import re
import urllib.parse

checkpoint_edge = {
    'color': {
        'color': '#E4007C'
    },
    'title': 'Check Point Harmony Email (Avanan) Parsing Functions',
    'label': '🛡️'
}

V2_HOSTS = ('avanan.click', 'protect.checkpoint.com')
V1_HOST = 'avanan.net'

# /v2/[rNN/]___<url>___.<metadata>. The metadata alphabet has no "_" run of
# three, so the last "___." marks the end of the original URL.
V2_RE = re.compile(r'^/v2/(?:(?P<route>r\d+)/)?___(?P<wrapped>.*)___\.(?P<meta>[A-Za-z0-9_=-]+)$', re.DOTALL)

# A scheme followed by a single "/". The "//" was collapsed somewhere between
# the email and the copy (it is intact in links taken straight from email).
COLLAPSED_SCHEME_RE = re.compile(r'^(https?):/(?!/)', re.IGNORECASE)

FIELD_INFO = [
    ('Deployment',
     'Suspected to name the Check Point deployment (region) that rewrote the link. '
     'Observed values include <code>ap3</code>, <code>ap1e</code>, <code>av2c</code>, '
     '<code>c2u</code>, <code>cp4a</code>, <code>euw2</code> and '
     '<code>mt-prod-av-ca-2</code>. On <code>protect.checkpoint.com</code> links the '
     '<code>/rNN/</code> path segment, when present, varies with it.'),
    ('Customer tenant',
     'Observed to be the protected organization\'s tenant name in Harmony Email, '
     'usually recognizably the organization\'s name. It identifies the mailbox owner\'s '
     'organization (the recipient), not the sender.'),
    ('Brand',
     'Observed: <code>a</code> on <code>url.avanan.click</code> links and <code>c</code> '
     'on <code>protect.checkpoint.com</code> links, so suspected to mean Avanan or '
     'Check Point.'),
    ('Mail platform (suspected)',
     'Observed values: <code>o</code> (most links) and <code>g</code>. Suspected to be '
     'the protected mail platform: Microsoft 365 (Outlook) or Google Workspace (Gmail).'),
    ('Message ID (suspected)',
     '32 hex characters. Observed to be shared by different links from the same email '
     'and never by two tenants, so suspected to identify the email. It is not an MD5 '
     'of the wrapped URL.'),
    ('Format version',
     'Observed values <code>3</code> to <code>7</code>. Versions 3 and 4 have 8 fields, '
     'version 5 adds two, and versions 6 and 7 add up to three.'),
    ('Link ID (unknown)',
     '4 hex characters that differ between links from the same email. Meaning unknown.'),
    ('Signature (suspected)',
     '64 hex characters (the length of a SHA-256 digest). Not a plain hash of the '
     'wrapped URL, so most likely a keyed signature that stops the link being altered.'),
    ('Unknown field',
     'Observed values: <code>p</code>, <code>h</code> and <code>t</code>. Meaning unknown.'),
    ('Unknown flag',
     'Observed values: <code>T</code>, <code>F</code> and <code>N</code>. Meaning unknown.'),
    ('Unknown flag',
     'Observed values: <code>T</code>, <code>F</code> and <code>N</code>. Meaning unknown.'),
]


def _decode_metadata(meta):
    try:
        raw = base64.urlsafe_b64decode(meta + '=' * (-len(meta) % 4))
        return raw.decode('ascii')
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _is_v2_host(hostname):
    return any(hostname == h or hostname.endswith('.' + h) for h in V2_HOSTS)


def _parse_v2(unfurl, node):
    split = urllib.parse.urlsplit(node.value)
    # The original URL is not escaped, so it may run into the outer query string
    # and fragment. Rebuild everything after the host as written.
    after_host = node.value[node.value.find(split.netloc) + len(split.netloc):] if split.netloc else ''
    m = V2_RE.match(after_host)
    if not m:
        return

    wrapped, meta = m.group('wrapped'), m.group('meta')
    decoded = _decode_metadata(meta)

    unfurl.add_to_queue(
        data_type='descriptor', key=None, value='Check Point Harmony Email (Avanan) rewritten link',
        hover='Check Point Harmony Email &amp; Collaboration (formerly Avanan) rewrote this link '
              'in an email so it is checked when clicked. The original URL is between the '
              '<code>___</code> markers, and colon-separated link metadata is base64url-encoded '
              'after <code>___.</code>.',
        parent_id=node.node_id, incoming_edge_config=checkpoint_edge)

    if m.group('route'):
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=f'Route: {m.group("route")}',
            hover='Observed on <code>protect.checkpoint.com</code> links. Varies with the '
                  'deployment field of the metadata, so suspected to select a region.',
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)

    if COLLAPSED_SCHEME_RE.match(wrapped):
        # Keep the value as found, and repair it in a child node.
        unfurl.add_to_queue(
            data_type='checkpoint.wrapped', key=None, value=wrapped,
            label=f'Original link (as found): {wrapped}',
            hover='The original URL as it appears in the rewritten link. The "//" after the '
                  'scheme has been collapsed to "/", which happens when a crawler or other tool '
                  'normalizes the rewritten link\'s path.',
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)
    else:
        unfurl.add_to_queue(
            data_type='url', key=None, value=wrapped, label=f'Original link: {wrapped}',
            hover='The destination URL from the email, wrapped by Check Point Harmony Email. It '
                  'may itself be wrapped by another link-protection service.',
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)

    if decoded is None:
        return
    unfurl.add_to_queue(
        data_type='checkpoint.metadata', key=None, value=decoded,
        label=f'Link metadata: {decoded}',
        hover='The text after <code>___.</code>, base64url-decoded. Its colon-separated fields '
              'are labeled below.',
        parent_id=node.node_id, incoming_edge_config=checkpoint_edge)


def _label_metadata(unfurl, node):
    fields = node.value.split(':')
    for i, value in enumerate(fields):
        name, hover = FIELD_INFO[i] if i < len(FIELD_INFO) else ('Unknown field', 'Meaning unknown.')
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=f'{name}: {value}', hover=hover,
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)


def run(unfurl, node):
    if node.data_type == 'checkpoint.metadata':
        _label_metadata(unfurl, node)
        return

    if node.data_type == 'checkpoint.wrapped':
        repaired = COLLAPSED_SCHEME_RE.sub(r'\1://', node.value, count=1)
        unfurl.add_to_queue(
            data_type='url', key=None, value=repaired,
            label=f'Original link (with "//" restored): {repaired}',
            hover='The original link with the collapsed "//" after the scheme put back.',
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)
        return

    # A 'string' too: a decoder (base64, say) queues a wrapped link as a string, and
    # parse_url only retypes it to 'url' after this parser has already run on it.
    if node.data_type in ('url', 'string'):
        # Cheap gate before parsing every URL.
        if not isinstance(node.value, str) or '/v2/' not in node.value:
            return
        try:
            hostname = (urllib.parse.urlsplit(node.value).hostname or '').lower()
        except ValueError:
            return
        if _is_v2_host(hostname):
            _parse_v2(unfurl, node)
        return

    if (node.data_type == 'url.query.pair' and node.key == 'id'
            and unfurl.preceding_domain_matches(node, V1_HOST)
            and unfurl.find_preceding_path(node) in ('/v1/link', '/v1/attachment')):
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value='Avanan link token (Fernet, encrypted)',
            hover='Older Avanan (Check Point Harmony Email) links carry the original link or '
                  'attachment reference in an encrypted Fernet token. It cannot be decrypted '
                  'without Avanan\'s key, but the time the token was created is stored in the '
                  'clear and is decoded separately.',
            parent_id=node.node_id, incoming_edge_config=checkpoint_edge)
