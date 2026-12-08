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

# INKY (email security, now part of KnowBe4) rewrites links in protected
# mailboxes so the destination is checked when the link is clicked:
#
#   https://shared.outlook.inky.com/link?domain=<host>&t=<token>
#
# The token comes in two forms:
#   - older: a JWT (ES256) whose payload is JSON; parse_jwt decodes it.
#   - newer: "h.<payload>.<signature>", where the payload is zlib-compressed JSON,
#     base64url-encoded, and the signature is an ECDSA signature (DER).
#
# Both payloads name the original link, the sender, and a key of the form
# "<team>/<recipient mailbox>/<32 hex>/<Unix time>". The same key appears,
# base64-encoded, in shared.outlook.inky.com/details?id= links.
#
# The format is not publicly documented. The field meanings below come from
# real examples and are marked as observed or suspected accordingly.

import base64
import binascii
import json
import re
import zlib

inky_edge = {
    'color': {
        'color': '#00A3E0'
    },
    'title': 'INKY Parsing Functions',
    'label': '🛡️'
}

INKY_DOMAIN = 'inky.com'

# team / recipient mailbox / 32 hex / Unix seconds (with a fraction)
KEY_RE = re.compile(r'^(?P<team>[^/\s]+)/(?P<mailbox>[^/\s]+@[^/\s]+)/(?P<hash>[0-9a-f]{32})/'
                    r'(?P<seconds>\d{9,10})(?:\.\d+)?$')

QUERY_FIELDS = {
    'domain': (
        'Host of the original link',
        'Observed to be the host name of the original link (the <code>url</code> in the '
        'token). It is what the INKY warning page shows.'),
    't': (
        'INKY link token',
        'Signed data about the link and the email it came from. It is decoded below.'),
    'id': (
        'INKY message key',
        'Base64 of a key naming the INKY team, the recipient mailbox, a message hash and a '
        'time. It is decoded below.'),
}

# Keys of the token payload. Short names are from the newer "h." form; long names
# from the older JWT form.
PAYLOAD_FIELDS = {
    'url': ('Original link (wrapped by INKY)',
            'The destination URL from the email. It is unfurled separately.'),
    'e': ('Sender email address (suspected)',
          'Observed to be an outside address in most links, and the recipient\'s own address '
          'in a few (mail they sent themselves), so suspected to be the sender.'),
    'd': ('Sender domain (suspected)',
          'Usually the domain of <code>e</code>. When it differs, it may be the domain of the '
          'visible From address while <code>e</code> is the envelope sender.'),
    'k': ('INKY message key',
          'Names the INKY team, the recipient mailbox, a message hash and a time. Its parts '
          'are labeled below.'),
    'id': ('INKY message key (base64)',
           'Base64 of the message key: INKY team, recipient mailbox, a message hash and a time.'),
    'tl': ('Threat level',
           'Observed values <code>1</code> and <code>2</code>. Older JWT tokens name this field '
           '<code>threat_level</code>.'),
    'threat_level': ('Threat level', 'Observed value <code>1</code>.'),
    'i': ('Internal mail flag (suspected)',
          'Observed only as <code>1</code>. Older JWT tokens carry an <code>internal</code> '
          'field, so suspected to mark mail from inside the recipient\'s organization.'),
    'internal': ('Internal mail flag', 'Whether the email came from inside the organization.'),
    'teamid': ('INKY team (customer)', 'The INKY customer the recipient belongs to.'),
    'user_email_address': ('Recipient email address', 'The mailbox that received the link.'),
    's': ('Unknown field', 'Rarely present. Meaning unknown.'),
    'OU': ('Organizational unit', 'Observed empty.'),
}


def _descriptor(unfurl, node, label, hover):
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=inky_edge)


def _decode_h_token(unfurl, node):
    parts = node.value.split('.')
    if len(parts) < 2 or parts[0] != 'h':
        return
    payload = parts[1]
    try:
        text = zlib.decompress(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))).decode('utf-8')
        json.loads(text)
    except (binascii.Error, ValueError, zlib.error, UnicodeDecodeError):
        return
    # A 'string' so parse_json splits it into fields.
    unfurl.add_to_queue(
        data_type='string', key=None, value=text, label=f'Decoded token payload: {text}',
        hover='The second part of the token, base64url-decoded and zlib-decompressed: JSON about '
              'the link and the email it came from.',
        parent_id=node.node_id, incoming_edge_config=inky_edge)
    if len(parts) >= 3 and parts[2]:
        _descriptor(unfurl, node, f'Token signature: {parts[2]}',
                    'The third part of the token. It decodes to a DER-encoded ECDSA signature '
                    '(it starts with <code>MEQC</code>, <code>MEUC</code> or <code>MEYC</code>), '
                    'which stops the token being altered.')


def _split_key(unfurl, node):
    m = KEY_RE.match(node.value)
    if not m:
        return
    _descriptor(unfurl, node, f'INKY team: {m.group("team")}',
                'The INKY customer (team) the recipient belongs to.')
    unfurl.add_to_queue(
        data_type='string', key=None, value=m.group('mailbox'),
        label=f'Recipient mailbox: {m.group("mailbox")}',
        hover='The protected mailbox that received the email.',
        parent_id=node.node_id, incoming_edge_config=inky_edge)
    _descriptor(unfurl, node, f'Message hash (suspected): {m.group("hash")}',
                '32 hex characters. Suspected to identify the email; not confirmed.')
    unfurl.add_to_queue(
        data_type='epoch-seconds', key=None, value=int(m.group('seconds')),
        label=f'Time INKY processed the email (suspected): {m.group("seconds")}',
        hover='Unix time (the fraction of a second is dropped). In archived links it is never '
              'later than the capture time, so most likely when INKY processed the email.',
        parent_id=node.node_id, incoming_edge_config=inky_edge)


def run(unfurl, node):
    if not isinstance(node.value, str) and node.data_type != 'json':
        return

    if node.data_type == 'url.query.pair':
        if node.key not in QUERY_FIELDS or not unfurl.preceding_domain_matches(node, INKY_DOMAIN):
            return
        label, hover = QUERY_FIELDS[node.key]
        _descriptor(unfurl, node, label, hover)
        if node.key == 't':
            _decode_h_token(unfurl, node)
        return

    if node.data_type == 'json':
        if node.key not in PAYLOAD_FIELDS or not unfurl.preceding_domain_matches(node, INKY_DOMAIN):
            return
        label, hover = PAYLOAD_FIELDS[node.key]
        _descriptor(unfurl, node, label, hover)
        if node.key == 'k' and isinstance(node.value, str):
            _split_key(unfurl, node)
        return

    if node.data_type == 'string' and KEY_RE.match(node.value) \
            and unfurl.preceding_domain_matches(node, INKY_DOMAIN):
        _split_key(unfurl, node)
