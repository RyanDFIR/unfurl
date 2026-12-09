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

from unfurl import utils

inky_edge = {
    'color': {
        'color': '#00A3E0'
    },
    'title': 'INKY Parsing Functions',
    'label': '🛡️'
}

INKY_DOMAIN = 'inky.com'

# A message key is "team / recipient mailbox / 32 hex / Unix seconds[.fraction]".
# It is split on "/" and each part checked on its own, rather than matched with
# one regex: a pattern whose mailbox part may repeat "@" backtracks badly on
# long hostile input.
MAX_KEY_LENGTH = 512
HASH_RE = re.compile(r'[0-9a-f]{32}')
SECONDS_RE = re.compile(r'(\d{9,10})(?:\.\d+)?')

QUERY_FIELDS = {
    'domain': (
        'Host of the original link',
        'Observed to be the host name of the original link (the <code>url</code> in the '
        'token). It is what the INKY warning page shows.'),
    't': (
        'INKY link token',
        'Data about the link and the email it came from, decoded below. INKY signs it, but '
        'Unfurl does not check the signature, so treat the decoded fields as unverified.'),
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
        # safe_decompress caps the output size, so a small token can't inflate to a huge one.
        raw = utils.safe_decompress(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
        text = raw.decode('utf-8')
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
                    'The third part of the token. On real tokens it decodes to a DER-encoded ECDSA '
                    'signature (it starts with <code>MEQC</code>, <code>MEUC</code> or '
                    '<code>MEYC</code>). <b>Unfurl does not verify it</b>, so the decoded payload '
                    'above may have been altered or made up by whoever supplied this URL.')


def parse_key(value):
    """Split an INKY message key into (team, mailbox, hash, seconds), or return None."""
    if len(value) > MAX_KEY_LENGTH:
        return None
    parts = value.split('/')
    if len(parts) != 4:
        return None
    team, mailbox, message_hash, seconds = parts
    if not team or any(ch.isspace() for ch in team):
        return None
    local, at, domain = mailbox.rpartition('@')
    if not at or not local or not domain or any(ch.isspace() for ch in mailbox):
        return None
    if not HASH_RE.fullmatch(message_hash):
        return None
    m = SECONDS_RE.fullmatch(seconds)
    if not m:
        return None
    return team, mailbox, message_hash, m.group(1)


def _split_key(unfurl, node):
    parsed = parse_key(node.value)
    if not parsed:
        return
    team, mailbox, message_hash, seconds = parsed
    _descriptor(unfurl, node, f'INKY team: {team}',
                'The INKY customer (team) the recipient belongs to.')
    unfurl.add_to_queue(
        data_type='string', key=None, value=mailbox,
        label=f'Recipient mailbox: {mailbox}',
        hover='The protected mailbox that received the email.',
        parent_id=node.node_id, incoming_edge_config=inky_edge)
    _descriptor(unfurl, node, f'Message hash (suspected): {message_hash}',
                '32 hex characters. Suspected to identify the email; not confirmed.')
    unfurl.add_to_queue(
        data_type='epoch-seconds', key=None, value=int(seconds),
        label=f'Time INKY processed the email (suspected): {seconds}',
        hover='Unix time (the fraction of a second is dropped). In archived links it is never '
              'later than the capture time, so most likely when INKY processed the email.',
        parent_id=node.node_id, incoming_edge_config=inky_edge)


def _from_inky_token(unfurl, node):
    """True if the nearest query pair above node is INKY's t (token) or id (message key).

    Field names like "e" and "k" are common, so JSON or text decoded from some other
    parameter on an INKY page is not labeled as INKY data.
    """
    for ancestor in unfurl.get_predecessor_chain(node):
        if ancestor.data_type == 'url.query.pair':
            return ancestor.key in ('t', 'id')
    return False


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
        if node.key not in PAYLOAD_FIELDS or not unfurl.preceding_domain_matches(node, INKY_DOMAIN) \
                or not _from_inky_token(unfurl, node):
            return
        label, hover = PAYLOAD_FIELDS[node.key]
        _descriptor(unfurl, node, label, hover)
        if node.key == 'k' and isinstance(node.value, str):
            _split_key(unfurl, node)
        return

    # The cheap checks come first: this runs on every string node.
    if node.data_type == 'string' and node.value.count('/') == 3 \
            and unfurl.preceding_domain_matches(node, INKY_DOMAIN) and _from_inky_token(unfurl, node):
        _split_key(unfurl, node)
