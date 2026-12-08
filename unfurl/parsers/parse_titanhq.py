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

# TitanHQ SpamTitan "Link Lock" rewrites links in inbound email to
# https://linklock.titanhq.com/analyse?url=<original>&data=<blob>, so the destination
# can be checked when the link is clicked.
#
# The URL format is not publicly documented. The data blob is base64url-encoded,
# zlib-compressed text in query-string form (c, d, m, s, r, u). The generic parsers
# inflate it and split it into pairs; this parser says what each pair is. The field
# meanings come from decoding real examples and are marked as observed or suspected.
#
# References:
#   TitanHQ: Link Lock (describes behavior, not URL format):
#     https://docs.titanhq.com/en/30209-link-lock.html
#   Mimecast threat intelligence, listing linklock.titanhq.com among rewriting hosts:
#     https://www.mimecast.com/resources/threat-intelligence/phishing-campaigns-using-re-written-links/

import html
import re
import zlib

from unfurl import utils

titanhq_edge = {
    'color': {
        'color': '#0072CE'
    },
    'title': 'TitanHQ Link Lock Parsing Functions',
    'label': '🛡️'
}

TITANHQ_HOST = 'linklock.titanhq.com'

# Keys of the outer URL. "amp;data" is "data" copied out of HTML source without
# unescaping "&amp;".
DATA_KEYS = ('data', 'amp;data')

OUTER_FIELDS = {
    'url': (
        'Original link (wrapped by TitanHQ Link Lock)',
        'The destination URL from the email, in plain (percent-encoded) form. The '
        'same link is also inside <code>data</code>, as <code>u</code>. Some copies '
        'of these URLs have it unescaped, so its own "<code>&</code>" parameters '
        'appear as extra parameters of the Link Lock URL.'),
    'data': (
        'Link Lock message data',
        'Base64url-encoded, zlib-compressed text in query-string form. Observed '
        'fields: <code>c</code>, <code>d</code>, <code>m</code>, <code>s</code>, '
        '<code>r</code> and <code>u</code>. It is inflated and labelled below. It can '
        'name the sender and recipient of the email.'),
}

# Fields inside the inflated data blob.
INNER_FIELDS = {
    'd': (
        'Recipient domain',
        'Observed to equal the domain of the recipient address (<code>r</code>) in '
        'every example with both. On links whose <code>c</code> is a UUID it is '
        '<code>*</code> instead.'),
    's': (
        'Sender address',
        'Observed values include bounce and list addresses (for example '
        '<code>bounces@...</code>), so this is most likely the envelope sender '
        '(Return-Path), not the From header. Suspected.'),
    'r': (
        'Recipient address',
        'The mailbox the email was delivered to. Its domain matches <code>d</code> '
        'in every observed example where <code>d</code> is not <code>*</code>.'),
    'u': (
        'Original link (as stored in data)',
        'The destination URL from the email. It usually matches the outer '
        '<code>url</code> parameter, though the two can differ in escaping.'),
}

UNIQID_RE = re.compile(r'[0-9a-f]{13}')
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
MAIL_ID_RE = re.compile(r'[A-Za-z0-9_-]{12}')
B64URL_RE = re.compile(r'[A-Za-z0-9_-]+')


def _descriptor(unfurl, node, label, hover):
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)


def _inflates_cleanly(value):
    """True if the generic base64 + zlib path (parse_compressed) can inflate value."""
    decoded = utils.try_urlsafe_b64_decode(value, min_length=8)
    if decoded is None:
        decoded = utils.try_standard_b64_decode(value, min_length=8)
    if not decoded:
        return False
    try:
        utils.safe_decompress(decoded)
    except (zlib.error, ValueError):
        return False
    return True


def _repair_data(unfurl, node):
    """Inflate a data value the generic path cannot: one with stray characters after
    the base64 (copies often end in a lone "%" where an escape was cut off), or cut
    mid-character. Adds the recovered text as a node, saying what was dropped."""
    value = node.value
    if not isinstance(value, str) or _inflates_cleanly(value):
        return

    m = B64URL_RE.match(value)
    if not m or len(m.group(0)) < 8:
        return
    body = m.group(0)
    dropped = value[len(body):]
    if len(body) % 4 == 1:
        dropped = body[-1] + dropped
        body = body[:-1]

    decoded = utils.try_urlsafe_b64_decode(body)
    if not decoded:
        return
    decompressor = zlib.decompressobj(wbits=32 + zlib.MAX_WBITS)
    try:
        text = decompressor.decompress(decoded, utils.MAX_DECOMPRESSED_SIZE)
    except zlib.error:
        return
    if not utils.is_printable_ascii(text):
        return

    notes = []
    if dropped:
        notes.append(f'The value ends in "<code>{html.escape(dropped)}</code>", which is not '
                     'base64url and was dropped before decoding.')
    if not decompressor.eof:
        notes.append('The compressed data is <b>incomplete</b> (the value was cut short), so '
                     'this is only the start of the text, and its last field may be '
                     'truncated.')
    unfurl.add_to_queue(
        data_type='string', key=None, value=text.decode('ascii'),
        label=f'Recovered data: {text.decode("ascii")}',
        hover='The <code>data</code> value could not be decoded as it stands. '
              + ' '.join(notes) + ' The rest was base64url-decoded, then zlib inflated.',
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)


def _data_pair(unfurl, node):
    """If node is a pair inside the inflated data blob, return the outer data pair."""
    parents = unfurl.get_predecessor_node(node) or []
    for parent in parents:
        if parent.data_type != 'string':
            continue
        for grandparent in unfurl.get_predecessor_node(parent) or []:
            if grandparent.data_type == 'url.query.pair' and grandparent.key in DATA_KEYS:
                return grandparent
    return None


def _label_c(unfurl, node):
    value = node.value
    if UNIQID_RE.fullmatch(value) and int(value[8:], 16) < 1_000_000:
        _descriptor(
            unfurl, node, 'Link Lock ID (uniqid format)',
            'Thirteen hex digits, the format of PHP\'s <code>uniqid()</code>: 8 hex digits '
            'of Unix seconds, then 5 of microseconds. The decoded time is when the ID was '
            'made. One value is shared by many messages and, often, by several recipient '
            'domains, so it is suspected to identify a SpamTitan account or system rather '
            'than the message. Observed times are always before the URL was first seen.')
        micros = int(value[:8], 16) * 1_000_000 + int(value[8:], 16)
        unfurl.add_to_queue(
            data_type='epoch-microseconds', key=None, value=micros,
            hover='Decoded from the uniqid-format <code>c</code> value: the first 8 hex '
                  'digits are Unix seconds and the last 5 are microseconds.',
            parent_id=node.node_id, incoming_edge_config=titanhq_edge)
    elif UUID_RE.fullmatch(value):
        _descriptor(
            unfurl, node, 'Link Lock ID (UUID format)',
            'A random (version 4) UUID, seen on newer links where <code>d</code> is '
            '<code>*</code> and <code>m</code> is the Message-ID header. One value is '
            'shared by several messages, so it is suspected to identify an account or '
            'policy rather than the message.')


def _label_m(unfurl, node):
    value = node.value
    if value.startswith(('<', '%3C', '%3c')):
        _descriptor(
            unfurl, node, 'Message-ID header',
            'The Message-ID header of the email that held this link. Seen on newer links '
            '(those whose <code>c</code> is a UUID). It can be searched for in mail logs '
            'and mailboxes.')
    elif MAIL_ID_RE.fullmatch(value):
        _descriptor(
            unfurl, node, 'SpamTitan message ID',
            'Twelve base64url characters, different for each message. Suspected to be '
            'the amavisd-new <code>mail_id</code> that SpamTitan assigns to each message '
            'it scans, which would tie the link to an entry in the SpamTitan message '
            'history.')


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    if not unfurl.preceding_domain_matches(node, TITANHQ_HOST):
        return

    if _data_pair(unfurl, node) is not None:
        if node.key == 'c':
            _label_c(unfurl, node)
        elif node.key == 'm':
            _label_m(unfurl, node)
        elif node.key in INNER_FIELDS:
            _descriptor(unfurl, node, *INNER_FIELDS[node.key])
        return

    if node.key in DATA_KEYS:
        _descriptor(unfurl, node, *OUTER_FIELDS['data'])
        _repair_data(unfurl, node)
    elif node.key == 'url':
        _descriptor(unfurl, node, *OUTER_FIELDS['url'])
