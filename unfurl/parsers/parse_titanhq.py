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
# zlib-compressed text in query-string form (c, d, m, s, r, u). When the blob is
# whole, the generic parsers inflate it and split it into pairs, and this parser
# says what each pair is. When it is not (cut short, or with stray characters after
# it), this parser decodes what it can itself and shows the fields as text only, so
# a partial link is never unfurled (or expanded) as if it were the real one. The
# field meanings come from decoding real examples and are marked as observed or
# suspected.
#
# References:
#   TitanHQ: Link Lock (describes behavior, not URL format):
#     https://docs.titanhq.com/en/30209-link-lock.html
#   Mimecast threat intelligence, listing linklock.titanhq.com among rewriting hosts:
#     https://www.mimecast.com/resources/threat-intelligence/phishing-campaigns-using-re-written-links/

import html
import re
import urllib.parse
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
# Layers of %-encoding undone when looking for the blob in a data value. Real links
# have one or two; more than this is rejected (and still claimed), not decoded.
MAX_UNQUOTES = 32
TOO_DEEP = 'too deep'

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

UNIQID_LABEL = (
    'Link Lock ID (uniqid format)',
    'Thirteen hex digits, the format of PHP\'s <code>uniqid()</code>: 8 hex digits '
    'of Unix seconds, then 5 of microseconds. The decoded time is when the ID was '
    'made. One value is shared by many messages and, often, by several recipient '
    'domains, so it is suspected to identify a SpamTitan account or system rather '
    'than the message. Observed times are always before the URL was first seen.')
UUID_LABEL = (
    'Link Lock ID (UUID format)',
    'A random (version 4) UUID, seen on newer links where <code>d</code> is '
    '<code>*</code> and <code>m</code> is the Message-ID header. One value is '
    'shared by several messages, so it is suspected to identify an account or '
    'policy rather than the message.')
MESSAGE_ID_LABEL = (
    'Message-ID header',
    'The Message-ID header of the email that held this link. Seen on newer links '
    '(those whose <code>c</code> is a UUID). It can be searched for in mail logs '
    'and mailboxes.')
MAIL_ID_LABEL = (
    'SpamTitan message ID',
    'Twelve base64url characters, different for each message. Suspected to be '
    'the amavisd-new <code>mail_id</code> that SpamTitan assigns to each message '
    'it scans, which would tie the link to an entry in the SpamTitan message '
    'history.')

UNIQID_RE = re.compile(r'[0-9a-f]{13}')
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
MAIL_ID_RE = re.compile(r'[A-Za-z0-9_-]{12}')
B64URL_RE = re.compile(r'[A-Za-z0-9_-]+')


def _descriptor(unfurl, node, label, hover):
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)


def _inflate(raw):
    """Inflate zlib or gzip bytes. Return (text, complete), or None if the data is not
    compressed, or would inflate past Unfurl's size limit (no partial output is kept
    from a blob that size)."""
    decompressor = zlib.decompressobj(wbits=32 + zlib.MAX_WBITS)
    try:
        text = decompressor.decompress(raw, utils.MAX_DECOMPRESSED_SIZE)
    except zlib.error:
        return None
    if decompressor.unconsumed_tail:
        return None
    return text, decompressor.eof


def _decode_whole(value):
    """Decode value as it stands, as parse_compressed does. Return (text, complete),
    or None if it does not decode."""
    decoded = utils.try_urlsafe_b64_decode(value, min_length=8)
    if decoded is None:
        decoded = utils.try_standard_b64_decode(value, min_length=8)
    if not decoded:
        return None
    return _inflate(decoded)


def _decode_repaired(value):
    """Decode a value the generic path cannot: stray characters after the base64
    (copies often end in a lone "%" where an escape was cut off), or a value cut
    mid-character. Return (text, complete, dropped), or None."""
    m = B64URL_RE.match(value)
    if not m or len(m.group(0)) < 8:
        return None
    body = m.group(0)
    dropped = value[len(body):]
    if len(body) % 4 == 1:
        dropped = body[-1] + dropped
        body = body[:-1]
    decoded = utils.try_urlsafe_b64_decode(body)
    if not decoded:
        return None
    inflated = _inflate(decoded)
    if inflated is None:
        return None
    return inflated[0], inflated[1], dropped


def _decode_not_whole(value):
    """For a data value that does not decode to a complete blob as it stands, return
    (text, complete, dropped) for what can be recovered; otherwise None. A value that
    is whole returns None too: the generic parsers decode that one."""
    if not isinstance(value, str):
        return None
    whole = _decode_whole(value)
    if whole is not None:
        text, complete = whole
        if complete:
            return None
        return text, complete, ''
    return _decode_repaired(value)


def _is_data_pair(unfurl, node):
    return (node.data_type == 'url.query.pair' and node.key in DATA_KEYS
            and unfurl.preceding_domain_matches(node, TITANHQ_HOST))


def _data_pair_above(unfurl, node):
    """The Link Lock data pair node is, or comes from by unquoting (a chain of
    'string' nodes), or None. parse_url adds one unquoted string per layer of
    %-encoding, so the whole chain is followed, however long; there is no hop limit
    an input could get past by adding layers."""
    seen = set()
    while node is not None and node.node_id not in seen:
        seen.add(node.node_id)
        if _is_data_pair(unfurl, node):
            return node
        if node.data_type != 'string':
            return None
        parents = unfurl.get_predecessor_node(node)
        node = parents[0] if parents else None
    return None


def _fully_unquoted(value):
    """value with %xx-unquoting repeated until it stops changing, as parse_url's
    chain of unquoted string children ends; or None if it is still changing after
    MAX_UNQUOTES layers. The limit bounds the work per call (each pass scans the
    whole value); callers treat None as "claimed and rejected", never as "not
    claimed", so piling on layers cannot get incomplete data past this parser."""
    for _ in range(MAX_UNQUOTES):
        unquoted = urllib.parse.unquote(value)
        if unquoted == value:
            return value
        value = unquoted
    return None


def _needs_recovery(value):
    """(text, complete, dropped) if value is not a whole blob once fully unquoted;
    TOO_DEEP if it has more than MAX_UNQUOTES layers of %-encoding; otherwise None.
    A whole blob reached by unquoting (a doubly-encoded value ends in %3D rather
    than =) is left to the generic parsers, which decode it at the end of parse_url's
    chain of unquoted copies. Recovery works from the fully unquoted value, so it
    also succeeds when the base64 characters themselves were escaped."""
    if not isinstance(value, str):
        return None
    unquoted = _fully_unquoted(value)
    if unquoted is None:
        return TOO_DEEP
    if unquoted != value:
        whole = _decode_whole(unquoted)
        if whole is not None and whole[1]:
            return None
    return _decode_not_whole(unquoted)


def claims_data(unfurl, node):
    """True if this parser decodes this node instead of parse_compressed: a Link Lock
    data value, or an unquoted copy of one, that is not a whole compressed blob.
    parse_compressed would inflate a cut-short blob silently and hand a partial link
    on as if it were whole."""
    if node.data_type not in ('url.query.pair', 'string') or not isinstance(node.value, str):
        return False
    if _data_pair_above(unfurl, node) is None:
        return False
    return _needs_recovery(node.value) is not None


def _field_label(key, value):
    """(label, hover) for an inner data field, or None if it is not a known field."""
    if key == 'c':
        if UNIQID_RE.fullmatch(value) and int(value[8:], 16) < 1_000_000:
            return UNIQID_LABEL
        if UUID_RE.fullmatch(value):
            return UUID_LABEL
        return None
    if key == 'm':
        if value.startswith(('<', '%3C', '%3c')):
            return MESSAGE_ID_LABEL
        if MAIL_ID_RE.fullmatch(value):
            return MAIL_ID_LABEL
        return None
    return INNER_FIELDS.get(key)


def _uniqid_time(unfurl, node, value, hover_suffix=''):
    """Add the time decoded from a uniqid-format c value."""
    if not (UNIQID_RE.fullmatch(value) and int(value[8:], 16) < 1_000_000):
        return
    micros = int(value[:8], 16) * 1_000_000 + int(value[8:], 16)
    unfurl.add_to_queue(
        data_type='epoch-microseconds', key=None, value=micros,
        hover='Decoded from the uniqid-format <code>c</code> value: the first 8 hex '
              'digits are Unix seconds and the last 5 are microseconds.' + hover_suffix,
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)


def _recovered_field(unfurl, node, key, value, last_of_incomplete, complete):
    """Show one field of recovered data as text, with what it means."""
    known = _field_label(key, value)
    name, meaning = known if known else (f'Field {key}', '')
    caveat = ''
    if last_of_incomplete:
        caveat = ('<br><br>This is the last field of incomplete data, so it is '
                  '<b>probably cut short</b>.')
    if key == 'u':
        if not complete:
            name = 'Original link (partial, not unfurled)'
        caveat += ('<br><br>It comes from damaged data, so it is shown as text and is '
                   'not unfurled or followed.')
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=f'{name}: {value}',
        hover=f'Field <code>{html.escape(key)}</code> of the recovered <code>data</code>. '
              + meaning + caveat,
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)
    if key == 'c' and not last_of_incomplete:
        _uniqid_time(unfurl, node, value,
                     hover_suffix=' It comes from the recovered <code>data</code>.')


def _recover_data(unfurl, node):
    """For a data value that is not a whole blob, add the text that can be recovered
    and each of its fields, saying what was dropped and whether the text is complete.

    Everything is added as descriptors, which nothing parses further: as text, a
    query string would be split into pairs again and a partial link unfurled (and
    possibly expanded) as if it were the real destination.
    """
    recovered = _needs_recovery(node.value)
    if recovered is None:
        return
    if recovered == TOO_DEEP:
        unfurl.add_to_queue(
            data_type='descriptor', key=None,
            value=f'Not decoded: more than {MAX_UNQUOTES} layers of %-encoding',
            hover='The <code>data</code> value is wrapped in more layers of '
                  '%-encoding than a real Link Lock link has, so it was not decoded. '
                  'Nothing in it is shown as a link.',
            parent_id=node.node_id, incoming_edge_config=titanhq_edge)
        return
    text, complete, dropped = recovered
    if not utils.is_printable_ascii(text):
        return
    text = text.decode('ascii')

    notes = []
    if dropped:
        notes.append(f'The value ends in "<code>{html.escape(dropped)}</code>", which is not '
                     'base64url and was dropped before decoding.')
    if not complete:
        notes.append('The compressed data is <b>incomplete</b> (the value was cut short), so '
                     'this is only the start of the text, and its last field may be '
                     'truncated.')
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=f'Recovered data: {text}',
        hover='The <code>data</code> value is not a whole compressed blob. '
              + ' '.join(notes) + ' What remains was base64url-decoded, then zlib '
              'inflated. Its fields are shown alongside as text only: a partial link is '
              'not unfurled or followed.',
        parent_id=node.node_id, incoming_edge_config=titanhq_edge)

    pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
    for i, (key, value) in enumerate(pairs):
        last_of_incomplete = not complete and i == len(pairs) - 1
        _recovered_field(unfurl, node, key, value, last_of_incomplete, complete)


def _in_data_blob(unfurl, node):
    """True if node is a pair split from the inflated data blob (inflated from the
    data value itself, or from an unquoted copy of it)."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type != 'string':
            continue
        for grandparent in unfurl.get_predecessor_node(parent) or []:
            if _data_pair_above(unfurl, grandparent) is not None:
                return True
    return False


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    if not unfurl.preceding_domain_matches(node, TITANHQ_HOST):
        return

    if _in_data_blob(unfurl, node):
        known = _field_label(node.key, node.value)
        if known:
            _descriptor(unfurl, node, *known)
        if node.key == 'c':
            _uniqid_time(unfurl, node, node.value)
        return

    if node.key in DATA_KEYS:
        _descriptor(unfurl, node, *OUTER_FIELDS['data'])
        _recover_data(unfurl, node)
    elif node.key == 'url':
        _descriptor(unfurl, node, *OUTER_FIELDS['url'])
