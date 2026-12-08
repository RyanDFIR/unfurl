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

# Libraesva Email Security Gateway ("URLSand") rewrites links in inbound email
# so the destination is checked when the link is clicked:
#
#   https://urlsand.esvalabs.com/?u=<original URL>&e=<8 hex>&h=<8 hex>&f=y&p=n[&m=<queue ID>]
#
# The URL format is not publicly documented. The field meanings below come from
# real examples and are marked as observed or suspected accordingly.
#
# Newer links (2026 on) add m, a Postfix "long" queue ID. Libraesva's gateway is
# built on Postfix, and a long queue ID starts with the time the message was
# queued, so m dates the email to the microsecond.
#   Postfix long queue IDs: https://www.postfix.org/postconf.5.html#enable_long_queue_ids
#   Encoding: src/global/mail_queue.h in the Postfix source (MQID_LG_*)

import re

libraesva_edge = {
    'color': {
        'color': '#1B75BB'
    },
    'title': 'Libraesva URLSand Parsing Functions',
    'label': '🛡️'
}

LIBRAESVA_DOMAIN = 'urlsand.esvalabs.com'

# Postfix's safe_ultostr() digits: 0-9 and the letters without vowels. Seconds
# and microseconds use base 52 (all of them); the inode number uses base 51,
# so "z" can separate it.
POSTFIX_DIGITS = '0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz'
# A 64-bit inode needs at most 12 base-51 digits. The bound also keeps a long
# hostile value from reaching the big-integer conversion below.
LONG_QUEUE_ID_RE = re.compile(r'^([0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{6})([0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{4})z'
                              r'([0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-y]{1,12})$')

FIELDS = {
    'u': (
        'Original link (wrapped by Libraesva)',
        'The destination URL from the email. It is unfurled separately, and may itself be '
        'wrapped by another link-protection service.'),
    'e': (
        'Message ID (suspected)',
        '8 hex characters. Observed to be shared by different links (so most likely by links '
        'from the same email).'),
    'h': (
        'Link signature (suspected)',
        '8 hex characters that differ for every link. Suspected to be a short keyed hash that '
        'stops the link being altered.'),
    'f': (
        'Unknown flag',
        'Observed values: <code>y</code> and <code>n</code>. Meaning unknown.'),
    'p': (
        'Unknown flag',
        'Observed values: <code>y</code> and <code>n</code>. Meaning unknown.'),
    'm': (
        'Postfix queue ID',
        'The Postfix queue ID the gateway gave the email (seen on links from 2026 on). It '
        'is a Postfix "long" queue ID, which starts with the time the email was queued. That '
        'time is decoded below. In archived links it was never later than the capture time.'),
}


def _postfix_number(digits, base):
    n = 0
    for ch in digits:
        value = POSTFIX_DIGITS.index(ch)
        if value >= base:
            raise ValueError(ch)
        n = n * base + value
    return n


def decode_long_queue_id(value):
    """Return (seconds, microseconds, inode) for a Postfix long queue ID, or None."""
    m = LONG_QUEUE_ID_RE.match(value)
    if not m:
        return None
    try:
        seconds = _postfix_number(m.group(1), 52)
        microseconds = _postfix_number(m.group(2), 52)
        inode = _postfix_number(m.group(3), 51)
    except ValueError:
        return None
    if microseconds >= 1_000_000:
        return None
    return seconds, microseconds, inode


def _decode_queue_id(unfurl, node):
    decoded = decode_long_queue_id(node.value)
    if not decoded:
        return
    seconds, microseconds, inode = decoded
    unfurl.add_to_queue(
        data_type='epoch-microseconds', key=None, value=seconds * 1_000_000 + microseconds,
        label=f'Time queued: {seconds}.{microseconds:06d}',
        hover='The first 6 characters are Unix seconds and the next 4 are microseconds, each '
              'in base 52 using Postfix\'s vowel-free digits. If this value really came from '
              'Libraesva, together they are when the gateway queued the email. Unfurl cannot '
              'verify that: the value is not signed, so treat the time as unverified.',
        parent_id=node.node_id, incoming_edge_config=libraesva_edge)
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=f'Queue file inode: {inode}',
        hover='After the "z" separator: the inode number of the queue file on the gateway, in '
              'base 51.',
        parent_id=node.node_id, incoming_edge_config=libraesva_edge)


def _from_query(unfurl, node):
    """True if the pair was split from the URL's query string (not its fragment or a path parameter)."""
    return any(parent.data_type == 'url.query' for parent in unfurl.get_predecessor_node(node) or [])


def run(unfurl, node):
    if node.data_type != 'url.query.pair':
        return

    key = node.key[4:] if isinstance(node.key, str) and node.key.startswith('amp;') else node.key
    if key not in FIELDS or not unfurl.preceding_domain_matches(node, LIBRAESVA_DOMAIN):
        return

    if not _from_query(unfurl, node):
        return

    label, hover = FIELDS[key]
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=libraesva_edge)

    if key == 'm':
        _decode_queue_id(unfurl, node)
