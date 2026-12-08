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

# EdgePilot is the link-protection service of AppRiver (now part of OpenText, via
# Zix). It rewrites links in inbound email to
# https://link.edgepilot.com/s/<8 hex>/<22-character link ID>?u=<original URL>.
#
# The URL format is not publicly documented. The field meanings below come from
# decoding real examples and are marked as observed or suspected accordingly.
#
# References:
#   AppRiver status page, naming link.edgepilot.com as its Link Protection wrapper:
#     https://status.appriver.com/incidents/0k23pmyw95jl

import base64
import binascii
import re
import uuid

edgepilot_edge = {
    'color': {
        'color': '#E35205'
    },
    'title': 'EdgePilot Parsing Functions',
    'label': '🛡️'
}

EDGEPILOT_HOST = 'link.edgepilot.com'

CHECK_RE = re.compile(r'[0-9a-f]{8}')
LINK_ID_RE = re.compile(r'[A-Za-z0-9_-]{22}')

# EdgePilot's base64 alphabet swaps the usual URL-safe substitutes: "+" becomes "_"
# and "/" becomes "-" (RFC 4648 base64url is the other way round). Decoding with the
# standard base64url alphabet turns about 1 in 16 IDs into a non-RFC GUID.
TO_STANDARD_B64 = str.maketrans({'_': '+', '-': '/'})


def _path_segments(unfurl, node):
    """The URL path's segments (without the leading empty one), from the url.path parent."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.path' and isinstance(parent.value, str):
            return parent.value.split('/')[1:]
    return []


def decode_link_id(value):
    """Decode a 22-character EdgePilot link ID to a UUID, or return None."""
    if not LINK_ID_RE.fullmatch(value):
        return None
    try:
        raw = base64.b64decode(value.translate(TO_STANDARD_B64) + '==', validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 16:
        return None
    return uuid.UUID(bytes_le=raw)


def _label_check(unfurl, node):
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value='EdgePilot link check value',
        hover='Eight hex digits (32 bits). Observed to pair one to one with the link ID '
              'that follows it, so it is different for each rewritten link. It is not a '
              'CRC-32, or a prefix of an MD5, SHA-1 or SHA-256, of the link ID or of the '
              'destination URL, so it is suspected to be a keyed check value (a signature) '
              'that stops the link from being altered or forged. Suspected.',
        parent_id=node.node_id, incoming_edge_config=edgepilot_edge)


def _label_link_id(unfurl, node):
    guid = decode_link_id(node.value)
    if guid is None:
        return
    unfurl.add_to_queue(
        data_type='uuid', key=None, value=guid.hex,
        label=f'EdgePilot link ID: {guid}',
        hover='A GUID identifying this rewritten link, base64-encoded in the byte order of '
              '.NET\'s <code>Guid.ToByteArray()</code> (the first three fields little-endian). '
              'EdgePilot\'s base64 uses "<code>_</code>" for "<code>+</code>" and '
              '"<code>-</code>" for "<code>/</code>", the reverse of standard base64url. '
              'Every observed ID decodes this way to a random (version 4) GUID, so it '
              'carries no timestamp.',
        parent_id=node.node_id, incoming_edge_config=edgepilot_edge)


def _is_link_id_segment(unfurl, node):
    """True if node is the link ID segment of an EdgePilot /s/ link."""
    if node.data_type != 'url.path.segment' or node.key != 3:
        return False
    if not unfurl.preceding_domain_matches(node, EDGEPILOT_HOST):
        return False
    segments = _path_segments(unfurl, node)
    return len(segments) >= 3 and segments[0] == 's'


def claims_uuid(unfurl, node):
    """True if this 'uuid' node is an EdgePilot link ID this parser decoded, so
    parse_uuid skips its generic notes. Those would read a random v4 GUID starting
    8a to 9f as a Laravel "Ordered UUID" and show a timestamp it does not have."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if _is_link_id_segment(unfurl, parent):
            guid = decode_link_id(str(parent.value))
            return guid is not None and guid.hex == str(node.value).lower()
    return False


def _label_link_id_version(unfurl, node):
    """The version note parse_uuid would add, without its Ordered UUID guess."""
    if uuid.UUID(node.value).version != 4:
        return
    unfurl.add_to_queue(
        data_type='uuid-parsed', key=None, value=node.value,
        label='Version 4 UUID is randomly generated',
        hover='EdgePilot link IDs are random (version 4) GUIDs, so this one carries no '
              'timestamp, whatever its first digits.',
        parent_id=node.node_id, incoming_edge_config=edgepilot_edge)


def run(unfurl, node):
    if node.data_type == 'uuid':
        if claims_uuid(unfurl, node):
            _label_link_id_version(unfurl, node)
        return

    if node.data_type not in ('url.path.segment', 'url.query.pair'):
        return

    if not unfurl.preceding_domain_matches(node, EDGEPILOT_HOST):
        return

    if node.data_type == 'url.query.pair':
        if node.key == 'u':
            unfurl.add_to_queue(
                data_type='descriptor', key=None, value='Original link (wrapped by EdgePilot)',
                hover='The destination URL from the email. It may itself be wrapped by another '
                      'link-protection service.',
                parent_id=node.node_id, incoming_edge_config=edgepilot_edge)
        return

    segments = _path_segments(unfurl, node)
    if len(segments) < 3 or segments[0] != 's':
        return

    if node.key == 2 and CHECK_RE.fullmatch(str(node.value)):
        _label_check(unfurl, node)
    elif node.key == 3:
        _label_link_id(unfurl, node)
