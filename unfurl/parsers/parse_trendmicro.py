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

# Trend Micro email products (Cloud App Security, Email Security, Deep Discovery
# Email Inspector, InterScan Messaging Security, ScanMail) rewrite links in
# inbound email so the destination is checked when the link is clicked
# ("Time-of-Click Protection"). Rewritten links look like:
#
#   https://<product>-ctp.trendmicro.com/wis/clicktime/v1/query?url=...&umid=...&rct=...&auth=...
#   https://cas5-0-urlprotect.trendmicro.com/wis/clicktime/v1/query?url=...
#
# The URL format is not publicly documented. The field meanings below come from
# real examples and are marked as observed or suspected accordingly.

import re

trendmicro_edge = {
    'color': {
        'color': '#D71920'
    },
    'title': 'Trend Micro Time-of-Click Parsing Functions',
    'label': '🛡️'
}

TRENDMICRO_DOMAIN = 'trendmicro.com'
CLICKTIME_PATH = '/wis/clicktime/'

FIELDS = {
    'url': (
        'Original link (wrapped by Trend Micro)',
        'The destination URL from the email. Trend Micro checks it when the link is '
        'clicked. It is unfurled separately below, and may itself be wrapped by another '
        'link-protection service.'),
    'umid': (
        'Trend Micro message ID',
        'Suspected per-message identifier: links rewritten from the same email share one '
        '<code>umid</code>. Its format depends on the product that rewrote the link. Cloud '
        'App Security links usually carry a random (version 4) UUID, and sometimes a '
        'time-based (version 1) UUID whose time is usually within seconds of '
        '<code>rct</code>.'),
    'rct': (
        'Time the link was rewritten (suspected)',
        'Unix time in seconds. Observed only on newer links (2025 onward), and never later '
        'than an archived link\'s capture time. Where <code>umid</code> is a version 1 UUID, '
        'its time is usually within seconds of <code>rct</code>, so both most likely record '
        'when Trend Micro processed the email.'),
    'auth': (
        'Link signature (suspected)',
        'Two 40-hex-character values (the length of a SHA-1 digest) joined by "-". Most '
        'likely keyed signatures that stop the wrapped URL being altered. They cannot be '
        'checked without Trend Micro\'s key.'),
}

# The umid values written by InterScan Messaging Security and Deep Discovery Email
# Inspector are upper-case, UUID-shaped values whose third group ends in 05 or 06
# (all 1,271 such values observed). Their version digit varies at random, so a
# generic UUID parser would read one in sixteen as a time-based UUID and report a
# meaningless date.
APPLIANCE_UMID_RE = re.compile(r'^[0-9A-F]{8}-?[0-9A-F]{4}-?[0-9A-F]{2}0[56]-?[0-9A-F]{4}-?[0-9A-F]{12}$')


def _in_clicktime_link(unfurl, node):
    return (unfurl.preceding_domain_matches(node, TRENDMICRO_DOMAIN)
            and CLICKTIME_PATH in unfurl.find_preceding_path(node))


def _umid_pair(unfurl, node):
    """The umid query pair this 'uuid' node was found in, or None."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url.query.pair' and parent.key == 'umid':
            return parent
    return None


def claims_uuid(unfurl, node):
    """True for an appliance-style umid, so parse_uuid doesn't decode it as an RFC 4122 UUID."""
    if not APPLIANCE_UMID_RE.match(str(node.value)):
        return False
    pair = _umid_pair(unfurl, node)
    return bool(pair) and _in_clicktime_link(unfurl, pair)


def run(unfurl, node):
    if node.data_type != 'url.query.pair' or node.key not in FIELDS:
        return

    if not _in_clicktime_link(unfurl, node):
        return

    label, hover = FIELDS[node.key]
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=trendmicro_edge)

    # Noted on the umid pair itself, whatever its version digit: parse_uuid only makes a
    # 'uuid' child for digits 1-8 (and claims_uuid then stops it being decoded).
    if node.key == 'umid' and APPLIANCE_UMID_RE.match(str(node.value)):
        unfurl.add_to_queue(
            data_type='descriptor', key=None,
            value='Not a standard UUID (Trend Micro appliance message ID)',
            hover='InterScan Messaging Security and Deep Discovery Email Inspector write '
                  'upper-case, UUID-shaped message IDs whose third group ends in '
                  '<code>05</code> or <code>06</code>. Their version digit varies at '
                  'random, so they are not RFC 4122 UUIDs, and any time or MAC address '
                  'read from one as a version 1 UUID would be meaningless. How they are '
                  'built is not known.',
            parent_id=node.node_id, incoming_edge_config=trendmicro_edge)
