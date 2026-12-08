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

# Mimecast Targeted Threat Protection (TTP) URL Protect rewrites links in inbound
# email so the destination can be checked when the link is clicked.
#
# Rewritten link forms:
#   https://protect-<region>.mimecast.com/s/<token>?domain=<host>         (older)
#   https://url.<region>.<service>.mimecastprotect.com/s/<token>?domain=<host>
#   https://url.<region>.<service>.mimecastprotect.com/r/<long token>
#   https://protect-<region>.mimecast.com/redirect/<token>                 (legacy)
# Mimecast moved TTP links from {region}-protect.mimecast.com style hosts to
# url.{region}.{service}.mimecastprotect.com in late 2023 to early 2024.
#
# The /s/ and /r/ tokens are opaque: the original URL is not encoded in them, and
# only Mimecast can resolve them (the "Decode URL" admin tool or API). The legacy
# /redirect/ token is base64url-encoded, zlib-compressed JSON that holds the
# original URL in the clear, along with the sender, recipient and subject; the
# generic parsers decode it, and this parser labels its fields.
#
# The URL format is not publicly documented beyond the domain parameter. Field
# meanings below are marked as documented, observed, or suspected.
#
# References:
#   Mimecast, Decode URL API endpoint:
#     https://integrations.mimecast.com/documentation/endpoint-reference/targeted-threat-protection-url-protect/decode-url/
#   Mimecast, TTP Domain Update (Feb 2024), the move to mimecastprotect.com:
#     https://mimecastsupport.zendesk.com/hc/en-us/articles/34000364820371-Targeted-Threat-Protection-Domain-Update-Feb-2024
#   Mimecast, Configuring URL Protect Definitions ("Display URL Destination Domain"):
#     https://mimecastsupport.zendesk.com/hc/en-us/articles/34000589915155

import re

mimecast_edge = {
    'color': {
        'color': '#0A6CB5'
    },
    'title': 'Mimecast Parsing Functions',
    'label': '🛡️'
}

# Region codes seen in Mimecast hostnames. The names are Mimecast's own region
# names where those are clear; "usb" is a second US region whose difference from
# "us" is not publicly explained.
REGIONS = {
    'us': 'United States',
    'usb': 'United States (USB)',
    'eu': 'Europe (UK)',
    'uk': 'United Kingdom',
    'de': 'Germany',
    'ca': 'Canada',
    'au': 'Australia',
    'za': 'South Africa',
    'jer': 'Jersey (Offshore)',
    'je': 'Jersey (Offshore)',
    'offshore': 'Jersey (Offshore)',
}

# Host -> (kind, region). Each pattern names its region group "region".
HOST_PATTERNS = (
    ('url_protect_legacy', re.compile(r'^protect-(?P<region>[a-z]+)\.mimecast\.com$')),
    ('url_protect_legacy', re.compile(r'^protect\.mimecast-(?P<region>offshore)\.com$')),
    ('url_protect', re.compile(r'^url\.(?P<region>[a-z]+)\.(?P<service>[a-z])\.mimecastprotect\.com$')),
    ('warning_page', re.compile(r'^security-(?P<region>[a-z]+)\.mimecast\.com$')),
    ('warning_page', re.compile(
        r'^security-(?P<region>[a-z]+)\.(?P<service>[a-z])\.mimecastprotect\.com$')),
    ('isolation', re.compile(
        r'^(?P<node>\d+)\.(?P<region>[a-z]+)-(?P<cluster>\d+)\.isolation\.mimecastprotect\.com$')),
    ('a_service', re.compile(
        r'^(?:l|protect)\.(?P<region>[a-z]+)-(?P<cluster>\d+)\.a\.mimecastprotect\.com$')),
)

HOST_DESCRIPTIONS = {
    'url_protect_legacy': (
        'Matches Mimecast URL Protect link format',
        'The hostname matches the form Mimecast Targeted Threat Protection (TTP) URL '
        'Protect uses when it rewrites links in email, so that the destination can be '
        'checked when the link is clicked. This is a match on the URL\'s format only: it '
        'does not show that Mimecast issued this link, or that any check took place. '
        '<code>protect-&lt;region&gt;.mimecast.com</code> is the older host form; Mimecast '
        'moved to <code>url.&lt;region&gt;.&lt;service&gt;.mimecastprotect.com</code> '
        'in late 2023 to early 2024.'),
    'url_protect': (
        'Matches Mimecast URL Protect link format',
        'The hostname matches the form Mimecast Targeted Threat Protection (TTP) URL '
        'Protect uses when it rewrites links in email, so that the destination can be '
        'checked when the link is clicked. This is a match on the URL\'s format only: it '
        'does not show that Mimecast issued this link, or that any check took place. The '
        'host form is <code>url.&lt;region&gt;.&lt;service&gt;.mimecastprotect.com</code>, '
        'used since late 2023 to early 2024. The single-letter service code (observed: '
        '<code>m</code>, and <code>a</code> on other Mimecast hosts) is not explained '
        'publicly.'),
    'warning_page': (
        'Matches Mimecast TTP warning page format',
        'The hostname matches the form of the page Mimecast Targeted Threat Protection '
        'shows instead of the destination when a clicked link is blocked or needs a '
        'warning. This is a match on the URL\'s format only. Observed path: '
        '<code>/ttpwp</code>, with the details in an opaque <code>tkn</code> parameter.'),
    'isolation': (
        'Mimecast browser isolation host',
        'Observed serving a Mimecast browser isolation session: a link opened in a '
        'remote, isolated browser rather than the user\'s own. The leading number and '
        'the number after the region appear to pick a server and a cluster.'),
    'a_service': (
        'Mimecast link protection host',
        'A Mimecast link protection host on the <code>a</code> service. Its relation to '
        'URL Protect is not documented; observed links carry <code>domain</code>, an '
        'encrypted <code>t</code>, and an <code>r</code> that is a URL Protect '
        '<code>/s/</code> path.'),
}

DOMAIN_HOVER = (
    'Hostname of the original link. Mimecast adds it when the administrator turns on '
    '"Display URL Destination Domain" in the URL Protect definition (documented). It '
    'is the host only, not the full URL, and it is for display: it is not checked '
    'against the token, so a link copied or edited after rewriting may carry a '
    'different value. Only Mimecast can resolve the token to the full original URL.')

S_TOKEN_HOVER = (
    'Opaque link ID. Mimecast looks it up on its own servers to find the original URL; '
    'the URL is not encoded in it, so it can only be resolved by Mimecast (the '
    '"Decode URL" admin tool or API). Observed: the 5th character is almost always '
    '<code>C</code>, which suggests a format marker. <code>C</code> IDs are observed '
    'at about 19 to 23 characters on <code>protect-*.mimecast.com</code> hosts and 21 '
    'to 29 on <code>mimecastprotect.com</code> hosts; a few 13 to 14 character IDs '
    'with <code>B</code> there are seen on 2017 to 2018 links. No timestamp or other '
    'field has been found in it.')

LOWERCASE_HOVER = (
    'Every letter in this link ID is lowercase, and its 5th character is '
    '<code>c</code> where real IDs almost always have <code>C</code>. The ID mixes upper '
    'and lower case, so this copy was probably case-folded somewhere after Mimecast '
    'made it, and may no longer resolve.')

R_TOKEN_HOVER = (
    'Long opaque link token (base64url). Unlike the <code>/s/</code> form it is several '
    'hundred characters long. Observed: values have no common header and look '
    'encrypted, so nothing can be read from them without Mimecast.')

REDIRECT_TOKEN_HOVER = (
    'Legacy Mimecast URL Protect token: base64url-encoded, zlib-compressed JSON '
    '(observed). Unlike the <code>/s/</code> and <code>/r/</code> forms it holds the '
    'original URL in the clear, together with the email\'s sender, recipient and '
    'subject, so anyone holding the link can read them. Observed on archived links '
    'from 2015 to 2017. It is decoded below.')

TTP_TOKEN_HOVER = (
    'Opaque token that tells the warning page what to show. Observed: older values '
    'decode to a multiple of 16 bytes whose first 32 bytes are the same across '
    'customers and regions, consistent with block-cipher encryption of a fixed-format '
    'message; newer values start with <code>3.</code>. Nothing readable has been '
    'recovered from either.')

# Fields of the JSON in a legacy /redirect/ token, all observed as JSON keys.
# Meanings beyond the key names are suspected unless stated.
REDIRECT_FIELDS = {
    'url': ('Original link', 'The URL that was in the email (observed). It is unfurled below.'),
    'rcpt': ('Recipient', 'Observed as an email address: the recipient of the message.'),
    'sndr': ('Sender', 'Observed as an email address: the sender of the message.'),
    'subj': ('Email subject', 'Observed as the subject line of the message.'),
    'ip': ('IP address', 'Usually an IPv4 address; sometimes the literal text '
                         '<code>Mimecast IP</code> (observed). Suspected to be the address '
                         'of the server that delivered the message to Mimecast; not '
                         'confirmed.'),
    'region': ('Mimecast URL Protect host', 'The Mimecast host named in the token, '
                                            'suspected to be the one that issued the link.'),
    'customercode': ('Mimecast account code', 'Suspected Mimecast customer account code.'),
    'pac': ('Mimecast account code', 'Observed equal to <code>customercode</code>. '
                                     'Suspected primary account code.'),
    'et': ('Message reference', 'Observed form: <code>ER_&lt;server&gt;_&lt;account '
                                'code&gt;_&lt;YYYYMMDD&gt;_&lt;number&gt;_&lt;ID&gt;</code>, where '
                                'the server name starts with the region (for example '
                                '<code>UK18-30</code>) and the account code matches '
                                '<code>customercode</code>. Suspected to identify the '
                                'message, with the date it was processed.'),
    'bscc': ('Mimecast account code', 'Observed equal to <code>customercode</code> on nearly '
                                      'all links that carry it.'),
    'version': ('Token format version', 'Observed as <code>1</code> on 2015 links, which '
                                        'also lack the sender and subject.'),
    'esid': ('Numeric ID (meaning unknown)', None),
    'pid': ('Numeric ID (meaning unknown)', None),
    'rt': ('Numeric field (meaning unknown)', 'Observed as <code>2</code> on every link '
                                              'that carries it.'),
    'bs': ('Numeric field (meaning unknown)', None),
    'loc': ('Numeric field (meaning unknown)', None),
}

ET_RE = re.compile(r'^[A-Z]{2}_(?P<server>[A-Za-z0-9-]+)_(?P<account>[A-Za-z0-9]+)_'
                   r'(?P<date>(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))_\d+_[A-Za-z0-9-]+$')

# A /s/ link ID. Static files (such as /s/inf_139.js) are also served under /s/.
S_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]+$')

# A hostname (or IPv4 address) as found in the domain parameter.
HOSTNAME_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?'
                         r'(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?)+$')


def _classify_host(host):
    """Return (kind, match) for a Mimecast host, or (None, None)."""
    host = (host or '').lower()
    if 'mimecast' not in host:
        return None, None
    for kind, pattern in HOST_PATTERNS:
        m = pattern.match(host)
        if m:
            return kind, m
    return None, None


def _region_label(code):
    name = REGIONS.get(code)
    return f'Mimecast region: {name} ({code})' if name else f'Mimecast region code: {code}'


def _add(unfurl, node, value, hover=None, data_type='descriptor', label=None):
    unfurl.add_to_queue(
        data_type=data_type, key=None, value=value, label=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=mimecast_edge)


def _parse_hostname(unfurl, node):
    # Only the host of a URL being unfurled, not a hostname this parser pulled out
    # of a domain parameter (which can itself name a Mimecast host).
    parent = unfurl.nodes.get(node.parent_id)
    if not parent or parent.data_type not in ('url', 'url.authority'):
        return
    kind, m = _classify_host(node.value)
    if not kind:
        return
    label, hover = HOST_DESCRIPTIONS[kind]
    _add(unfurl, node, label, hover)
    region = m.group('region')
    _add(unfurl, node, _region_label(region),
         'The Mimecast region, read from the hostname. Mimecast serves each customer '
         'from one region, so this suggests where the recipient organization\'s '
         'Mimecast account is hosted. Observed: older <code>protect-*</code> hosts use '
         '<code>eu</code> where newer <code>mimecastprotect.com</code> hosts use '
         '<code>uk</code>; they are suspected to be the same region.')


def _path_segments(unfurl, node):
    """The segments of the url.path that a url.path.segment node was split from."""
    parent = unfurl.nodes.get(node.parent_id)
    if not parent or parent.data_type != 'url.path':
        return []
    return [s for s in parent.value.split('/') if s != '']


def _parse_path_segment(unfurl, node, kind):
    segments = _path_segments(unfurl, node)
    if not segments:
        return
    first = segments[0]

    if kind in ('url_protect', 'url_protect_legacy') and node.key == 2:
        if first == 's' and S_TOKEN_RE.match(node.value):
            _add(unfurl, node, 'Mimecast URL Protect link ID', S_TOKEN_HOVER)
            token = node.value
            if len(token) > 4 and token[4] == 'c' and token == token.lower():
                _add(unfurl, node, 'Link ID looks lowercased (altered copy?)', LOWERCASE_HOVER)
        elif first == 'r':
            _add(unfurl, node, 'Mimecast URL Protect link token (long form)', R_TOKEN_HOVER)
        elif first == 'redirect':
            _add(unfurl, node, 'Legacy Mimecast URL Protect token', REDIRECT_TOKEN_HOVER)
        return

    if kind == 'warning_page' and node.key == 1:
        if node.value == 'ttpwp':
            _add(unfurl, node, 'TTP warning page',
                 'The Mimecast Targeted Threat Protection warning page (observed path).')
        elif node.value == 'swgwp':
            _add(unfurl, node, 'Web security warning page',
                 'Suspected to be the Mimecast Web Security (secure web gateway) warning '
                 'page, by analogy with <code>ttpwp</code>; the path is observed.')


def _parse_query_pair(unfurl, node, kind):
    if node.key == 'domain' and kind in ('url_protect', 'url_protect_legacy', 'a_service'):
        _add(unfurl, node, 'Original link\'s hostname (shown by Mimecast)', DOMAIN_HOVER)
        value = node.value
        stripped = value.rstrip('/')
        if not HOSTNAME_RE.match(stripped):
            return
        if stripped == value:
            _add(unfurl, node, value, data_type='url.hostname',
                 label=f'Original link\'s hostname: {value}',
                 hover='The <code>domain</code> value, parsed as a hostname.')
        else:
            _add(unfurl, node, stripped, data_type='url.hostname',
                 label=f'Original link\'s hostname: {stripped} (trailing "/" removed)',
                 hover=f'The <code>domain</code> value is <code>{value}</code>. The trailing '
                       '"/" is not part of a hostname, so it was removed before parsing it. '
                       'It is not seen on most links of this form; it was probably added when the link was '
                       'copied or edited.')
        return

    if kind == 'warning_page' and node.key == 'tkn':
        _add(unfurl, node, 'TTP warning page token', TTP_TOKEN_HOVER)
        return

    if kind == 'a_service':
        if node.key == 't':
            _add(unfurl, node, 'Encrypted link data',
                 'Observed: base64url bytes laid out as an AWS KMS ciphertext blob (a '
                 'short header, then a PKCS #7 EncryptedData structure). It cannot be '
                 'read without the key.')
        elif node.key == 'r':
            _add(unfurl, node, 'URL Protect path',
                 'Observed as a Mimecast URL Protect <code>/s/&lt;link ID&gt;</code> path.')
        return

    if kind == 'isolation' and node.key == 'sessionID':
        _add(unfurl, node, 'Browser isolation session ID',
             'Identifies the remote browser isolation session (suspected from the name).')


def _redirect_json_root(unfurl, node):
    """True if a json node came from a legacy /redirect/ token: its decoded string's
    parent is segment 2 of a /redirect/ path on a URL Protect host."""
    current = node
    for _ in range(6):
        parents = unfurl.get_predecessor_node(current)
        if not parents:
            return False
        current = parents[0]
        if current.data_type == 'url.path.segment':
            return _is_redirect_token_segment(unfurl, current)
        if current.data_type not in ('string', 'json', 'bytes'):
            return False
    return False


def _is_redirect_token_segment(unfurl, node):
    if node is None or node.data_type != 'url.path.segment' or node.key != 2:
        return False
    kind, _ = _classify_host(unfurl.find_preceding_domain(node))
    return kind == 'url_protect_legacy' and _path_segments(unfurl, node)[:1] == ['redirect']


def _parse_redirect_bytes(unfurl, node):
    """The generic decompression parser only emits text when it is plain ASCII, so a
    /redirect/ token whose JSON holds other characters (a subject line with a "£",
    say) arrives as bytes. Decode those as UTF-8 so the JSON is parsed."""
    if not isinstance(node.value, (bytes, bytearray)):
        return
    if not _is_redirect_token_segment(unfurl, unfurl.nodes.get(node.parent_id)):
        return
    try:
        text = bytes(node.value).decode('utf-8')
    except UnicodeDecodeError:
        return
    if not text.startswith('{'):
        return
    _add(unfurl, node, text, data_type='string',
         hover='The decompressed token decoded as UTF-8 text. It holds characters '
               'outside ASCII, so it was first shown as bytes.')


def _parse_redirect_field(unfurl, node):
    if node.key not in REDIRECT_FIELDS or not _redirect_json_root(unfurl, node):
        return
    label, hover = REDIRECT_FIELDS[node.key]
    _add(unfurl, node, label, hover)

    if node.key == 'et' and isinstance(node.value, str):
        m = ET_RE.match(node.value)
        if m:
            d = m.group('date')
            date = f'{d[:4]}-{d[4:6]}-{d[6:]}'
            _add(unfurl, node, date, label=f'Date in message reference: {date}',
                 hover='Read from the <code>YYYYMMDD</code> part of <code>et</code>. '
                       'Suspected to be the date Mimecast processed the message: in '
                       'archived links it is never later than the date the link was '
                       'captured.')


def run(unfurl, node):
    if node.data_type == 'url.hostname':
        _parse_hostname(unfurl, node)
        return

    if node.data_type == 'json':
        _parse_redirect_field(unfurl, node)
        return

    if node.data_type == 'bytes':
        _parse_redirect_bytes(unfurl, node)
        return

    # The 'url' key of the /redirect/ JSON is emitted as a url node, not json.
    if node.data_type == 'url' and node.key == 'url':
        _parse_redirect_field(unfurl, node)
        return

    if node.data_type not in ('url.path.segment', 'url.query.pair'):
        return

    kind, _ = _classify_host(unfurl.find_preceding_domain(node))
    if not kind:
        return

    if node.data_type == 'url.path.segment':
        _parse_path_segment(unfurl, node, kind)
    else:
        _parse_query_pair(unfurl, node, kind)
