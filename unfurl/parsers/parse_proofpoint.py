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

# Proofpoint URL Defense rewrites links in inbound email so the destination can be
# checked when the link is clicked. Three formats are in use:
#
#   v1: https://urldefense.proofpoint.com/v1/url?u=<URL>&k=..&r=..&m=..&s=..
#   v2: https://urldefense.proofpoint.com/v2/url?u=<escaped URL>&d=..&c=..&r=..&m=..&s=..&e=
#   v3: https://urldefense.com/v3/__<URL>__;<replaced chars>!<..>!<..>$
#
# How the original URL is recovered from each format is documented by Proofpoint's
# own decoder script (URLDefenseDecode.py, linked from the help page below). What
# the other fields mean is not documented; the descriptions below come from real
# examples and are marked as observed or suspected accordingly.
#
# References:
#   Proofpoint, How do I decode a rewritten URL?
#     https://help.proofpoint.com/Threat_Insight_Dashboard/Concepts/How_do_I_decode_a_rewritten_URL%3F
#   Proofpoint, URL Decoder API (example URLs for v1, v2 and v3):
#     https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation/URL_Decoder_API

import base64
import binascii
import html
import re
import string
import unicodedata
import urllib.parse

proofpoint_edge = {
    'color': {
        'color': '#00796B'
    },
    'title': 'Proofpoint URL Defense Parsing Functions',
    'label': '🛡️'
}

PROOFPOINT_DOMAINS = ('urldefense.proofpoint.com', 'urldefense.com', 'urldefense.us')

DECODER_NOTE = (
    'The decoding follows the method in Proofpoint\'s own URL Defense decoder script.')

V2_FIELDS = {
    'd': (
        'URL Defense field d (meaning unknown)',
        'Not documented. Observed as 6 base64url characters (4 bytes) whose first '
        'two bytes are nearly always <code>0f 03</code> or <code>0f 02</code>; '
        'the last two bytes vary. Suspected to be flags or settings, not an '
        'identifier: the same few values recur across unrelated organizations.'),
    'c': (
        'Suspected Proofpoint customer ID',
        'Not documented. Observed as 22 or 43 base64url characters (a 16- or 32-byte '
        'value). One <code>c</code> is seen with many different <code>r</code> values, '
        'but an <code>r</code> is never seen with more than one <code>c</code>, so it '
        'is suspected to identify the customer (organization) whose mail was rewritten.'),
    'r': (
        'Suspected recipient ID',
        'Not documented. Observed as a 22-, 43- or 64-character base64url value that '
        'is the same on every link rewritten in one message. Proofpoint\'s '
        'authenticated URL Decoder API returns the original recipient\'s email address '
        'for a rewritten URL, so the URL carries (or points to) the recipient; this '
        'field is suspected to be it, hashed or encrypted.'),
    'm': (
        'Suspected message ID',
        'Not documented. Observed as a 43- or 64-character base64url value. Links that '
        'share an <code>m</code> also share <code>r</code>, <code>c</code> and '
        '<code>d</code> and differ in <code>u</code> and <code>s</code>, consistent with '
        'one value per rewritten email. Proofpoint\'s authenticated URL Decoder API '
        'returns the message GUID for a rewritten URL.'),
    's': (
        'Suspected signature',
        'Not documented. Observed as 43 base64url characters (32 bytes, the size of an '
        'HMAC-SHA256) and different for every link, even within one message. Suspected '
        'to stop the other fields being altered.'),
    'e': (
        'Suspected end marker',
        'Not documented. Observed always empty and always last. Suspected to mark the '
        'end of the rewritten link, so a truncated copy can be recognized.'),
}

V1_FIELDS = {
    'k': (
        'Suspected key ID',
        'Not documented. Observed as 16 bytes in standard base64 with a trailing '
        'newline (<code>%0A</code>).'),
    'r': (
        'Suspected recipient ID',
        'Not documented. Observed as 32 bytes in standard base64 with a trailing '
        'newline (<code>%0A</code>). Suspected to identify the recipient, as '
        '<code>r</code> is suspected to in v2.'),
    'm': (
        'Suspected message ID',
        'Not documented. Observed as 32 bytes in standard base64 with a trailing '
        'newline (<code>%0A</code>).'),
    's': (
        'Suspected signature',
        'Not documented. Observed as 64 hex characters (32 bytes, the size of a '
        'SHA-256 digest).'),
}

DAMAGED_NOTE = (
    'Because the link could not be decoded completely, this value is shown for '
    'reference only and is not unfurled further.')

VERSION_HOVER = {
    'v1': 'The oldest URL Defense format. The original URL is in <code>u</code>, '
          'percent-encoded as usual.',
    'v2': 'The original URL is in <code>u</code>, with "<code>%</code>" written as '
          '"<code>-</code>" and "<code>/</code>" as "<code>_</code>".',
    'v3': 'The current URL Defense format (on <code>urldefense.com</code>). The '
          'original URL is kept nearly as written, between <code>/v3/__</code> and '
          '<code>__;</code>. Some characters in it are replaced by "<code>*</code>" and '
          'stored, base64url-encoded, after the <code>;</code>.',
    'jblocked': 'The page URL Defense shows when it blocks a link. The blocked URL is in '
                '<code>u</code>, escaped as in v2.',
}

# v3 replacement tokens: "*" stands for the next replaced character; "**" plus one
# character from this alphabet stands for a run of them, of length 2 for "A" up to
# 65 for "_".
RUN_ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + '-_'
RUN_LENGTHS = {c: i + 2 for i, c in enumerate(RUN_ALPHABET)}
TOKEN_RE = re.compile(r'\*(\*.)?', re.DOTALL)

# The v3 delimiters are sometimes percent-encoded in captured copies ("%3B", "%21",
# "%24"), so accept either form.
V3_RE = re.compile(
    r'/v3/__(?P<url>.+?)__(?P<semi>;|%3[Bb])(?P<enc>[A-Za-z0-9_-]*=*)(?P<bang>!|%21)(?P<rest>.*)$',
    re.DOTALL)
V3_PREFIX = '/v3/__'

# Later versions of Proofpoint's decoder put back a "/" lost from after the scheme
# ("https:/example.com" -> "https://example.com"), as some copies of v3 links have
# only one there.
SINGLE_SLASH_RE = re.compile(r'^([a-z][a-z0-9+.-]*:/)([^/])', re.IGNORECASE)


def _is_proofpoint_host(hostname):
    hostname = (hostname or '').lower()
    return any(hostname == d or hostname.endswith(f'.{d}') for d in PROOFPOINT_DOMAINS)


def _version(path):
    """The URL Defense format a path belongs to, or None."""
    if path.startswith(V3_PREFIX):
        return 'v3'
    if path in ('/v1/url', '/v2/url'):
        return path[1:3]
    if path == '/jblocked':
        return 'jblocked'
    return None


def _key(raw_key):
    """Drop an "amp;" left on a key by copying the URL out of HTML source unescaped."""
    return raw_key[4:] if raw_key.startswith('amp;') else raw_key


def _add_steps(unfurl, parent_id, steps, final_type='url'):
    """Queue the decoding steps, in order, as children of the encoded value.

    Every step but the last is a numbered descriptor (so nothing else parses a
    half-decoded value). The last is a 'url' node, so the result is unfurled further,
    unless final_type says otherwise (a damaged result is left as a descriptor).
    """
    for i, (label, value, hover) in enumerate(steps, start=1):
        last = i == len(steps)
        if not last and len(steps) > 1:
            label = f'Step {i}: {label}'
        unfurl.add_to_queue(
            data_type=final_type if last else 'descriptor', key=None, value=value,
            label=f'{label}: {value}', hover=hover,
            parent_id=parent_id, incoming_edge_config=proofpoint_edge)


def _html_unescape_step(steps):
    """Add an HTML-unescaping step if the last value has entities in it."""
    value = steps[-1][1]
    unescaped = html.unescape(value)
    if unescaped != value:
        steps.append((
            'HTML-unescaped', unescaped,
            'The link was HTML-escaped (for example "<code>&amp;amp;</code>" for '
            '"<code>&amp;</code>") when it was rewritten, as links in HTML email '
            'often are. ' + DECODER_NOTE))


def _decode_v2_u(unfurl, node, version):
    """Undo v2's escaping of the original URL in u, one step per node."""
    translated = node.value.translate(str.maketrans('-_', '%/'))
    steps = [(
        'Proofpoint escaping undone ("-" to "%", "_" to "/")', translated,
        'URL Defense v2 writes "<code>%</code>" as "<code>-</code>" and '
        '"<code>/</code>" as "<code>_</code>". A literal "<code>-</code>" or '
        '"<code>_</code>" in the original was percent-encoded first '
        '(<code>-2D</code>, <code>-5F</code>), so the change is reversible. '
        + DECODER_NOTE)]
    unquoted = urllib.parse.unquote(translated)
    if unquoted != translated:
        steps.append((
            'Percent-decoded', unquoted,
            'The percent-escapes in the previous value decoded. ' + DECODER_NOTE))
    _html_unescape_step(steps)
    label = 'Blocked URL' if version == 'jblocked' else 'Original URL'
    steps[-1] = (f'{label} (decoded from URL Defense {version})', steps[-1][1],
                 steps[-1][2])
    _add_steps(unfurl, node.node_id, steps)


def _replace_tokens(text, replacements):
    """Put the replaced bytes back in place of the v3 "*" tokens.

    Tokens count bytes, not characters: a non-ASCII character such as "è" (two
    bytes in UTF-8) is written as the run token "**A". So the substitution is
    done on bytes, and the result decoded as UTF-8 at the end.

    Returns (result, problem). problem is None when every token was filled, every
    replacement byte used, and the result is valid UTF-8.
    """
    out = []
    pos = 0
    used = 0
    problem = None
    for match in TOKEN_RE.finditer(text):
        out.append(text[pos:match.start()].encode('utf-8'))
        pos = match.end()
        if match.group(1):
            length = RUN_LENGTHS.get(match.group(1)[1])
            if length is None:
                problem = f'"{match.group(0)}" is not a valid run token.'
                out.append(match.group(0).encode('utf-8'))
                continue
        else:
            length = 1
        chunk = replacements[used:used + length]
        used += length
        if len(chunk) < length:
            problem = 'There are more "*" tokens than replacement bytes.'
            out.append(match.group(0).encode('utf-8'))
            continue
        out.append(chunk)
    out.append(text[pos:].encode('utf-8'))
    if problem is None and used < len(replacements):
        problem = 'Some replacement bytes were not used by any "*" token.'
    joined = b''.join(out)
    try:
        return joined.decode('utf-8'), problem
    except UnicodeDecodeError:
        return (joined.decode('utf-8', errors='backslashreplace'),
                problem or 'The result is not valid UTF-8.')


def _v3_trailer_fields(unfurl, node, enc, replacements, rest):
    """Annotate the v3 trailer: the replaced characters and the "!" fields."""
    if enc:
        if replacements is None:
            shown = '(could not be decoded)'
        else:
            shown = replacements.decode('utf-8', errors='backslashreplace')
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=f'Replaced characters: {shown}',
            hover=f'The base64url text <code>{html.escape(enc)}</code> after '
                  '"<code>__;</code>" decodes to the characters that were replaced by '
                  '"<code>*</code>" in the URL, in order (as UTF-8 bytes; a '
                  'non-ASCII character takes a run token, "<code>**A</code>" for two '
                  'bytes). ' + DECODER_NOTE,
            parent_id=node.node_id, incoming_edge_config=proofpoint_edge)

    # The trailer ends at "$". Anything after it is not part of the link (text
    # captured with it, such as a closing ">").
    rest = re.sub('%21', '!', rest, flags=re.IGNORECASE)
    end = re.search(r'\$|%24', rest, flags=re.IGNORECASE)
    trailer = rest[:end.start()] if end else rest
    if not end:
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value='v3 link has no closing "$"',
            hover='A complete v3 link ends with "<code>$</code>". This copy may be '
                  'truncated.',
            parent_id=node.node_id, incoming_edge_config=proofpoint_edge)
    fields = trailer.split('!')
    if len(fields) < 2:
        return
    customer_ids = [f for f in fields[:-1] if f]
    for customer_id in customer_ids:
        unfurl.add_to_queue(
            data_type='descriptor', key=None,
            value=f'Suspected Proofpoint customer ID: {customer_id}',
            hover='Not documented. The field between the "<code>!</code>" separators '
                  'after the replaced characters. The same value is observed on many '
                  'links to unrelated destinations, so it is suspected to identify the '
                  'Proofpoint customer (or cluster) that rewrote the link. Most links '
                  'have an empty field before it ("<code>!!</code>"); some older ones '
                  'do not.',
            parent_id=node.node_id, incoming_edge_config=proofpoint_edge)
    signature = fields[-1]
    if signature:
        unfurl.add_to_queue(
            data_type='descriptor', key=None,
            value=f'Suspected signature and message data: {signature}',
            hover='Not documented. The last field, ending at "<code>$</code>". '
                  'Observed as 59 to 126 base64url characters, different for every '
                  'link. Proofpoint\'s authenticated URL Decoder API returns the '
                  'message GUID, the cluster name and the recipient\'s email address '
                  'for a rewritten URL, so this is suspected to carry them (encrypted), '
                  'with a signature. Its length varies, as an encrypted email address '
                  'would.',
            parent_id=node.node_id, incoming_edge_config=proofpoint_edge)


def _decode_replacements(enc):
    """The replaced bytes from the base64url text after "__;", or None."""
    if enc is None:
        return None
    try:
        return base64.urlsafe_b64decode(enc + '=' * (-len(enc) % 4))
    except (binascii.Error, ValueError):
        return None


def _token_step(text, replacements):
    """The (label, value, hover) step that fills in the "*" tokens, and a problem
    message (or None) if the tokens and the replaced bytes did not match."""
    restored, token_problem = _replace_tokens(text, replacements)
    hover = ('Each "<code>*</code>" stands for the next replaced byte, and '
             '"<code>**</code>" plus a letter or digit for a run of them (2 for '
             '"<code>A</code>", 3 for "<code>B</code>", and so on). ' + DECODER_NOTE)
    if token_problem:
        token_problem = f'<b>The tokens did not match the replaced characters.</b> {token_problem}'
    invisible = sorted({f'U+{ord(c):04X}' for c in restored
                        if unicodedata.category(c) in ('Cf', 'Cc')})
    if invisible:
        hover += ('<br><br><b>The restored URL contains invisible characters</b> '
                  f'({", ".join(invisible)}). They can hide a different domain '
                  'or path from someone reading the link.')
    return ('Replaced characters restored', restored, hover), token_problem


def _v3_token_problems(steps, enc, replacements):
    """Fill in the "*" tokens of the last step, adding a step if there are any.

    Returns a list of problems: tokens with no replaced bytes to fill them, tokens
    and bytes that do not match, replaced bytes with no tokens to put them in, or a
    replaced-characters field that could not be decoded.
    """
    current = steps[-1][1]
    if '*' in current:
        if replacements is None:
            return ['The replaced characters are missing or could not be decoded, so '
                    'the "<code>*</code>" tokens are left as they are.']
        step, token_problem = _token_step(current, replacements)
        steps.append(step)
        return [token_problem] if token_problem else []
    if enc is not None and replacements is None:
        # A trailer is present but its replaced-characters field is not valid
        # base64url, so the link was altered even though the URL has no tokens.
        return ['The replaced characters field in the trailer could not be decoded, '
                'so this copy of the link was altered.']
    if replacements:
        return ['<b>The tokens did not match the replaced characters.</b> The trailer '
                'holds replaced bytes, but the URL has no "<code>*</code>" tokens to '
                'put them in.']
    return []


def _decode_v3(unfurl, node, path_start):
    """Recover the original URL from a v3 link, one step per node."""
    value = node.value
    # path_start is where "/v3/__" starts, and V3_RE starts with it, so anchor there.
    # (search() would retry from every later "/v3/__", which is quadratic.)
    match = V3_RE.match(value, path_start)
    if match:
        wrapped = match.group('url')
        enc = match.group('enc')
    else:
        # No trailer: the link was truncated. The URL can still be shown, but any
        # "*" tokens in it cannot be filled in.
        wrapped = value[path_start + len(V3_PREFIX):]
        if wrapped.endswith('__'):
            wrapped = wrapped[:-2]
        enc = None

    steps = [(
        'Embedded URL as written', wrapped,
        'The part of the v3 link between <code>/v3/__</code> and <code>__;</code>, '
        'unchanged.')]

    fixed = SINGLE_SLASH_RE.sub(r'\1/\2', wrapped, count=1)
    if fixed != wrapped:
        steps.append((
            'Restored "//" after the scheme', fixed,
            'This copy has only one "<code>/</code>" after the scheme. Some systems '
            'collapse "<code>//</code>" inside a URL path, which removes one here. '
            'Proofpoint\'s decoder restores it.'))

    replacements = _decode_replacements(enc)
    problems = _v3_token_problems(steps, enc, replacements)
    if not match:
        problems.append('The v3 link has no "<code>__;</code>" trailer, so it may be '
                        'truncated.')

    _, last_value, hover = steps[-1]
    if problems:
        # A damaged result is shown, but as a descriptor: it is not a URL Proofpoint
        # wrapped, so it must not be unfurled (or expanded as a short link) as one.
        hover = '<br><br>'.join([hover, *problems, DAMAGED_NOTE])
        steps[-1] = ('Partially decoded URL (URL Defense v3, damaged)', last_value, hover)
        _add_steps(unfurl, node.node_id, steps, final_type='descriptor')
    else:
        steps[-1] = ('Original URL (decoded from URL Defense v3)', last_value, hover)
        _add_steps(unfurl, node.node_id, steps)

    if match:
        _v3_trailer_fields(unfurl, node, enc, replacements, match.group('rest'))


def _raw_path_start(value, parsed):
    """Where the outer path starts in the raw value, or None if the raw text does not
    begin with "scheme://netloc" as urlsplit read it (for example, because a tab or
    newline inside it was dropped)."""
    stripped = value.lstrip()
    offset = len(value) - len(stripped)
    head = f'{parsed.scheme}://{parsed.netloc}'
    if stripped[:len(head)].lower() != head.lower():
        return None
    return offset + len(head)


def _url_node(unfurl, node):
    try:
        parsed = urllib.parse.urlsplit(node.value)
    except ValueError:
        return
    if not _is_proofpoint_host(parsed.hostname):
        return
    version = _version(parsed.path)
    if not version:
        return

    unfurl.add_to_queue(
        data_type='descriptor', key=None,
        value=f'Proofpoint URL Defense link ({version})',
        hover='Proofpoint URL Defense rewrote this link in an email, so the destination '
              'is checked when the link is clicked. ' + VERSION_HOVER[version],
        parent_id=node.node_id, incoming_edge_config=proofpoint_edge)

    if version == 'v3':
        # Work from the URL as written: the embedded URL's own "?", "#" and ";"
        # would otherwise be split off as parts of the Proofpoint URL. urlsplit drops
        # tabs and newlines, so check that the raw value has "/v3/__" exactly where
        # the outer path starts (after "scheme://netloc"), and skip extraction if not.
        # Searching for it could pick up a Proofpoint link nested inside the URL.
        path_start = _raw_path_start(node.value, parsed)
        if path_start is not None and node.value.startswith(V3_PREFIX, path_start):
            _decode_v3(unfurl, node, path_start)


def _query_pair(unfurl, node):
    # parse_url also splits a fragment into url.query.pair nodes. Only the query
    # reaches Proofpoint, so leave pairs from a fragment alone.
    parents = unfurl.get_predecessor_node(node) or []
    if not any(p.data_type == 'url.query' for p in parents):
        return
    if not any(unfurl.preceding_domain_matches(node, d) for d in PROOFPOINT_DOMAINS):
        return
    version = _version(unfurl.find_preceding_path(node))
    if version not in ('v1', 'v2', 'jblocked'):
        return

    key = _key(node.key or '')
    if key == 'u':
        if version == 'v1':
            unfurl.add_to_queue(
                data_type='descriptor', key=None,
                value='Original URL (wrapped by URL Defense v1)',
                hover='The original link, percent-encoded as usual. It is unfurled '
                      'separately. ' + DECODER_NOTE,
                parent_id=node.node_id, incoming_edge_config=proofpoint_edge)
            steps = [('', node.value, '')]
            _html_unescape_step(steps)
            if len(steps) > 1:
                _add_steps(unfurl, node.node_id, steps[1:])
        else:
            _decode_v2_u(unfurl, node, version)
        return

    fields = V1_FIELDS if version == 'v1' else V2_FIELDS
    if key in fields:
        label, hover = fields[key]
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=label, hover=hover,
            parent_id=node.node_id, incoming_edge_config=proofpoint_edge)


def run(unfurl, node):
    if not isinstance(node.value, str):
        return
    # A value decoded by another parser (a 'string', say) is relabelled 'url' by
    # parse_url, which runs after this parser, so check those values here too.
    # Values from url.* nodes (query pairs and so on) get their own 'url' child.
    if node.data_type == 'url' or not node.data_type.startswith('url'):
        _url_node(unfurl, node)
    elif node.data_type == 'url.query.pair':
        _query_pair(unfurl, node)
