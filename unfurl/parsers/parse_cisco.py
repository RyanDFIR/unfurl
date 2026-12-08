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

# Cisco Secure Email (formerly IronPort ESA, also Cisco Secure Email Cloud Gateway)
# can rewrite links in inbound email so that a click goes through the "Cisco Security
# Proxy" at secure-web.cisco.com, which checks the destination at click time and blocks
# it if it is malicious. The original link is kept, percent-encoded, at the end of the
# rewritten URL's path:
#
#   https://secure-web.cisco.com/<token>/https%3A%2F%2Fexample.com%2Fpage
#
# Cisco documents the behavior and shows examples of this shape, but does not describe
# the token. What is said about it below comes from examining real rewritten links.
#
# An older form, seen in captures from 2014 to 2021 (the links may be older than their
# captures), keeps both parts in the path as if they were query parameters:
#
#   http://secure-web.cisco.com/auth=<token>&url=http%3A%2F%2Fexample.com%2F
#
# Some copies of either form have the original link inserted without escaping. Its
# "?" then starts the rewritten URL's query, and its "#" the rewritten URL's fragment,
# so both belong to the original link.
#
# The parser matches only the host and path shape. It does not verify the token or
# contact Cisco, so its output says a URL matches the format, and calls the destination
# recovered text, rather than claiming Cisco issued the link.
#
# References:
#   Understand the URL Defang and Redirect Actions (Cisco, with example rewritten URLs):
#     https://www.cisco.com/c/en/us/support/docs/security/secure-email-gateway/218170-understand-the-url-defang-and-redirect-a.html
#   URL Rewriting and Analysis (Cisco Secure Email Cloud Gateway docs):
#     https://docs.ces.cisco.com/docs/url-rewriting-and-analysis

import base64
import binascii
import html
import re
import urllib.parse

cisco_edge = {
    'color': {
        'color': '#049FD9'
    },
    'title': 'Cisco Secure Email Parsing Functions',
    'label': '🛡️'
}

CISCO_REWRITE_DOMAIN = 'secure-web.cisco.com'

# Current form: a token (always observed to start with "1", then base64url characters),
# then "/" and the original link. Real tokens are a few hundred characters long; the
# lower bound here only keeps short, unrelated paths out.
TOKEN_FORM_RE = re.compile(r'^/(?P<token>1[A-Za-z0-9_-]{20,})(?:/(?P<original>.*))?$', re.DOTALL)

# Older form. "&" is sometimes found percent-encoded ("%26") or HTML-escaped ("&amp;")
# in copies of these links.
AUTH_FORM_RE = re.compile(
    r'^/auth=(?P<token>[A-Za-z0-9_-]+)(?:&|&amp;|%26)url=(?P<original>.*)$', re.DOTALL | re.IGNORECASE)

# A percent-encoded scheme at the start, e.g. "https%3A%2F%2F". Only http and https
# are observed; ftp is allowed as the one other scheme a mail link plausibly has.
ENCODED_START_RE = re.compile(r'^(?:https?|ftp)%3A', re.IGNORECASE)
# An unescaped scheme at the start, e.g. "https://".
RAW_START_RE = re.compile(r'^(?:https?|ftp)://', re.IGNORECASE)

REWRITE_HOVER = (
    'This URL matches the format <b>Cisco Secure Email</b> (formerly IronPort) uses when '
    'it rewrites links in email, so that a click goes through the Cisco Security Proxy at '
    '<code>secure-web.cisco.com</code>, which checks the destination at click time and '
    'blocks it if it is found to be malicious.<br><br>'
    'Unfurl recognizes the format from the host and path shape only. It does not verify '
    'the token or contact Cisco, so this does not show that Cisco issued the link. Cisco '
    'rewrites links whose reputation is unknown or poor, or that match an '
    'administrator\'s policy, so a rewritten link is not by itself a verdict.')

TOKEN_HOVER = (
    'Opaque value in the place where Cisco\'s rewritten links carry a token. Cisco does '
    'not document it, and its own examples show the same original link getting a '
    'different token in different messages. Unfurl does not verify it.<br><br>'
    'Observed: it always starts with "<code>1</code>", followed by base64url characters '
    'that decode to a whole number of 16-byte blocks (every one of over 1,600 real tokens '
    'examined), as a block cipher such as AES would produce. Its length does not track '
    'the length of the original link, so the link itself does not appear to be inside '
    'it. Suspected: encrypted and/or signed data about the message or the policy that '
    'rewrote the link. It cannot be decoded without Cisco\'s key.')

AUTH_TOKEN_HOVER = (
    'Opaque value in the place where the older form of Cisco\'s rewritten links carries a '
    'token. Cisco does not document it, and Unfurl does not verify it. Observed: it '
    'always starts with "<code>11</code>" and is usually 30 base64url characters long '
    '(a few are about 280). Suspected: a signature or encrypted value that lets the '
    'Cisco Security Proxy check the link was not altered.')


def _token_block_note(token):
    """Say whether the current-form token (after its leading "1") decodes to whole
    16-byte blocks, as every real token examined does. None if it does not decode."""
    body = token[1:]
    try:
        raw = base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(raw) % 16 == 0:
        return f'This token decodes to {len(raw)} bytes ({len(raw) // 16} blocks of 16).'
    return (f'This token decodes to {len(raw)} bytes, which is <b>not</b> a whole number '
            f'of 16-byte blocks, unlike every real token examined. It may be truncated.')


def _parent_url(unfurl, node):
    """The 'url' node a url.path or url.query node was split from, or None."""
    for parent in unfurl.get_predecessor_node(node) or []:
        if parent.data_type == 'url':
            return parent
    return None


def _is_rewrite_host(unfurl, node):
    """Whether node (a url.path or url.query) belongs to a secure-web.cisco.com URL.

    Reads the host from the parent URL as well as through the graph: when the URL has a
    port, its hostname node sits under a url.authority node and is still queued when the
    path and query are parsed, so the graph lookup alone finds no host yet."""
    if unfurl.preceding_domain_matches(node, CISCO_REWRITE_DOMAIN):
        return True
    parent = _parent_url(unfurl, node)
    if not parent:
        return False
    try:
        host = urllib.parse.urlsplit(parent.value).hostname or ''
    except ValueError:
        return False
    return host == CISCO_REWRITE_DOMAIN or host.endswith(f'.{CISCO_REWRITE_DOMAIN}')


def _split_rewritten(path):
    """Return (form, token, original) for a rewritten link's path, or None.
    original is the text after the token as written (may be None or empty)."""
    m = AUTH_FORM_RE.match(path)
    if m:
        return 'auth', m.group('token'), m.group('original')
    m = TOKEN_FORM_RE.match(path)
    if m:
        return 'token', m.group('token'), m.group('original')
    return None


def _original_is_unescaped(original):
    return bool(original) and bool(RAW_START_RE.match(original))


def _emit_original(unfurl, node, form, original, wrapper_query, wrapper_fragment):
    """Add the destination carried in the path as a child of the url.path node.

    A recognized destination is a 'url' node, so it is unfurled further. Text that is not
    a usable URL is a 'descriptor', which is display-only: as a 'string', parse_url would
    turn text such as "//example.com/path" back into a 'url'."""
    if not original:
        return

    where = ('after <code>url=</code>' if form == 'auth' else 'after the token')
    recovered = (f'This is text recovered from the path {where}, where Cisco\'s format '
                 f'keeps the original link from the email. Without Cisco it cannot be '
                 f'checked that this is what the email linked to.')

    if ENCODED_START_RE.match(original):
        # Cisco escapes "#" inside the encoded link (seen as "%23"), so a fragment on the
        # rewritten URL is not part of it and is left where it is.
        decoded = urllib.parse.unquote(original)
        hover = (f'{recovered} It is percent-encoded there; this is that text with its %xx '
                 f'escapes decoded once. As written in the path:'
                 f'<br><code>{html.escape(original)}</code>')
        label = f'Recovered destination (percent-decoded): {decoded}'
        value = decoded
    elif _original_is_unescaped(original):
        value = original
        hover = f'{recovered} It is not percent-encoded there, as it is in most rewritten links.'
        if wrapper_query or wrapper_fragment:
            value += f'?{wrapper_query}' if wrapper_query else ''
            value += f'#{wrapper_fragment}' if wrapper_fragment else ''
            hover += (' Because it was not escaped, its query string and fragment were split '
                      'off as the query and fragment of the rewritten URL; this value joins '
                      'them back on (path part, then "<code>?</code>" and the query, then '
                      '"<code>#</code>" and the fragment, as present).')
        label = f'Recovered destination: {value}'
    else:
        # Not a recognizable URL start (one real example has "l236:" before the scheme,
        # another has "*" in place of "%"). Show it, decoded if it has escapes, but don't
        # claim it is a URL.
        decoded = urllib.parse.unquote(original)
        hover = f'{recovered} It does not start with a URL scheme, so it may have been altered.'
        if decoded != original:
            hover += f' Shown with %xx escapes decoded; as written:<br><code>{html.escape(original)}</code>'
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=decoded,
            label=f'Destination text (not a URL): {decoded}', hover=hover,
            parent_id=node.node_id, incoming_edge_config=cisco_edge)
        return

    try:
        has_host = bool(urllib.parse.urlsplit(value).hostname)
    except ValueError:
        has_host = False
    if not has_host:
        # A copy cut short (e.g. just "http%3A", or "https://user@"): show what is there,
        # but not as a URL.
        unfurl.add_to_queue(
            data_type='descriptor', key=None, value=value,
            label=f'Destination text (incomplete): {value}',
            hover=hover + '<br><br>It has no host, so the rewritten link was probably cut '
                          'short when it was copied or captured.',
            parent_id=node.node_id, incoming_edge_config=cisco_edge)
        return

    unfurl.add_to_queue(
        data_type='url', key=None, value=value, label=label, hover=hover,
        parent_id=node.node_id, incoming_edge_config=cisco_edge)


def _handle_path(unfurl, node):
    parent = _parent_url(unfurl, node)
    # urlparse (which made this node) splits ";params" off the last path segment, but
    # in an unescaped original link a ";" is part of that link, so re-split the path.
    path = urllib.parse.urlsplit(parent.value).path if parent else node.value
    parts = _split_rewritten(path)
    if not parts:
        return
    form, token, original = parts

    unfurl.add_to_queue(
        data_type='descriptor', key=None, value='Matches Cisco Secure Email rewritten link format',
        hover=REWRITE_HOVER + ('<br><br>This is the older form of the rewritten link, '
                               '<code>/auth=&lt;token&gt;&amp;url=&lt;original link&gt;</code>.'
                               if form == 'auth' else ''),
        parent_id=node.node_id, incoming_edge_config=cisco_edge)

    if form == 'auth':
        # The current form's token is already its own path segment node; this one is not.
        unfurl.add_to_queue(
            data_type='string', key='auth', value=token,
            label=f'Cisco-format token (auth): {token}', hover=AUTH_TOKEN_HOVER,
            parent_id=node.node_id, incoming_edge_config=cisco_edge)

    wrapper = urllib.parse.urlsplit(parent.value) if parent else None
    _emit_original(unfurl, node, form, original,
                   wrapper.query if wrapper else '', wrapper.fragment if wrapper else '')


def _handle_token_segment(unfurl, node):
    if node.key != 1:
        return
    path = next((p for p in unfurl.get_predecessor_node(node) or []
                 if p.data_type == 'url.path'), None)
    if not path or not _is_rewrite_host(unfurl, path):
        return
    parts = _split_rewritten(path.value)
    if not parts or parts[0] != 'token' or parts[1] != node.value:
        return

    hover = TOKEN_HOVER
    note = _token_block_note(node.value)
    if note:
        hover += '<br><br>' + note
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value='Token (Cisco rewrite format)', hover=hover,
        parent_id=node.node_id, incoming_edge_config=cisco_edge)


def _handle_query_or_fragment(unfurl, node):
    """Mark the query or fragment of a rewritten link whose destination was not escaped:
    it belongs to that destination, not to the rewritten URL."""
    parent = _parent_url(unfurl, node)
    if not parent:
        return
    parts = _split_rewritten(urllib.parse.urlsplit(parent.value).path)
    if not parts or not _original_is_unescaped(parts[2]):
        return
    part = 'query string' if node.data_type == 'url.query' else 'fragment'
    unfurl.add_to_queue(
        data_type='descriptor', key=None, value='Part of the recovered destination (not a Cisco parameter)',
        hover=f'The destination in the path was not percent-encoded, so its {part} became the '
              f'{part} of the rewritten URL. See the recovered destination under the path.',
        parent_id=node.node_id, incoming_edge_config=cisco_edge)


def run(unfurl, node):
    if node.data_type not in ('url.path', 'url.path.segment', 'url.query', 'url.fragment'):
        return
    if not isinstance(node.value, str):
        return

    if node.data_type == 'url.path.segment':
        _handle_token_segment(unfurl, node)
        return

    if not _is_rewrite_host(unfurl, node):
        return

    if node.data_type == 'url.path':
        _handle_path(unfurl, node)
    else:
        _handle_query_or_fragment(unfurl, node)
