"""Refang defanged IOCs so they can be extracted from free text.

Analysts habitually neuter indicators before pasting them into notes, tickets
and chat so nobody clicks them by accident::

    hxxp://evil[.]com     185[.]220[.]101[.]45     bad(dot)example

Every IOC pattern in this package matches the live form only, so a defanged
indicator contributes nothing to a report even though it is the form an analyst
is most likely to have typed. Normalising the text once, before extraction, is
preferable to teaching each individual pattern about every notation.

The output is the live indicator, which is what downstream consumers
(blocklists, other responders) need. Refanging is a pure text transformation
with no external data, so it does not affect reproducibility.
"""

from __future__ import annotations

import encodings.idna as _idna
import ipaddress
import re
from collections.abc import Iterable, Iterator
from typing import Any

from vhir_cli import ioc_types
from vhir_cli.display import IOC_DEPTH

# Dot substitutes. The lookarounds require a name character on both sides so
# that ordinary bracketed prose ("see note [.] here", a Markdown footnote) is
# left alone; every genuine defanged domain or IPv4 has labels on both sides.
_DOT_RE = re.compile(r"(?<=[\w-])[\[({](?:\.|dot)[\])}](?=[\w-])", re.IGNORECASE)
_AT_RE = re.compile(r"(?<=[\w.-])[\[({](?:@|at)[\])}](?=[\w.-])", re.IGNORECASE)

# Scheme separators: hxxp[://]evil.com, hxxp[:]//evil.com.
_SCHEME_SEP_RE = re.compile(r"\[://\]|\[:\]//")
_COLON_RE = re.compile(r"(?<=[\w])\[:\](?=[\w/])")

# hxxp / hXXps / HXXP -> http / https, preserving the surrounding case.
_HXXP_RE = re.compile(r"\b(h)(xx)(ps?)(?=:[\\/]{2})", re.IGNORECASE)

_REPLACEMENTS = (
    (_DOT_RE, "."),
    (_AT_RE, "@"),
    (_SCHEME_SEP_RE, "://"),
    (_COLON_RE, ":"),
)


def _unmask_scheme(match: re.Match[str]) -> str:
    """Turn a matched hxxp/hxxps back into http/https, keeping its case."""
    lead, masked, tail = match.group(1), match.group(2), match.group(3)
    return f"{lead}{'TT' if masked.isupper() else 'tt'}{tail}"


def refang(text: str) -> str:
    """Return ``text`` with common defanging notations undone.

    Handles ``[.]``, ``(.)``, ``{.}``, ``[dot]``, ``(dot)``, ``{dot}``,
    ``[@]``, ``(@)``, ``{@}``, ``[at]``, ``(at)``, ``{at}``, ``[:]``,
    ``[://]`` and ``hxxp``/``hxxps`` in any case.

    Deliberately conservative. Spaced forms (``evil . com``, ``evil dot com``)
    are not undone, because they are indistinguishable from ordinary prose.
    Backslash-escaped dots are not undone either: ``C:\\Users\\.ssh`` is a real
    Windows path on the kind of host this tool examines, not a defanged domain.
    """
    if "[" in text or "(" in text or "{" in text:
        text = _DOT_RE.sub(".", text)
        text = _AT_RE.sub("@", text)
        if "[" in text:
            text = _SCHEME_SEP_RE.sub("://", text)
            text = _COLON_RE.sub(":", text)
    if "://" in text or ":\\" in text or ":/" in text:
        return _HXXP_RE.sub(_unmask_scheme, text)
    return text


# UTS #46 label separator dots: ASCII '.', IDEOGRAPHIC FULL STOP '。' (U+3002),
# FULLWIDTH FULL STOP '．' (U+FF0E), HALFWIDTH IDEOGRAPHIC FULL STOP '｡' (U+FF61).
_UTS46_DOT_CHARS = frozenset({".", "\u3002", "\uff0e", "\uff61"})
_UTS46_DOTS = {0x3002: ".", 0xFF0E: ".", 0xFF61: "."}
_DEFANG_UTS46_DOTS = {0x3002: "[.]", 0xFF0E: "[.]", 0xFF61: "[.]"}

# Writing a report's IOCs defanged (the reverse of refang). report-mcp defangs
# its reports with defang_iocs from here and picks which values are network
# IOCs with walk_iocs and select_network_ioc from here too.
_IPV4 = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
)
_HOST_NONEMPTY = r"(?:\[[^\]/\\\s?#@]++\]|[^/\\\s:?#@]++)"
_HOST_OPT = r"(?:\[[^\]/\\\s?#@]++\]|[^/\\\s:?#@]*+)"
_URL = re.compile(
    rf"(?i)(https?):([\\/]{{2}})((?:[^/\\\s?#@]*+@)*+{_HOST_NONEMPTY})(\S*+)"
)
# A URL, split as userinfo with its last @ (or none), host, rest, read after
# any more slashes/backslashes, as _AUTH reads them (WHATWG \ ends authority).
_AUTHORITY = re.compile(
    rf"(?i)https?:[\\/]{{2}}[\\/]*+((?:[^/\\\s?#@]*+@)*+)({_HOST_OPT})(\S*+)"
)
# Every scheme and its 2-char WHATWG slash/backslash pair (//, \\, /\, \/).
_SCHEME = re.compile(r"(?i)(https?):([\\/]{2})")
_AUTH = re.compile(rf"[\\/]*+(?:[^/\\\s?#@]*+@)*+{_HOST_OPT}")
_DOMAIN = re.compile(
    r"(?i)(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]"
)
_BAD_DOMAIN_CH = re.compile(r"[\s/\\:@]")
_BRACKETED_IPV6_PORT = re.compile(r"^\[([^\]]+)\](?::(\d{1,5}))?$")
_HEX_CONT = frozenset("0123456789abcdefABCDEF:")

_NETWORK_TYPES = ("domain", "ipv4", "ipv6", "url", "email", "hostname")
_NETWORK_CANONICAL = frozenset(
    {
        "domain-name",
        "ipv4-addr",
        "ipv6-addr",
        "url",
        "url:path",
        "email-addr",
        "hostname",
    }
)


def _hxxp(scheme: str) -> str:
    """http(s) -> hxxp(s), keeping its case."""
    return scheme[0] + ("XX" if scheme[1:3].isupper() else "xx") + scheme[3:]


def _defang_dots(s: str) -> str:
    out = s.replace(".", "[.]")
    return out if out.isascii() else out.translate(_DEFANG_UTS46_DOTS)


def _defang_authority(auth: str) -> str:
    if "[" in auth and "]" in auth:
        lb = auth.find("[")
        rb = auth.find("]", lb)
        if rb > lb:
            userinfo = _defang_dots(auth[:lb]).replace("@", "[@]")
            host_v6 = _defang_dots(auth[lb + 1 : rb]).replace(":", "[:]")
            tail = _defang_dots(auth[rb + 1 :])
            return f"{userinfo}[{host_v6}]{tail}"
    return _defang_dots(auth).replace("@", "[@]")


def _defanged(text: str) -> str:
    """One IOC occurrence written defanged: http(s) -> hxxp(s), keeping its
    case, every dot of the host and userinfo -> [.], authority @ -> [@], and
    IPv6 colons -> [:]; a URL's port and path are left as they are, except for
    URLs nested in them, defanged iteratively in linear time."""
    if not _URL.fullmatch(text):
        has_scheme = bool(_SCHEME.search(text))
        s = _defang_dots(text)
        if not has_scheme:
            if "@" in s:
                s = s.replace("@", "[@]")
            elif ":" in s and _parse_ipv6_literal(str(text)) is not None:
                s = s.replace(":", "[:]")
            return s
        if "@" in s:
            # Unreadable/whitespace URL with userinfo: defang @ only in authority
            heads = list(_SCHEME.finditer(text))
            ends = [h.start() for h in heads[1:]] + [len(text)]
            parts_u: list[str] = []
            at_u = 0
            for m, end in zip(heads, ends, strict=True):
                a = _AUTH.match(text, m.end(), end)
                assert a is not None
                parts_u += (
                    _defang_dots(text[at_u : m.start()]),
                    f"{_hxxp(m[1])}:{m[2]}{_defang_authority(a[0])}",
                )
                at_u = a.end()
            return "".join(parts_u) + _defang_dots(text[at_u:])
        return _SCHEME.sub(lambda m: f"{_hxxp(m[1])}:{m[2]}", s)

    heads = list(_SCHEME.finditer(text))  # the URL first, then each nested one
    ends = [h.start() for h in heads[1:]] + [len(text)]  # each before the next
    parts: list[str] = []
    at = 0
    for m, end in zip(heads, ends, strict=True):
        a = _AUTH.match(text, m.end(), end)
        assert a is not None
        parts += (
            text[at : m.start()],
            f"{_hxxp(m[1])}:{m[2]}{_defang_authority(a[0])}",
        )
        at = a.end()
    return "".join(parts) + text[at:]


# str.translate table that, followed by lower(), sends every two characters
# re.I treats as equal to one character, one for one, and maps UTS #46
# fullwidth/ideographic label-separator dots (U+3002, U+FF0E, U+FF61) to '.'
# in O(1) per character preserving 1-to-1 string length.
_FOLD_MADE_ON = (
    "Python 3.10.12, Unicode 13.0.0",
    "Python 3.11.16, Unicode 14.0.0",
    "Python 3.12.14, Unicode 15.0.0",
    "Python 3.13.15, Unicode 15.1.0",
)
_FOLD = {
    0x0130: "i",  # LATIN CAPITAL LETTER I WITH DOT ABOVE
    0x0131: "i",  # LATIN SMALL LETTER DOTLESS I
    0x017F: "s",  # LATIN SMALL LETTER LONG S
    0x0399: "\u0345",  # GREEK CAPITAL LETTER IOTA
    0x039C: "\u00b5",  # GREEK CAPITAL LETTER MU
    0x03A3: "\u03c2",  # GREEK CAPITAL LETTER SIGMA
    0x03B9: "\u0345",  # GREEK SMALL LETTER IOTA
    0x03BC: "\u00b5",  # GREEK SMALL LETTER MU
    0x03C3: "\u03c2",  # GREEK SMALL LETTER SIGMA
    0x03D0: "\u03b2",  # GREEK BETA SYMBOL
    0x03D1: "\u03b8",  # GREEK THETA SYMBOL
    0x03D5: "\u03c6",  # GREEK PHI SYMBOL
    0x03D6: "\u03c0",  # GREEK PI SYMBOL
    0x03F0: "\u03ba",  # GREEK KAPPA SYMBOL
    0x03F1: "\u03c1",  # GREEK RHO SYMBOL
    0x03F5: "\u03b5",  # GREEK LUNATE EPSILON SYMBOL
    0x1C80: "\u0432",  # CYRILLIC SMALL LETTER ROUNDED VE
    0x1C81: "\u0434",  # CYRILLIC SMALL LETTER LONG-LEGGED DE
    0x1C82: "\u043e",  # CYRILLIC SMALL LETTER NARROW O
    0x1C83: "\u0441",  # CYRILLIC SMALL LETTER WIDE ES
    0x1C84: "\u0442",  # CYRILLIC SMALL LETTER TALL TE
    0x1C85: "\u0442",  # CYRILLIC SMALL LETTER THREE-LEGGED TE
    0x1C86: "\u044a",  # CYRILLIC SMALL LETTER TALL HARD SIGN
    0x1C87: "\u0463",  # CYRILLIC SMALL LETTER TALL YAT
    0x1E9B: "\u1e61",  # LATIN SMALL LETTER LONG S WITH DOT ABOVE
    0x1FBE: "\u0345",  # GREEK PROSGEGRAMMENI
    0x1FD3: "\u0390",  # GREEK SMALL LETTER IOTA WITH DIALYTIKA AND OXIA
    0x1FE3: "\u03b0",  # GREEK SMALL LETTER UPSILON WITH DIALYTIKA AND OXIA
    0x3002: ".",  # IDEOGRAPHIC FULL STOP (UTS #46 label separator)
    0xA64A: "\u1c88",  # CYRILLIC CAPITAL LETTER MONOGRAPH UK
    0xA64B: "\u1c88",  # CYRILLIC SMALL LETTER MONOGRAPH UK
    0xFB06: "\ufb05",  # LATIN SMALL LIGATURE ST
    0xFF0E: ".",  # FULLWIDTH FULL STOP (UTS #46 label separator)
    0xFF61: ".",  # HALFWIDTH IDEOGRAPHIC FULL STOP (UTS #46 label separator)
}


def _folded(text: str) -> str:
    """`text` with each character folded alone, so a fold is as long as the
    text and a slice of it is the fold of that slice of the text."""
    return text.translate(_FOLD).lower()


# What makes an occurrence part of a longer name or address: a name character
# or dot (including UTS #46 dots) right before it, or a name character, or a
# dot and a label, right after.
_LONGER_BEFORE = re.compile(r"[\w.\u3002\uff0e\uff61-]", re.I)
_LONGER_AFTER = re.compile(r"[\w-]|[.\u3002\uff0e\uff61][\w-]", re.I)


def _period(key: str) -> int:
    """The least p with key[i] == key[i + p] wherever both are in key, from
    the prefix function: O(len(key))."""
    n = len(key)
    if n >= 8 and key.find(key[:4], 1) < 0:
        for k in (3, 2, 1):
            if key.endswith(key[:k]):
                return n - k
        return n
    border, k = [0] * n, 0
    for i in range(1, n):
        while k and key[i] != key[k]:
            k = border[k - 1]
        if key[i] == key[k]:
            k += 1
        border[i] = k
    return n - k


def _starts(folded: str, key: str, at: int) -> Iterator[int]:
    """Each start of `key` in `folded`, overlapping ones too, in order from
    `at`, the first. O(len(folded) + len(key)) total via Fine-Wilf period skip."""
    n = len(key)
    p = _period(key)
    tail, skip = key[n - p :], max(p, n - p) + 1
    while at >= 0:
        yield at
        at = at + p if folded.startswith(tail, at + n) else folded.find(key, at + skip)


def _idna_variants(domain: str) -> tuple[str, ...]:
    """Return Punycode A-label (`xn--...`) and Unicode U-label counterparts for
    `domain` when `domain` is an IDN (non-ASCII or `xn--` label), using stdlib
    `_idna` with zero regex compilation."""
    d = domain.translate(_UTS46_DOTS).rstrip(".")
    if not d or ("xn--" not in d.lower() and d.isascii()):
        return ()
    labels = d.split(".")
    if any(not lbl for lbl in labels):
        return ()
    try:
        ascii_labels = [_idna.ToASCII(lbl).decode("ascii").lower() for lbl in labels]
        ascii_form = ".".join(ascii_labels)
        if not any(lbl.startswith("xn--") for lbl in ascii_labels):
            return ()
        if not _DOMAIN.fullmatch(ascii_form):
            return ()
        uni_labels = [_idna.ToUnicode(lbl) for lbl in ascii_labels]
        uni_form = ".".join(uni_labels)
    except UnicodeError:
        return ()
    out: list[str] = []
    if ascii_form != domain:
        out.append(ascii_form)
    if uni_form != domain and uni_form not in out:
        out.append(uni_form)
    return tuple(out)


def _iter_defang_targets(iocs: list[str]) -> list[str]:
    """Yield IOCs in caller order, inserting IDN Punycode/Unicode counterparts
    immediately alongside any IDN domain/URL/email IOC when present while
    leaving pure-ASCII non-IDN lists untouched."""
    if not any(("xn--" in v.lower() or not v.isascii()) for v in iocs if v):
        return iocs
    out: list[str] = []
    seen: set[str] = set()
    for v in iocs:
        if v not in seen:
            seen.add(v)
            out.append(v)
        if not v or ("xn--" not in v.lower() and v.isascii()):
            continue
        if _SCHEME.match(v):
            m = _AUTHORITY.match(v)
            if m is not None and m.group(2):
                host = m.group(2)
                for partner in _idna_variants(host):
                    rebuilt = v[: m.start(2)] + partner + v[m.end(2) :]
                    if rebuilt not in seen:
                        seen.add(rebuilt)
                        out.append(rebuilt)
                    if partner not in seen:
                        seen.add(partner)
                        out.append(partner)
        elif "@" in v:
            local, _, dom = v.rpartition("@")
            for partner in _idna_variants(dom):
                addr_p = f"{local}@{partner}"
                if addr_p not in seen:
                    seen.add(addr_p)
                    out.append(addr_p)
        else:
            for partner in _idna_variants(v):
                if partner not in seen:
                    seen.add(partner)
                    out.append(partner)
    return out


def defang_iocs(text: str, iocs: list[str]) -> str:
    """`text` with every whole occurrence of each IOC defanged in linear O(N)
    time per IOC with zero runtime `re.compile()` calls."""
    targets = _iter_defang_targets(iocs)
    folded = _folded(text)
    for v in targets:
        key = _folded(v)
        at = folded.find(key) if v else -1
        if at < 0:
            continue
        has_scheme = bool(_SCHEME.match(v))
        is_bare_v6 = (
            (not has_scheme) and (":" in key) and (_parse_ipv6_literal(v) is not None)
        )
        if not ("." in key or is_bare_v6 or "@" in key or _SCHEME.search(key)):
            continue
        is_v4 = bool(_IPV4.fullmatch(v))
        name = not (has_scheme or is_v4 or is_bare_v6)
        n = len(key)
        spans: list[list[int]] = []
        for i in _starts(folded, key, at):
            if i and _LONGER_BEFORE.match(text, i - 1):
                continue
            if _LONGER_AFTER.match(text, i + n):
                continue
            if is_bare_v6:
                if i and text[i - 1] == ":":
                    continue
                if (
                    i + n + 1 < len(text)
                    and text[i + n] == ":"
                    and text[i + n + 1] in _HEX_CONT
                ):
                    continue
            if (
                name
                and i
                and text[i - 1] in "/\\"
                and (i < 2 or text[i - 2] not in "/\\:")
            ):
                continue  # a path component, not a host

            start_i = i
            end_i = i + n
            # Trailing-dot FQDN after https?:// (e.g. https://evil.com./x for evil.com):
            # include the scheme prefix so https:// becomes hxxps://.
            if (
                name
                and end_i < len(text)
                and text[end_i] in _UTS46_DOT_CHARS
                and i > 0
                and text[i - 1] in "/\\"
            ):
                slash_start = i
                while slash_start > 0 and text[slash_start - 1] in "/\\":
                    slash_start -= 1
                for scheme_prefix in ("https:", "http:"):
                    plen = len(scheme_prefix)
                    if (
                        slash_start >= plen
                        and folded[slash_start - plen : slash_start] == scheme_prefix
                        and (
                            slash_start == plen
                            or not _LONGER_BEFORE.match(text, slash_start - plen - 1)
                        )
                    ):
                        start_i = slash_start - plen
                        break

            if spans and start_i < spans[-1][1]:
                spans[-1][0] = min(spans[-1][0], start_i)
                spans[-1][1] = max(spans[-1][1], end_i)
            else:
                spans.append([start_i, end_i])
        if spans:
            parts: list[str] = []
            fparts: list[str] = []
            done = 0
            for start, end in spans:
                new = _defanged(text[start:end])
                parts += [text[done:start], new]
                fparts += [folded[done:start], _folded(new)]
                done = end
            text = "".join(parts) + text[done:]
            folded = "".join(fparts) + folded[done:]
    return text


def live(value: object) -> str:
    """`value` as a report defangs it: stripped, refanged, unbracketed."""
    return ioc_types.unbracket(refang(ioc_types.refang(str(value).strip())))


def _parse_ipv6_literal(text: str) -> str | None:
    """Return the bare IPv6 literal if `text` is a valid IPv6 address, CIDR, or
    bracketed `[IPv6]` / `[IPv6]:port`, else None."""
    candidate = text
    m = _BRACKETED_IPV6_PORT.fullmatch(candidate)
    if m is not None:
        candidate = m.group(1)
    elif "/" in candidate:
        base, _, prefix = candidate.partition("/")
        if prefix.isdigit() and 0 <= int(prefix) <= 128:
            candidate = base
        else:
            return None
    if ":" not in candidate:
        return None
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return None
    return candidate


def _is_valid_domain(candidate: str) -> bool:
    """Return True if `candidate` is a syntactically valid ASCII/underscore or
    IDN Unicode domain name (after UTS #46 dot normalization)."""
    if not candidate or len(candidate) > 255 or _BAD_DOMAIN_CH.search(candidate):
        return False
    norm = candidate.translate(_UTS46_DOTS)
    if "." not in norm:
        return False
    if norm.isascii():
        return bool(_DOMAIN.fullmatch(norm))
    labels = norm.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        return False
    try:
        ascii_labels = [_idna.ToASCII(lbl).decode("ascii") for lbl in labels]
    except UnicodeError:
        return False
    return bool(_DOMAIN.fullmatch(".".join(ascii_labels)))


def network_ioc(value: object, typed: bool) -> str | None:
    """`value` live, if it is a URL (`http(s)://...`), an IPv4 or IPv6 address
    (including IPv4-mapped IPv6 and CIDR bases), or (`typed=True`) a domain,
    hostname (including `_` labels and IDN Unicode/UTS #46 forms), or email
    address; else None."""
    v = live(value)
    if not v:
        return None
    if _SCHEME.match(v):
        return v
    v_dots = v.translate(_UTS46_DOTS)
    base, sep, prefix = v_dots.partition("/")
    if sep and prefix.isdigit() and len(prefix) <= 2 and _IPV4.fullmatch(base):
        return base
    if _IPV4.fullmatch(v_dots):
        return v_dots
    v6 = _parse_ipv6_literal(v_dots)
    if v6 is not None:
        return v6
    if not typed:
        return None
    if "@" in v_dots:
        local, _, dom = v_dots.rpartition("@")
        dom_clean = dom[:-1] if dom.endswith(".") else dom
        if (
            local
            and not any(ch.isspace() or ch in "/\\" for ch in local)
            and _is_valid_domain(dom_clean)
        ):
            return f"{local}@{dom_clean}"
        return None
    if v_dots.endswith(".") and _is_valid_domain(v_dots[:-1]):
        return (
            v_dots[:-1]
            if not v.isascii() and v != v_dots
            else v[:-1].translate(_UTS46_DOTS)
        )
    if _is_valid_domain(v_dots):
        return v_dots
    return None


def url_host(value: str) -> str | None:
    """The host a live URL names (after the authority's last `@`, without `:port`
    or `[...]` brackets, stopping at WHATWG `/` or `\\`), if it is a valid
    domain, IPv4, or IPv6 address; else None."""
    if not _SCHEME.match(value):
        return None
    m = _AUTHORITY.match(value)
    if m is None:
        return None
    host = m.group(2)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return network_ioc(host, True)


def expand_report_iocs(kept: Iterable[str]) -> list[str]:
    """Expand a report's selected network IOCs with extracted URL hosts,
    `email-addr` domains, Punycode A-label <-> Unicode U-label IDN pairs, and
    canonical/embedded IPv4-mapped IPv6 forms, sorted longest-first."""
    expanded: set[str] = set()
    for raw in kept:
        if not raw:
            continue
        expanded.add(raw)
        h = url_host(raw)
        if h is not None:
            expanded.add(h)
        elif "@" in raw and not _SCHEME.match(raw):
            _, _, dom = raw.rpartition("@")
            dom_clean = dom.translate(_UTS46_DOTS).rstrip(".")
            if _is_valid_domain(dom_clean):
                expanded.add(dom_clean)

    snapshot = list(expanded)
    for item in snapshot:
        if _SCHEME.match(item):
            m = _AUTHORITY.match(item)
            if m is not None and m.group(2):
                for partner in _idna_variants(m.group(2)):
                    expanded.add(partner)
                    expanded.add(item[: m.start(2)] + partner + item[m.end(2) :])
            continue
        if "@" in item:
            local, _, dom = item.rpartition("@")
            for partner in _idna_variants(dom):
                expanded.add(partner)
                expanded.add(f"{local}@{partner}")
            continue
        v6 = _parse_ipv6_literal(item)
        if v6 is not None:
            addr = ipaddress.IPv6Address(v6)
            expanded.add(str(addr))
            expanded.add(addr.exploded)
            if addr.ipv4_mapped is not None:
                expanded.add(str(addr.ipv4_mapped))
            continue
        for partner in _idna_variants(item):
            expanded.add(partner)

    return sorted(expanded, key=lambda s: (-len(s), s))


def _network_type(t: object) -> bool:
    """A type is a network type when its canonical table id is a defangable
    network indicator (`domain-name`, `ipv4-addr`, `ipv6-addr`, `url`,
    `url:path`, `email-addr`, `hostname`), or when a free-text type holds one of
    `_NETWORK_TYPES`. Never raises."""
    canon = ioc_types.canonical(t)
    if canon is not None and canon != "unknown":
        return canon in _NETWORK_CANONICAL
    key = str(t).lower()
    return any(w in key for w in _NETWORK_TYPES)


def _absent(t: object) -> bool:
    return t is None or (isinstance(t, str) and t == "")


def _verdict(types: Iterable[Any]) -> bool | None:
    """Whether a value is a network IOC, from its enclosing types, nearest
    first."""
    seen = False
    for t in types:
        if _absent(t):
            continue
        seen = seen or _network_type(t)
        if ioc_types.canonical(t) not in (None, "unknown"):
            return seen
    return True if seen else None


def _key(d: dict[Any, Any], name: str) -> Any:
    """The key of `d` that is `name` in any letter case: `name` itself first."""
    if name in d:
        return name
    return next((k for k in d if isinstance(k, str) and k.lower() == name), None)


def _walk(
    node: Any, depth: int, types: list[Any], own: Any, out: list[tuple[Any, ...]]
) -> None:
    if node is None or depth > IOC_DEPTH:  # past it ioc_text shows "..."
        return
    if isinstance(node, dict):
        vk, tk = _key(node, "value"), _key(node, "type")
        t = node[tk] if tk is not None else None
        if vk is not None:  # shown as its value and type only
            _walk(node[vk], depth + 1, [t, *types], t, out)
            return
        for k, v in node.items():  # each key encloses its own subtree
            if k != tk:
                _walk(v, depth + 1, [k, t, *types], None, out)
        return
    if isinstance(node, list):
        for item in node:
            _walk(item, depth + 1, types, own, out)
        return
    nearest = next((t for t in types if not _absent(t)), None)
    out.append((node, _verdict(types), nearest, own))


def _walked(field: Any) -> list[tuple[Any, ...]]:
    out: list[tuple[Any, ...]] = []
    _walk(field, 0, [], None, out)
    return out


def walk_iocs(field: Any) -> list[tuple[Any, ...]]:
    """Each value in an `iocs` field (or a list of IOC records), with whether
    it is a network IOC (True, False, or None when no type says) and its
    nearest type, for select_network_ioc."""
    return [(v, verdict, nearest) for v, verdict, nearest, _ in _walked(field)]


def walk_records(records: list[Any]) -> list[tuple[Any, ...]]:
    """walk_iocs over IOC records: each record's `value` (any case) typed by
    its `type`, a list-valued one walked as a finding's is."""
    out: list[tuple[Any, ...]] = []
    for r in records:
        if isinstance(r, dict) and _key(r, "value") is not None:
            _walk(r, -1, [], None, out)  # the record one above, its value at 0
    return [(v, verdict, nearest) for v, verdict, nearest, _ in out]


_PORT = re.compile(r"[^:\[\]]+:\d{1,5}")  # a non-IPv6 value ending in one :port


def select_network_ioc(
    value: Any, type: Any = None, *, network: Any = ...
) -> str | None:
    """The string a report defangs for `value`, or None."""
    if network is ...:
        network = _verdict([type])
    v = live(value)
    if _PORT.fullmatch(v) and ioc_types.is_ipv4(v):
        if _absent(type) or ioc_types.canonical(type) == "ipv4-addr":
            return v.rpartition(":")[0]
        return None
    m_v6 = _BRACKETED_IPV6_PORT.fullmatch(v)
    if m_v6 is not None and m_v6.group(2) is not None:
        v6 = _parse_ipv6_literal(m_v6.group(1))
        if v6 is not None:
            if _absent(type) or ioc_types.canonical(type) in ("ipv6-addr", "ipv4-addr"):
                return v6
            return None
    return network_ioc(value, network is True)


def structured_iocs(findings: list[Any]) -> list[tuple[Any, bool, Any]]:
    """Each value in the findings' `iocs` fields, with whether the walk says
    its IOC type is a network type, and its own `{"value", "type"}` type."""
    out: list[tuple[Any, bool, Any]] = []
    for f in findings:
        field = f.get("iocs") if isinstance(f, dict) else None
        out += [(v, verdict is True, own) for v, verdict, _, own in _walked(field)]
    return out
