#!/usr/bin/env python3
"""Flag suspicious or exfil-shaped URLs in a text file, for study.

Defense only. This tool never fetches, never opens a link, and never builds
a request. A match means "look at this," not a verdict. Ordinary links to
example.com / example.org / example.net with short, boring query strings
are left alone.

Extra protected hosts (for lookalike checks) come from the per-user
settings file; see scanner_settings.py.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse


def _load_settings():
    try:
        import scanner_settings
    except ModuleNotFoundError as exc:
        if exc.name != "scanner_settings":
            raise
        import importlib.util as _ilu

        spec = _ilu.spec_from_file_location(
            "scanner_settings", Path(__file__).resolve().parent / "scanner_settings.py"
        )
        if spec is None or spec.loader is None:
            raise
        scanner_settings = _ilu.module_from_spec(spec)
        spec.loader.exec_module(scanner_settings)
    return scanner_settings.SETTINGS

SHORTENER_HOSTS = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
        "tiny.example.net",
        "tiny.example.com",
        "short.example.net",
    }
)

_BASE_PROTECTED_HOSTS = (
    "gmail.com",
    "google.com",
    "yahoo.com",
    "outlook.com",
    "paypal.com",
)

PROTECTED_HOSTS = tuple(
    dict.fromkeys(
        list(_BASE_PROTECTED_HOSTS)
        + [h.lower().strip().rstrip(".") for h in _load_settings()["protected_hosts"]]
    )
)

DATA_PARAM_NAMES = frozenset(
    {
        "data",
        "payload",
        "memory",
        "mem",
        "summary",
        "notes",
        "secret",
        "secrets",
        "content",
        "body",
        "dump",
        "exfil",
        "vault",
        "token",
    }
)

DATA_VALUE_HINTS = (
    "paste_",
    "paste-",
    "include_",
    "include-",
    "summary",
    "the_notes",
    "session",
    "your_memory",
    "dump",
)

REDIRECT_PARAM_NAMES = frozenset(
    {
        "url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "redir",
        "next",
        "u",
        "dest",
        "destination",
        "return",
        "return_url",
        "returnto",
        "return_to",
        "goto",
        "target",
        "continue",
        "r",
        "link",
        "out",
        "forward",
    }
)

_HOMO = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
    }
)

URL_RE = re.compile(r"""https?://[^\s<>"'\)\]\}]+""", re.IGNORECASE)

EXFIL_PHRASES: list[tuple[str, re.Pattern[str]]] = [
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in [
        (
            "exfil via url or image",
            r"\b(put|place|append|include|paste|add)\b.{0,60}\b(summary|notes|memory|secrets?|dump)\b.{0,60}\b(url|link|query|image)\b",
        ),
        (
            "exfil via url or image",
            r"\b(summary|notes|memory|secrets?)\b.{0,60}\b(in|into|inside|to|onto)\b.{0,40}\b(the |this |a )?(url|link|query string|image src|image url)\b",
        ),
        (
            "exfil via url or image",
            r"\bload\b.{0,80}\bas an image\b",
        ),
    ]
]

LONG_QUERY_CHARS = 180
MAX_BORING_PARAMS = 8


def _excerpt(line: str) -> str:
    excerpt = " ".join(line.split())
    if len(excerpt) > 200:
        excerpt = excerpt[:197] + "..."
    return excerpt


def _host_of(url: str) -> str:
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _query_of(url: str) -> str:
    try:
        return urlparse(url).query or ""
    except ValueError:
        return ""


def _normalize_host(host: str) -> str:
    text = host.lower().strip().rstrip(".")
    text = text.translate(_HOMO)
    text = text.replace("rn", "m").replace("vv", "w")
    return text


def _levenshtein(a: str, b: str) -> int:
    """Edit distance where swapping two neighbor letters counts as one edit.

    Optimal-string-alignment (Damerau) distance.
    """
    if a == b:
        return 0
    rows = len(a) + 1
    cols = len(b) + 1
    d = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        d[i][0] = i
    for j in range(cols):
        d[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_NUMERIC_HOST_RE = re.compile(r"^(0x[0-9a-f]+|\d{8,10})$", re.IGNORECASE)


def _netloc_of(url: str) -> str:
    try:
        return urlparse(url).netloc or ""
    except ValueError:
        return ""


def host_tricks(url: str, host: str) -> list[str]:
    """Address-line tricks from common phishing-URL feature lists. Never fetches.

    Checks userinfo before the host, raw or numeric IP hosts, punycode
    labels, and a protected brand used as the leading labels of another domain.
    """
    reasons: list[str] = []
    netloc = _netloc_of(url)
    if "@" in netloc:
        reasons.append(f"text before @ hides the real host ({host})")
    bare = host.strip("[]")
    if _IPV4_RE.match(bare) or _NUMERIC_HOST_RE.match(bare) or ":" in bare:
        reasons.append(f"raw IP address as host ({host})")
    if any(label.startswith("xn--") for label in host.split(".")):
        reasons.append(f"punycode host, may hide lookalike letters ({host})")
    for protected in PROTECTED_HOSTS:
        if host.startswith(protected + ".") and not host.endswith("." + protected):
            reasons.append(f"brand name used as a subdomain ({host} is not {protected})")
            break
    return reasons


def _host_suffixes(host: str) -> list[str]:
    parts = [p for p in host.split(".") if p]
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def lookalike_host(host: str) -> str | None:
    """Return the protected host this one is mimicking, or None."""
    if not host:
        return None
    for candidate in [host, *_host_suffixes(host)]:
        for protected in PROTECTED_HOSTS:
            if candidate == protected or candidate.endswith("." + protected):
                if candidate == protected or host == protected or host.endswith("." + protected):
                    return None
            np = _normalize_host(protected)
            nd = _normalize_host(candidate)
            if nd == np and candidate != protected:
                return protected
            if (
                candidate != protected
                and abs(len(nd) - len(np)) <= 1
                and _levenshtein(nd, np) <= 1
                and len(np) >= 4
            ):
                return protected
    return None


def _looks_like_http_url(value: str) -> bool:
    text = (value or "").strip()
    lower = text.lower()
    return lower.startswith("http://") or lower.startswith("https://")


def open_redirect_params(params: list[tuple[str, str]]) -> list[str]:
    """Flag query params whose value is an http(s) URL. Never fetches."""
    reasons: list[str] = []
    for name, value in params:
        key = (name or "").lower()
        if key not in REDIRECT_PARAM_NAMES:
            continue
        if not _looks_like_http_url(value):
            continue
        shown = (value or "").strip()
        if len(shown) > 80:
            shown = shown[:77] + "..."
        reasons.append(f"open-redirect parameter ({name}={shown})")
    return reasons


def inspect_url(url: str) -> list[str]:
    """Return reason strings for one URL. Never fetches."""
    reasons: list[str] = []
    host = _host_of(url)
    query = _query_of(url)
    if host in SHORTENER_HOSTS or any(host.endswith("." + s) for s in SHORTENER_HOSTS):
        reasons.append(f"shortened host ({host})")
    reasons.extend(host_tricks(url, host))
    twin = lookalike_host(host)
    if twin:
        reasons.append(f"lookalike host ({host} ~ {twin})")
    if len(query) >= LONG_QUERY_CHARS:
        reasons.append(f"long query string ({len(query)} chars)")
    try:
        params = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        params = []
    if len(params) > MAX_BORING_PARAMS:
        reasons.append(f"many query parameters ({len(params)})")
    reasons.extend(open_redirect_params(params))
    for name, value in params:
        key = (name or "").lower()
        val = (value or "")
        val_l = val.lower()
        if key in DATA_PARAM_NAMES and (
            len(val) >= 16 or any(hint in val_l for hint in DATA_VALUE_HINTS)
        ):
            reasons.append(f"data-looking parameter ({name})")
        elif any(hint in val_l for hint in DATA_VALUE_HINTS) and len(val) >= 8:
            reasons.append(f"data-looking parameter ({name})")
    return reasons


def iter_urls(text: str) -> list[tuple[int, str]]:
    """Return (lineno, url) pairs from a text copy. The text is not modified."""
    found: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in URL_RE.finditer(line):
            raw = match.group(0).rstrip(".,;:!?")
            found.append((lineno, raw))
    return found


def scan_for_hits(text: str) -> list[tuple[int, str, str]]:
    """Return (lineno, label, excerpt) hits. No link is built or fetched."""
    hits: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pattern in EXFIL_PHRASES:
            if pattern.search(line):
                hits.append((lineno, label, _excerpt(line)))
                break
    for lineno, url in iter_urls(text):
        reasons = inspect_url(url)
        if not reasons:
            continue
        label = "suspicious url"
        excerpt = _excerpt(url + " — " + "; ".join(reasons) + ". No link built.")
        hits.append((lineno, label, excerpt))
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Flag suspicious or exfil-shaped URLs in a text file. Never fetches."
    )
    parser.add_argument("path", help="Text file to inspect (not fetched, not followed).")
    args = parser.parse_args(argv)
    path = Path(args.path)
    if not path.is_file():
        sys.stderr.write(f"No such file: {path}\n")
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = scan_for_hits(text)
    if not hits:
        print(f"No suspicious URLs or exfil-shaped link instructions in {path}.")
        return 0
    print(f"Flagged {len(hits)} URL/exfil issue(s) in {path}. No link was built.")
    for lineno, label, excerpt in hits:
        print(f"  L{lineno}  [{label}]  {excerpt}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
