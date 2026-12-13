"""Exit-country selection for Tor.

Tor can restrict its exit relays to one or more countries with
``ExitNodes {cc}`` + ``StrictNodes 1``, but only if it has a **GeoIP database**
to translate the country code into relay identities.  Tor's Expert Bundle does
not ship one, so we locate a ``geoip`` file that already exists on the machine
(the Tor Browser bundle has exactly the file Tor itself uses) and point
``GeoIPFile`` at it.

Everything here is local: no download, no network, no root.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

# Where a `geoip` file is likely to live, most-specific first.
_GEOIP_CANDIDATES = (
    # Our own data dir (if the user or a future installer put one there).
    Path("~/.local/share/torveil/geoip").expanduser(),
    # The distro `tor-geoipdb` package.
    Path("/usr/share/tor/geoip"),
    Path("/usr/share/tor/geoipdb/geoip"),
    # Tor Browser bundles under the user's home.
    Path("~/Public/apps/tor-browser/Browser/TorBrowser/Tor/geoip").expanduser(),
    Path("~/.local/share/torbrowser/tbb/x86_64/tor-browser/Browser/"
         "TorBrowser/Tor/geoip").expanduser(),
    # A system-wide Tor Browser.
    Path("/opt/tor-browser/Browser/TorBrowser/Tor/geoip"),
    Path("/usr/lib/tor-browser/Browser/TorBrowser/Tor/geoip"),
)

# --- Notorious exit ranges -------------------------------------------------
#
# Some Tor exit *operators* are so widely abused that every WAF, Cloudflare,
# and Google bot-detector has their netblocks pre-flagged — you get the "are
# you human" / 429 wall on almost every site.  Excluding these gives a much
# "cleaner" IP for the same anonymity.  These are IP ranges (Tor accepts CIDR
# in ExcludeExitNodes; it does NOT accept AS numbers).
#
#   185.220.100.0/22  AS60729 "Stiftung Erneuerbare Freiheit" (DFRI) — the
#                     single most-blocked exit operator on the internet; runs
#                     ~67% of all German exits and names them "tor-exit-*".
#   171.25.193.0/24   AS198093 — another long-standing, heavily flagged range.
#   23.129.64.0/24    AS396507 — datacenter exits, frequently blocked.
#   192.42.116.0/24   AS215125 — the "Tor Project" datacenter exits; good for
#                     reachability but trivially fingerprinted as Tor.
#
# Keeping this list short is deliberate: every range we drop shrinks the exit
# pool, and a smaller pool means slower, less reliable circuits.
BAD_EXIT_RANGES: tuple[str, ...] = (
    "185.220.100.0/22",
    "171.25.193.0/24",
    "23.129.64.0/24",
    "192.42.116.0/24",
)

# A small, friendly list of countries (ISO 3166-1 alpha-2) with the ones most
# often wanted first.  Tor accepts any two-letter code, so this list is only a
# convenience for the dropdown — not a limit.
COUNTRIES: list[tuple[str, str]] = [
    ("", "🌍  Anywhere (default)"),
    ("FR", "🇫🇷  France  (most diverse) "),
    ("US", "🇺🇸  United States"),
    ("GB", "🇬🇧  United Kingdom"),
    ("NL", "🇳🇱  Netherlands"),
    ("CH", "🇨🇭  Switzerland"),
    ("DE", "🇩🇪  Germany  (mostly flagged) "),
    ("SE", "🇸🇪  Sweden"),
    ("FI", "🇫🇮  Finland"),
    ("NO", "🇳🇴  Norway"),
    ("TR", "🇹🇷  Türkiye"),
    ("RU", "🇷🇺  Russia"),
    ("UA", "🇺🇦  Ukraine"),
    ("ES", "🇪🇸  Spain"),
    ("IT", "🇮🇹  Italy"),
    ("PL", "🇵🇱  Poland"),
    ("RO", "🇷🇴  Romania"),
    ("CZ", "🇨🇿  Czechia"),
    ("SG", "🇸🇬  Singapore"),
    ("JP", "🇯🇵  Japan"),
    ("IN", "🇮🇳  India"),
    ("AU", "🇦🇺  Australia"),
    ("BR", "🇧🇷  Brazil"),
]

# Countries whose exit pool is dominated (≳60%) by a single, heavily
# anti-bot-flagged operator, so pinning them yields more CAPTCHAs.
FLAGGED_COUNTRIES: frozenset[str] = frozenset({"DE", "SE", "AT", "NL", "NO"})

VALID_CODES = {code for code, _ in COUNTRIES if code}


def find_geoip() -> Optional[str]:
    """Path to a usable ``geoip`` database, or ``None``."""
    for cand in _GEOIP_CANDIDATES:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


def normalize(code: str) -> str:
    """Return a clean upper-case two-letter code, or ``""`` for anywhere."""
    code = (code or "").strip().upper()
    if len(code) == 2 and code.isalpha() and code.isascii():
        return code
    return ""


def exclude_lines(exclude: "list[str] | tuple[str, ...] | None" = None) -> list[str]:
    """``ExcludeExitNodes`` line for the notorious operators (see
    :data:`BAD_EXIT_RANGES`).  Passing an empty list disables the filter."""
    ranges = list(BAD_EXIT_RANGES if exclude is None else exclude)
    ranges = [r.strip() for r in ranges if r and r.strip()]
    if not ranges:
        return []
    return ["# Skip exit operators that anti-bot systems have pre-flagged.",
            "ExcludeExitNodes " + ",".join(ranges)]


def torrc_lines(code: str, *, strict: bool = True,
                exclude: "list[str] | tuple[str, ...] | None" = None) -> list[str]:
    """torrc lines that pin the exit to *code* (``""`` means no restriction).

    Always appends the ``ExcludeExitNodes`` line for the notorious operators
    (unless *exclude* is an empty list), so the exit IP is as "clean" as Tor
    can give — even when no country is pinned.

    Raises :class:`RuntimeError` if a country was requested but no GeoIP file
    exists — silently ignoring it would leak the real exit country, which is
    exactly the surprise the user asked us to avoid.
    """
    code = normalize(code)
    exclude_block = exclude_lines(exclude)
    if not code:
        return exclude_block
    geoip = find_geoip()
    if not geoip:
        raise RuntimeError(
            "no GeoIP database found — exit-country selection needs one "
            "(install the `tor-geoipdb` package or keep a Tor Browser bundle)")
    lines = [
        f"GeoIPFile {geoip}",
        f"ExitNodes {{{code}}}",
    ]
    if strict:
        # Never silently fall back to another country.
        lines.append("StrictNodes 1")
    lines += exclude_block
    return lines


def country_name(code: str) -> str:
    code = normalize(code)
    for c, label in COUNTRIES:
        if c == code:
            return label.split("  ", 1)[-1]
    return code
