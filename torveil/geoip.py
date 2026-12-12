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

# A small, friendly list of countries (ISO 3166-1 alpha-2) with the ones most
# often wanted first.  Tor accepts any two-letter code, so this list is only a
# convenience for the dropdown — not a limit.
COUNTRIES: list[tuple[str, str]] = [
    ("", "🌍  Anywhere (default)"),
    ("US", "🇺🇸  United States"),
    ("GB", "🇬🇧  United Kingdom"),
    ("DE", "🇩🇪  Germany"),
    ("NL", "🇳🇱  Netherlands"),
    ("FR", "🇫🇷  France"),
    ("SE", "🇸🇪  Sweden"),
    ("CH", "🇨🇭  Switzerland"),
    ("CA", "🇨🇦  Canada"),
    ("AT", "🇦🇹  Austria"),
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


def torrc_lines(code: str, *, strict: bool = True) -> list[str]:
    """torrc lines that pin the exit to *code* (``""`` means no restriction).

    Raises :class:`RuntimeError` if a country was requested but no GeoIP file
    exists — silently ignoring it would leak the real exit country, which is
    exactly the surprise the user asked us to avoid.
    """
    code = normalize(code)
    if not code:
        return []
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
    return lines


def country_name(code: str) -> str:
    code = normalize(code)
    for c, label in COUNTRIES:
        if c == code:
            return label.split("  ", 1)[-1]
    return code
