"""Optional GeoIP lookup via ip-api.com (free, no key, rate-limited)."""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

from parser.log_parser import sanitize_text

LOGGER = logging.getLogger("AttackWatch.GeoIP")

_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_cache: dict[str, dict[str, str]] = {}
_last_call = 0.0
_MIN_INTERVAL_SECONDS = 1.5


def clear_cache() -> None:
    """Clear the in-memory GeoIP lookup cache."""
    _cache.clear()


def lookup(ip: str) -> dict[str, str] | None:
    """Return {country, city, isp, org} or None. Rejects invalid IPs and skips non-global ranges."""
    global _last_call
    if not ip or not isinstance(ip, str):
        return None
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
    except ValueError:
        LOGGER.warning("GeoIP skipped invalid IP address: %r", sanitize_text(ip, max_length=64))
        return None

    canonical = str(ip_obj)
    if any(ip_obj in net for net in _DOC_NETWORKS):
        return {"country": "Documentation", "city": "-", "isp": "RFC 5737", "org": "-"}
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return {"country": "Private", "city": "-", "isp": "LAN", "org": "-"}
    if not ip_obj.is_global:
        return {"country": "Reserved", "city": "-", "isp": "Non-Global", "org": "-"}

    if canonical in _cache:
        return _cache[canonical]

    # Be polite: max ~1 req / 1.5s
    now = time.monotonic()
    elapsed = now - _last_call
    if _last_call > 0.0 and elapsed < _MIN_INTERVAL_SECONDS:
        time.sleep(_MIN_INTERVAL_SECONDS - elapsed)

    encoded_ip = urllib.parse.quote(canonical, safe="")
    url = f"http://ip-api.com/json/{encoded_ip}?fields=status,country,city,isp,org,query"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AttackWatch/0.4"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        _last_call = time.monotonic()
        if isinstance(data, dict) and data.get("status") == "success":
            result = {
                "country": sanitize_text(data.get("country", "?"), max_length=128) or "?",
                "city": sanitize_text(data.get("city", "?"), max_length=128) or "?",
                "isp": sanitize_text(data.get("isp", "?"), max_length=128) or "?",
                "org": sanitize_text(data.get("org", "?"), max_length=128) or "?",
            }
            _cache[canonical] = result
            return result
    except (urllib.error.URLError, OSError, ValueError) as exc:
        _last_call = time.monotonic()
        LOGGER.warning("GeoIP lookup failed for %s: %s", canonical, exc)
    return None

