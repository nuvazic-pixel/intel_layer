"""
GeoIP Enrichment Adapter
Strategy: MaxMind GeoLite2 (local .mmdb) primary, ip-api.com fallback.
Fail-soft on all errors — returns empty dict, never breaks pipeline.
"""

import os
import json
import time
import ipaddress
import urllib.request
from typing import Dict, Optional

# ── MaxMind GeoLite2 (local db) ──────────────────────────────────────────────
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "data/GeoLite2-City.mmdb")
_mm_reader = None


def _get_maxmind_reader():
    global _mm_reader
    if _mm_reader is not None:
        return _mm_reader
    if not os.path.exists(GEOIP_DB_PATH):
        return None
    try:
        import geoip2.database  # pip install geoip2
        _mm_reader = geoip2.database.Reader(GEOIP_DB_PATH)
        print(f"[geoip] MaxMind DB loaded from {GEOIP_DB_PATH}")
        return _mm_reader
    except Exception as e:
        print(f"[geoip] MaxMind load error (ignored): {e}")
        return None


def _lookup_maxmind(ip: str) -> Optional[Dict]:
    reader = _get_maxmind_reader()
    if not reader:
        return None
    try:
        resp = reader.city(ip)
        return {
            "source": "maxmind",
            "country_code": resp.country.iso_code or "",
            "country_name": resp.country.name or "",
            "city": resp.city.name or "",
            "latitude": resp.location.latitude,
            "longitude": resp.location.longitude,
            "asn": None,     # requires separate GeoLite2-ASN db
            "org": "",
            "is_eu": resp.country.is_in_european_union,
        }
    except Exception as e:
        print(f"[geoip] MaxMind lookup error for {ip} (ignored): {e}")
        return None


# ── ip-api.com fallback (no key, rate-limited 45 req/min) ────────────────────
IPAPI_TIMEOUT = float(os.getenv("IPAPI_TIMEOUT", "3"))


def _lookup_ipapi(ip: str) -> Optional[Dict]:
    url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as,hosting,proxy,mobile"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sentinel/1.0"})
        with urllib.request.urlopen(req, timeout=IPAPI_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8"))
        if data.get("status") != "success":
            return None
        return {
            "source": "ip-api",
            "country_code": data.get("countryCode", ""),
            "country_name": data.get("country", ""),
            "city": data.get("city", ""),
            "latitude": data.get("lat"),
            "longitude": data.get("lon"),
            "asn": data.get("as", ""),
            "org": data.get("org", "") or data.get("isp", ""),
            "is_eu": False,   # not provided by ip-api free tier
            "is_hosting": bool(data.get("hosting")),
            "is_proxy": bool(data.get("proxy")),
            "is_mobile": bool(data.get("mobile")),
        }
    except Exception as e:
        print(f"[geoip] ip-api lookup error for {ip} (ignored): {e}")
        return None


# ── Public interface ──────────────────────────────────────────────────────────
def _is_routable(ip: str) -> bool:
    """Skip private/loopback/reserved IPs — no GeoIP data exists for them."""
    try:
        obj = ipaddress.ip_address(ip)
        return obj.is_global
    except Exception:
        return False


def enrich_ip(ip: str) -> Dict:
    """
    Returns GeoIP context dict. Always returns dict (empty on failure/private IP).
    Fields: source, country_code, country_name, city, latitude, longitude,
            asn, org, is_eu, is_hosting, is_proxy, is_mobile
    """
    if not ip or not _is_routable(ip):
        return {"source": "skipped", "reason": "private_or_invalid"}

    # Try MaxMind first
    result = _lookup_maxmind(ip)
    if result:
        return result

    # Fallback to ip-api.com
    result = _lookup_ipapi(ip)
    if result:
        return result

    return {"source": "unavailable"}
