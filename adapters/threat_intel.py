"""
Threat Intelligence Adapter
Sources: AbuseIPDB, OTX AlienVault, VirusTotal
All lookups are fail-soft — pipeline never breaks on API errors.
Rate limiting and caching handled by intel_cache.py layer above.
"""

import os
import json
import urllib.request
from typing import Dict, List, Optional

# ── AbuseIPDB ─────────────────────────────────────────────────────────────────
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
ABUSEIPDB_TIMEOUT = float(os.getenv("ABUSEIPDB_TIMEOUT", "4"))
ABUSEIPDB_MAX_AGE_DAYS = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "30"))


def _lookup_abuseipdb(ip: str) -> Optional[Dict]:
    if not ABUSEIPDB_KEY:
        return None
    url = (
        f"https://api.abuseipdb.com/api/v2/check"
        f"?ipAddress={ip}&maxAgeInDays={ABUSEIPDB_MAX_AGE_DAYS}&verbose"
    )
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=ABUSEIPDB_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8"))
        d = data.get("data", {})
        return {
            "source": "abuseipdb",
            "confidence": d.get("abuseConfidenceScore", 0),   # 0-100
            "total_reports": d.get("totalReports", 0),
            "last_reported": d.get("lastReportedAt", ""),
            "categories": d.get("reports", []),               # list of report categories
            "is_tor": bool(d.get("isTor")),
            "isp": d.get("isp", ""),
            "usage_type": d.get("usageType", ""),
        }
    except Exception as e:
        print(f"[threat] AbuseIPDB error for {ip} (ignored): {e}")
        return None


# ── OTX AlienVault ────────────────────────────────────────────────────────────
OTX_KEY = os.getenv("OTX_API_KEY", "").strip()
OTX_TIMEOUT = float(os.getenv("OTX_TIMEOUT", "5"))


def _lookup_otx(ip: str) -> Optional[Dict]:
    if not OTX_KEY:
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": OTX_KEY, "Accept": "application/json"}
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=OTX_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8"))
        pulses = data.get("pulse_info", {})
        pulse_list: List[Dict] = pulses.get("pulses", [])
        pulse_count = pulses.get("count", 0)
        # Extract unique threat tags from pulses
        tags: List[str] = []
        for p in pulse_list[:10]:   # cap to 10 for sanity
            tags.extend(p.get("tags", []))
        tags = list(dict.fromkeys(tags))[:15]    # dedupe, max 15
        malware_families = list(
            dict.fromkeys(p.get("malware_families", [""])[0] for p in pulse_list if p.get("malware_families"))
        )[:5]
        return {
            "source": "otx",
            "pulse_count": pulse_count,
            "tags": tags,
            "malware_families": malware_families,
            "reputation": data.get("reputation", 0),   # -3 (bad) to 3 (good), 0 = unknown
            "sections_available": data.get("sections", []),
        }
    except Exception as e:
        print(f"[threat] OTX error for {ip} (ignored): {e}")
        return None


# ── VirusTotal ────────────────────────────────────────────────────────────────
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_TIMEOUT = float(os.getenv("VT_TIMEOUT", "5"))


def _lookup_virustotal(ip: str) -> Optional[Dict]:
    if not VT_KEY:
        return None
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_KEY, "Accept": "application/json"}
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8"))
        attr = data.get("data", {}).get("attributes", {})
        stats = attr.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        return {
            "source": "virustotal",
            "malicious_votes": malicious,
            "suspicious_votes": suspicious,
            "total_engines": total,
            "detection_ratio": round((malicious + suspicious) / total, 3),
            "community_score": attr.get("reputation", 0),
            "as_owner": attr.get("as_owner", ""),
            "network": attr.get("network", ""),
            "country": attr.get("country", ""),
            "tags": attr.get("tags", []),
        }
    except Exception as e:
        print(f"[threat] VirusTotal error for {ip} (ignored): {e}")
        return None


# ── Public interface ──────────────────────────────────────────────────────────
def enrich_ip_threat(ip: str) -> Dict:
    """
    Returns combined threat intelligence for an IP.
    Runs all configured sources in sequence, merges results.
    Always returns a dict — empty on full failure.
    Fields:
      sources_queried: list of sources attempted
      abuseipdb: {...} or None
      otx: {...} or None
      virustotal: {...} or None
      composite_threat_score: 0-100 (derived, see below)
      is_known_malicious: bool
    """
    results: Dict = {
        "sources_queried": [],
        "abuseipdb": None,
        "otx": None,
        "virustotal": None,
    }

    if ABUSEIPDB_KEY:
        results["sources_queried"].append("abuseipdb")
        results["abuseipdb"] = _lookup_abuseipdb(ip)

    if OTX_KEY:
        results["sources_queried"].append("otx")
        results["otx"] = _lookup_otx(ip)

    if VT_KEY:
        results["sources_queried"].append("virustotal")
        results["virustotal"] = _lookup_virustotal(ip)

    # Composite score (0-100): weighted blend of available signals
    score = 0.0
    weights_used = 0

    abuse = results.get("abuseipdb") or {}
    if abuse.get("confidence") is not None:
        score += abuse["confidence"] * 0.5       # AbuseIPDB has high signal
        weights_used += 0.5

    otx = results.get("otx") or {}
    if otx.get("pulse_count") is not None:
        otx_score = min(100, otx["pulse_count"] * 10)
        score += otx_score * 0.3
        weights_used += 0.3

    vt = results.get("virustotal") or {}
    if vt.get("detection_ratio") is not None:
        score += vt["detection_ratio"] * 100 * 0.2
        weights_used += 0.2

    composite = round(score / weights_used, 1) if weights_used > 0 else 0.0

    results["composite_threat_score"] = composite
    results["is_known_malicious"] = (
        (abuse.get("confidence", 0) >= 75)
        or (otx.get("pulse_count", 0) >= 3)
        or (vt.get("malicious_votes", 0) >= 5)
    )

    return results
