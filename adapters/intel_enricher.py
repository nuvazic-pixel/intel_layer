"""
Intel Enricher — Orchestration Layer
Coordinates GeoIP + Threat Intel + ASN classification.
Applies cache on every lookup. Returns enriched context + score adjustments.
This is the single entry point called from main.py.
"""

import os
from typing import Dict, Tuple

from adapters.geoip import enrich_ip as _geo_enrich
from adapters.threat_intel import enrich_ip_threat as _threat_enrich
from adapters.asn_reputation import build_asn_context
from adapters.intel_cache import cache_get, cache_set

INTEL_ENABLED = os.getenv("INTEL_ENABLED", "true").lower() in {"1", "true", "t", "yes", "y", "on"}


# ── Score contributions from INTEL layer ──────────────────────────────────────
# These are ADDITIVE to the base score from the existing scoring engine.
# Keep them moderate so they don't overwhelm the existing calibration.
def _geo_score_delta(geo: Dict) -> Tuple[int, list]:
    """
    Compute score delta from geo context.
    Returns (delta_int, reasons_list).
    """
    delta = 0
    reasons = []
    cc = geo.get("country_code", "")

    # High-risk country codes (OFAC, frequent threat actor origins — adjust for your context)
    HIGH_RISK_CC = set(os.getenv("INTEL_HIGH_RISK_CC", "KP,IR,RU,CN,BY").split(","))
    MEDIUM_RISK_CC = set(os.getenv("INTEL_MEDIUM_RISK_CC", "VN,PK,NG,UA,RO").split(","))

    if cc in HIGH_RISK_CC:
        delta += 20
        reasons.append(f"geo_high_risk_country:{cc}")
    elif cc in MEDIUM_RISK_CC:
        delta += 10
        reasons.append(f"geo_medium_risk_country:{cc}")

    # EU flag can slightly reduce score in some contexts (compliant region)
    if geo.get("is_eu"):
        delta -= 3
        reasons.append("geo_eu_region")

    return delta, reasons


def _threat_score_delta(threat: Dict) -> Tuple[int, list]:
    """Compute score delta from threat intel context."""
    delta = 0
    reasons = []

    composite = threat.get("composite_threat_score", 0) or 0
    is_malicious = threat.get("is_known_malicious", False)

    if is_malicious:
        delta += 35
        reasons.append("threat_known_malicious")
    elif composite >= 70:
        delta += 25
        reasons.append(f"threat_high_composite:{int(composite)}")
    elif composite >= 40:
        delta += 12
        reasons.append(f"threat_medium_composite:{int(composite)}")
    elif composite >= 15:
        delta += 5
        reasons.append(f"threat_low_composite:{int(composite)}")

    # OTX pulse count amplifier
    otx = (threat.get("otx") or {})
    pulses = otx.get("pulse_count", 0)
    if pulses >= 10:
        delta += 10
        reasons.append(f"otx_high_pulse_count:{pulses}")

    return delta, reasons


def _asn_score_delta(asn: Dict) -> Tuple[int, list]:
    """Compute score delta from ASN classification."""
    delta = 0
    reasons = []
    asn_type = asn.get("asn_type", "unknown")
    multiplier = asn.get("risk_multiplier", 1.0)

    if asn_type == "tor":
        delta += 30
        reasons.append("asn_tor_exit_node")
    elif asn_type == "vpn":
        delta += 15
        reasons.append("asn_vpn_provider")
    elif asn_type == "hosting":
        delta += 8
        reasons.append("asn_datacenter_hosting")
    elif asn_type == "residential":
        delta -= 3
        reasons.append("asn_residential_isp")

    return delta, reasons


# ── Public interface ──────────────────────────────────────────────────────────
def enrich_event(src_ip: str, dst_ip: str) -> Dict:
    """
    Full INTEL enrichment for an event's source and destination IPs.
    Returns:
      src: {geo, threat, asn}
      dst: {geo, threat, asn}
      score_delta: int (additive to base score)
      intel_reasons: list of reason strings
      intel_summary: short human-readable summary
    """
    if not INTEL_ENABLED:
        return {"intel_enabled": False, "score_delta": 0, "intel_reasons": []}

    total_delta = 0
    all_reasons = []
    result = {"intel_enabled": True, "src": {}, "dst": {}}

    for label, ip in [("src", src_ip), ("dst", dst_ip)]:
        # GeoIP
        geo = cache_get("geoip", ip)
        if geo is None:
            geo = _geo_enrich(ip)
            cache_set("geoip", ip, geo)

        # Threat intel
        threat = cache_get("threat", ip)
        if threat is None:
            threat = _threat_enrich(ip)
            cache_set("threat", ip, threat)

        # ASN classification (derived — no separate cache needed, it's fast)
        asn = build_asn_context(geo, threat)

        result[label] = {"geo": geo, "threat": threat, "asn": asn}

        # Compute score deltas (only src drives most of the score — dst is context)
        weight = 1.0 if label == "src" else 0.5

        geo_d, geo_r = _geo_score_delta(geo)
        thr_d, thr_r = _threat_score_delta(threat)
        asn_d, asn_r = _asn_score_delta(asn)

        # Apply ASN multiplier to geo+threat deltas
        multiplier = asn.get("risk_multiplier", 1.0)
        raw_delta = geo_d + thr_d + asn_d
        weighted = int(raw_delta * multiplier * weight)

        total_delta += weighted
        prefix = f"{label}_"
        all_reasons.extend(prefix + r for r in geo_r + thr_r + asn_r)

    # Human-readable summary
    src_cc = (result["src"].get("geo") or {}).get("country_code", "?")
    src_asn = (result["src"].get("asn") or {}).get("asn_type", "unknown")
    src_threat = (result["src"].get("threat") or {}).get("composite_threat_score", 0)
    summary = (
        f"src={src_cc}/{src_asn} threat_score={int(src_threat or 0)}"
        f" | delta=+{total_delta}"
    )

    result["score_delta"] = total_delta
    result["intel_reasons"] = all_reasons
    result["intel_summary"] = summary
    return result
