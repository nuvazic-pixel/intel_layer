"""
ASN Reputation Classifier
Detects: datacenter/hosting, VPN providers, TOR exit nodes, residential ISPs.
Uses combined signals from GeoIP + threat intel + known ASN lists.
No external API needed — pattern matching on org/ISP strings + ip-api hosting flag.
"""

import re
from typing import Dict

# Known hosting/datacenter ASN org name patterns (case-insensitive)
_HOSTING_PATTERNS = re.compile(
    r"(amazon|aws|google|microsoft|azure|digitalocean|linode|vultr|"
    r"hetzner|ovh|scaleway|cloudflare|fastly|akamai|leaseweb|"
    r"choopa|psychz|incapsula|maxihost|contabo|hostwinds|"
    r"serverius|m247|colocrossing|quadranet|sharktech|tzulo|"
    r"hosting|datacenter|data.?center|colocation|colo|vps|server|"
    r"cloud|cdn|infrastructure)",
    re.IGNORECASE,
)

# Known VPN provider name patterns
_VPN_PATTERNS = re.compile(
    r"(nordvpn|expressvpn|protonvpn|private.?internet|pia|mullvad|"
    r"surfshark|cyberghost|ipvanish|hidemyass|windscribe|tunnelbear|"
    r"vpn|anonymizer|hide\.me|perfect.?privacy)",
    re.IGNORECASE,
)

# Known TOR-related patterns
_TOR_PATTERNS = re.compile(
    r"(tor.?exit|tor.?relay|torservers|blutmagie|"
    r"zwiebelsystem|torexit|dan\.me\.uk|torproject)",
    re.IGNORECASE,
)


def classify_asn(
    org: str = "",
    isp: str = "",
    is_hosting_flag: bool = False,
    is_proxy_flag: bool = False,
    is_tor_flag: bool = False,
    asn_string: str = "",
) -> Dict:
    """
    Classify an IP's ASN context based on available signals.
    Returns:
      asn_type: 'hosting' | 'vpn' | 'tor' | 'residential' | 'unknown'
      risk_multiplier: float (1.0 = neutral, >1 = riskier, <1 = less risky)
      flags: list of active flag strings
      raw_org: combined org string used for matching
    """
    combined = f"{org} {isp} {asn_string}".strip()
    flags = []
    asn_type = "unknown"
    risk_multiplier = 1.0

    # TOR check (highest specificity)
    if is_tor_flag or _TOR_PATTERNS.search(combined):
        flags.append("tor_exit")
        asn_type = "tor"
        risk_multiplier = 2.5

    # VPN check
    elif is_proxy_flag or _VPN_PATTERNS.search(combined):
        flags.append("vpn_provider")
        asn_type = "vpn"
        risk_multiplier = 1.8

    # Hosting/datacenter
    elif is_hosting_flag or _HOSTING_PATTERNS.search(combined):
        flags.append("datacenter_hosting")
        asn_type = "hosting"
        risk_multiplier = 1.4

    # Residential signal (org names with ISP-like patterns)
    elif re.search(r"(telecom|communications|broadband|fiber|cable|dsl|internet)", combined, re.IGNORECASE):
        flags.append("residential_isp")
        asn_type = "residential"
        risk_multiplier = 0.9   # slightly lower risk (harder to spoof)

    return {
        "asn_type": asn_type,
        "risk_multiplier": risk_multiplier,
        "flags": flags,
        "raw_org": combined[:120],
    }


def build_asn_context(geo: Dict, threat: Dict) -> Dict:
    """
    Merge signals from GeoIP and threat intel to produce ASN context.
    geo: output of geoip.enrich_ip()
    threat: output of threat_intel.enrich_ip_threat()
    """
    org = geo.get("org", "")
    isp = ""
    asn_string = geo.get("asn", "") or ""

    # AbuseIPDB provides more specific usage_type and isp
    abuse = (threat.get("abuseipdb") or {})
    isp = abuse.get("isp", "")
    is_tor = abuse.get("is_tor", False)
    usage_type = abuse.get("usage_type", "")  # e.g. "Data Center/Web Hosting/Transit"

    # ip-api provides hosting/proxy flags
    is_hosting = geo.get("is_hosting", False) or "hosting" in usage_type.lower()
    is_proxy = geo.get("is_proxy", False)

    result = classify_asn(
        org=org,
        isp=isp,
        is_hosting_flag=is_hosting,
        is_proxy_flag=is_proxy,
        is_tor_flag=is_tor,
        asn_string=asn_string,
    )
    result["usage_type"] = usage_type
    return result
