"""
0032-INTEL-LAYER INTEGRATION PATCH
===================================
Paste these snippets into your existing main.py at the indicated locations.
No existing logic changes — INTEL layer is purely additive.
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 1) ADD after existing imports (top of main.py)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_IMPORTS = """
from adapters.intel_enricher import enrich_event
from adapters.intel_cache import cache_stats as intel_cache_stats
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 2) ADD inside make_decision(), AFTER score/reasons/action are computed,
#    BEFORE the decision dict is built.
#    Replace: `decision = { "result": result_text, ...}`
#    With this block + the updated decision dict below.
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_MAKE_DECISION = """
    # ---- INTEL enrichment (additive — fail-soft)
    intel = {}
    intel_score_delta = 0
    intel_reasons = []
    try:
        intel = enrich_event(src, dst)
        intel_score_delta = intel.get("score_delta", 0)
        intel_reasons = intel.get("intel_reasons", [])
        # Re-apply INTEL delta to score and re-classify action
        enriched_score = score + intel_score_delta
        enriched_action = classify_action(enriched_score)
        # Merge INTEL reasons into existing reasons
        all_reasons = reasons + intel_reasons
    except Exception as e:
        print(f"[intel] enrichment error (ignored): {e}")
        enriched_score = score
        enriched_action = action
        all_reasons = reasons

    # Override action and score with enriched values
    action = enriched_action
    score = enriched_score
    reasons = all_reasons

    result_text = {
        "allow": "Allow",
        "review": "Review required",
        "block": "Block / escalate",
    }.get(action, "Review required")
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 3) UPDATED decision dict — add intel field
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_DECISION_DICT = """
    decision = {
        "result": result_text,
        "action": action,
        "score": score,
        "reasons": reasons,
        # NEW: full intel context for Slack/JIRA/viewer
        "intel": {
            "geo_src": (intel.get("src") or {}).get("geo"),
            "geo_dst": (intel.get("dst") or {}).get("geo"),
            "threat_src": (intel.get("src") or {}).get("threat"),
            "asn_src": (intel.get("src") or {}).get("asn"),
            "score_delta": intel.get("score_delta", 0),
            "summary": intel.get("intel_summary", ""),
        }
    }
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 4) ADD new debug endpoint (alongside /debug/weights)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_DEBUG_ENDPOINT = """
@app.get("/debug/intel")
def debug_intel():
    from adapters.intel_cache import cache_stats
    return jsonify({
        "intel_enabled": os.getenv("INTEL_ENABLED", "true"),
        "sources": {
            "geoip_db": os.path.exists(os.getenv("GEOIP_DB_PATH", "data/GeoLite2-City.mmdb")),
            "abuseipdb": bool(os.getenv("ABUSEIPDB_API_KEY")),
            "otx": bool(os.getenv("OTX_API_KEY")),
            "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        },
        "cache": cache_stats(),
        "risk_cc": {
            "high": os.getenv("INTEL_HIGH_RISK_CC", "KP,IR,RU,CN,BY"),
            "medium": os.getenv("INTEL_MEDIUM_RISK_CC", "VN,PK,NG,UA,RO"),
        }
    }), 200
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 5) Slack context update — add intel summary to Slack facts
#    In the Slack notification block, add to ctx dict:
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_SLACK_CTX = """
    # ADD this to the ctx dict in the Slack notification block:
    "intel_summary": decision.get("intel", {}).get("summary", ""),
    "intel_threat_score": (decision.get("intel", {}).get("threat_src") or {}).get("composite_threat_score", 0),
    "intel_asn_type": (decision.get("intel", {}).get("asn_src") or {}).get("asn_type", ""),
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 6) In notify_slack.py _build_blocks(), add intel facts:
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEL_PATCH_SLACK_FACTS = """
    # ADD after existing facts list, before reasons:
    if context.get("intel_summary"):
        facts.append(f"*intel:* `{context['intel_summary']}`")
    if context.get("intel_asn_type") and context["intel_asn_type"] not in ("unknown", "residential"):
        facts.append(f"*asn:* `{context['intel_asn_type']}`")
    if context.get("intel_threat_score", 0) > 10:
        facts.append(f"*threat score:* `{int(context['intel_threat_score'])}/100`")
"""
