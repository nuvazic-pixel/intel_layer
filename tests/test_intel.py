"""
Tests for INTEL Layer (0032)
Run: pytest tests/test_intel.py -v
Fully offline — no real API calls, all network mocked.
"""

import json
import time
import pytest
from unittest.mock import patch, MagicMock


# ══════════════════════════════════════════════════════════════════════════════
# GeoIP tests
# ══════════════════════════════════════════════════════════════════════════════
class TestGeoIP:
    def test_private_ip_skipped(self):
        from adapters.geoip import enrich_ip
        result = enrich_ip("10.0.0.1")
        assert result["source"] == "skipped"
        assert "private" in result.get("reason", "")

    def test_loopback_skipped(self):
        from adapters.geoip import enrich_ip
        result = enrich_ip("127.0.0.1")
        assert result["source"] == "skipped"

    def test_invalid_ip_skipped(self):
        from adapters.geoip import enrich_ip
        result = enrich_ip("not-an-ip")
        assert result["source"] == "skipped"

    def test_empty_ip_skipped(self):
        from adapters.geoip import enrich_ip
        result = enrich_ip("")
        assert result["source"] == "skipped"

    def test_ipapi_fallback_success(self):
        from adapters.geoip import _lookup_ipapi
        mock_resp = {
            "status": "success",
            "countryCode": "DE",
            "country": "Germany",
            "city": "Berlin",
            "lat": 52.52,
            "lon": 13.40,
            "org": "AS3320 Deutsche Telekom",
            "isp": "Deutsche Telekom AG",
            "as": "AS3320",
            "hosting": False,
            "proxy": False,
            "mobile": False,
        }
        mock_response = MagicMock()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)
        mock_response.read.return_value = json.dumps(mock_resp).encode()

        with patch("urllib.request.urlopen", return_value=mock_response):
            result = _lookup_ipapi("8.8.8.8")

        assert result is not None
        assert result["country_code"] == "DE"
        assert result["city"] == "Berlin"
        assert result["source"] == "ip-api"
        assert result["is_hosting"] is False

    def test_ipapi_failure_returns_none(self):
        from adapters.geoip import _lookup_ipapi
        with patch("urllib.request.urlopen", side_effect=Exception("timeout")):
            result = _lookup_ipapi("8.8.8.8")
        assert result is None

    def test_enrich_ip_returns_dict_on_failure(self):
        """Pipeline must never receive None — always a dict."""
        from adapters.geoip import enrich_ip
        with patch("adapters.geoip._lookup_maxmind", return_value=None), \
             patch("adapters.geoip._lookup_ipapi", return_value=None):
            result = enrich_ip("1.2.3.4")
        assert isinstance(result, dict)
        assert result.get("source") == "unavailable"


# ══════════════════════════════════════════════════════════════════════════════
# Threat Intel tests
# ══════════════════════════════════════════════════════════════════════════════
class TestThreatIntel:
    def test_no_keys_returns_empty(self, monkeypatch):
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("OTX_API_KEY", raising=False)
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        # Reload module to pick up env changes
        import importlib
        import adapters.threat_intel as ti
        importlib.reload(ti)
        result = ti.enrich_ip_threat("1.2.3.4")
        assert result["sources_queried"] == []
        assert result["composite_threat_score"] == 0.0
        assert result["is_known_malicious"] is False

    def test_abuseipdb_high_confidence_triggers_malicious(self, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        import importlib, adapters.threat_intel as ti
        importlib.reload(ti)

        mock_data = {
            "data": {
                "abuseConfidenceScore": 90,
                "totalReports": 15,
                "lastReportedAt": "2024-01-15T00:00:00Z",
                "isTor": False,
                "isp": "Bad ISP",
                "usageType": "Data Center/Web Hosting/Transit",
                "reports": [],
            }
        }
        mock_response = MagicMock()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)
        mock_response.read.return_value = json.dumps(mock_data).encode()

        with patch("urllib.request.urlopen", return_value=mock_response), \
             patch("adapters.threat_intel.OTX_KEY", ""), \
             patch("adapters.threat_intel.VT_KEY", ""):
            result = ti.enrich_ip_threat("1.2.3.4")

        assert result["is_known_malicious"] is True
        assert result["composite_threat_score"] > 0
        assert result["abuseipdb"]["confidence"] == 90

    def test_composite_score_blended(self):
        from adapters.threat_intel import enrich_ip_threat
        # Mock all three sources
        fake_abuse = {"confidence": 60, "total_reports": 5, "is_tor": False, "isp": "X",
                      "usage_type": "", "last_reported": "", "categories": []}
        fake_otx   = {"pulse_count": 5, "tags": [], "malware_families": [], "reputation": -1, "sections_available": []}
        fake_vt    = {"detection_ratio": 0.2, "malicious_votes": 3, "suspicious_votes": 1,
                      "total_engines": 70, "community_score": -5, "as_owner": "", "network": "", "country": "", "tags": []}

        with patch("adapters.threat_intel._lookup_abuseipdb", return_value=fake_abuse), \
             patch("adapters.threat_intel._lookup_otx", return_value=fake_otx), \
             patch("adapters.threat_intel._lookup_virustotal", return_value=fake_vt), \
             patch("adapters.threat_intel.ABUSEIPDB_KEY", "k"), \
             patch("adapters.threat_intel.OTX_KEY", "k"), \
             patch("adapters.threat_intel.VT_KEY", "k"):
            result = enrich_ip_threat("1.2.3.4")

        assert 0 < result["composite_threat_score"] < 100
        assert len(result["sources_queried"]) == 3


# ══════════════════════════════════════════════════════════════════════════════
# ASN Reputation tests
# ══════════════════════════════════════════════════════════════════════════════
class TestASNReputation:
    def test_tor_detection(self):
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="TorServers.net", is_tor_flag=False)
        assert r["asn_type"] == "tor"
        assert r["risk_multiplier"] >= 2.0

    def test_vpn_detection(self):
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="NordVPN SA")
        assert r["asn_type"] == "vpn"
        assert r["risk_multiplier"] > 1.5

    def test_datacenter_detection(self):
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="Amazon Web Services")
        assert r["asn_type"] == "hosting"
        assert "datacenter_hosting" in r["flags"]

    def test_residential_isp(self):
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="Deutsche Telekom Broadband")
        assert r["asn_type"] == "residential"
        assert r["risk_multiplier"] < 1.0

    def test_unknown_falls_through(self):
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="Some Random Corp XYZ")
        assert r["asn_type"] == "unknown"
        assert r["risk_multiplier"] == 1.0

    def test_is_tor_flag_overrides(self):
        """is_tor_flag from AbuseIPDB should take priority over text matching."""
        from adapters.asn_reputation import classify_asn
        r = classify_asn(org="Telecom AG", is_tor_flag=True)
        assert r["asn_type"] == "tor"


# ══════════════════════════════════════════════════════════════════════════════
# Cache tests
# ══════════════════════════════════════════════════════════════════════════════
class TestIntelCache:
    def test_memory_set_get(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        import importlib, adapters.intel_cache as ic
        importlib.reload(ic)
        ic.cache_set("geoip", "1.2.3.4", {"country_code": "DE"})
        result = ic.cache_get("geoip", "1.2.3.4")
        assert result == {"country_code": "DE"}

    def test_memory_miss_returns_none(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        import importlib, adapters.intel_cache as ic
        importlib.reload(ic)
        result = ic.cache_get("threat", "9.9.9.9")
        assert result is None

    def test_memory_expiry(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        import importlib, adapters.intel_cache as ic
        importlib.reload(ic)
        # Directly insert expired entry
        key = f"{ic.REDIS_PREFIX}:intel:geoip:1.2.3.5"
        ic._MEM[key] = (time.time() - 1, '{"country_code":"XX"}')
        result = ic.cache_get("geoip", "1.2.3.5")
        assert result is None
        assert key not in ic._MEM  # should have been cleaned up

    def test_invalidate_clears_entry(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        import importlib, adapters.intel_cache as ic
        importlib.reload(ic)
        ic.cache_set("geoip", "5.5.5.5", {"country_code": "FR"})
        ic.invalidate("geoip", "5.5.5.5")
        result = ic.cache_get("geoip", "5.5.5.5")
        assert result is None

    def test_cache_stats_returns_dict(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        import importlib, adapters.intel_cache as ic
        importlib.reload(ic)
        stats = ic.cache_stats()
        assert "redis_connected" in stats
        assert "memory_entries" in stats


# ══════════════════════════════════════════════════════════════════════════════
# Enricher orchestration tests
# ══════════════════════════════════════════════════════════════════════════════
class TestIntelEnricher:
    def test_enricher_disabled_returns_zero_delta(self, monkeypatch):
        monkeypatch.setenv("INTEL_ENABLED", "false")
        import importlib, adapters.intel_enricher as ie
        importlib.reload(ie)
        result = ie.enrich_event("1.2.3.4", "5.6.7.8")
        assert result["intel_enabled"] is False
        assert result["score_delta"] == 0

    def test_enricher_full_flow(self, monkeypatch):
        """End-to-end orchestration with mocked sub-adapters."""
        monkeypatch.setenv("INTEL_ENABLED", "true")
        import importlib, adapters.intel_enricher as ie
        importlib.reload(ie)

        fake_geo = {"source": "ip-api", "country_code": "RU", "country_name": "Russia",
                    "city": "Moscow", "latitude": 55.7, "longitude": 37.6,
                    "asn": "AS12345", "org": "Russian Hosting LLC",
                    "is_eu": False, "is_hosting": True, "is_proxy": False, "is_mobile": False}
        fake_threat = {"sources_queried": ["abuseipdb"], "abuseipdb": {"confidence": 80,
                       "total_reports": 10, "is_tor": False, "isp": "Bad Hosting",
                       "usage_type": "Data Center/Web Hosting/Transit",
                       "last_reported": "2024-01-01", "categories": []},
                       "otx": None, "virustotal": None,
                       "composite_threat_score": 80.0, "is_known_malicious": True}

        with patch("adapters.intel_enricher._geo_enrich", return_value=fake_geo), \
             patch("adapters.intel_enricher._threat_enrich", return_value=fake_threat), \
             patch("adapters.intel_enricher.cache_get", return_value=None), \
             patch("adapters.intel_enricher.cache_set"):
            result = ie.enrich_event("1.2.3.4", "8.8.8.8")

        assert result["intel_enabled"] is True
        assert result["score_delta"] > 0   # RU + malicious + hosting = high delta
        assert any("threat_known_malicious" in r for r in result["intel_reasons"])
        assert any("geo_high_risk_country" in r for r in result["intel_reasons"])
        assert "intel_summary" in result

    def test_enricher_fail_soft_on_exception(self, monkeypatch):
        """If enricher crashes, score_delta must be 0, never raises."""
        monkeypatch.setenv("INTEL_ENABLED", "true")
        import importlib, adapters.intel_enricher as ie
        importlib.reload(ie)

        with patch("adapters.intel_enricher._geo_enrich", side_effect=Exception("network down")), \
             patch("adapters.intel_enricher.cache_get", return_value=None):
            # Should not raise
            result = ie.enrich_event("1.2.3.4", "5.6.7.8")

        # Even on full failure, dict is returned from main.py try/except
        # (enricher itself raises, caught by main.py)
        assert isinstance(result, dict)
