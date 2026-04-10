"""
Intel Cache Layer
Caches GeoIP and threat intel lookups to minimize latency and API costs.
Strategy: Redis (shared, cross-worker) primary, in-process TTL dict fallback.
Configurable TTL per source type (GeoIP changes rarely, threat intel more often).
"""

import json
import os
import time
from typing import Any, Optional

# TTL config (seconds)
GEOIP_TTL = int(os.getenv("INTEL_CACHE_GEOIP_TTL", str(24 * 3600)))       # 24h
THREAT_TTL = int(os.getenv("INTEL_CACHE_THREAT_TTL", str(6 * 3600)))       # 6h
ASN_TTL = int(os.getenv("INTEL_CACHE_ASN_TTL", str(12 * 3600)))            # 12h

REDIS_URL = os.getenv("REDIS_URL", "").strip()
REDIS_PREFIX = os.getenv("REDIS_PREFIX", "sentinel")
REDIS_TIMEOUT = float(os.getenv("REDIS_TIMEOUT", "1.5"))

# ── In-process fallback cache ─────────────────────────────────────────────────
_MEM: dict = {}   # key -> (expires_epoch, value_json)
_MEM_MAX = int(os.getenv("INTEL_CACHE_MEM_MAX", "5000"))


def _mem_get(key: str) -> Optional[Any]:
    entry = _MEM.get(key)
    if not entry:
        return None
    exp, val = entry
    if time.time() > exp:
        _MEM.pop(key, None)
        return None
    try:
        return json.loads(val)
    except Exception:
        return None


def _mem_set(key: str, value: Any, ttl: int) -> None:
    if len(_MEM) >= _MEM_MAX:
        # Trim 10% oldest
        items = sorted(_MEM.items(), key=lambda kv: kv[1][0])
        for k, _ in items[: max(1, _MEM_MAX // 10)]:
            _MEM.pop(k, None)
    _MEM[key] = (time.time() + ttl, json.dumps(value, ensure_ascii=False))


# ── Redis layer ────────────────────────────────────────────────────────────────
_redis_client = None
_redis_failed = False   # circuit-breaker: stop retrying after repeated failures


def _get_redis():
    global _redis_client, _redis_failed
    if _redis_failed or not REDIS_URL:
        return None
    if _redis_client:
        return _redis_client
    try:
        import redis
        _redis_client = redis.Redis.from_url(
            REDIS_URL,
            socket_timeout=REDIS_TIMEOUT,
            socket_connect_timeout=REDIS_TIMEOUT,
            retry_on_timeout=False,
            decode_responses=True,
        )
        _redis_client.ping()
        print(f"[intel-cache] Redis connected at {REDIS_URL}")
        return _redis_client
    except Exception as e:
        print(f"[intel-cache] Redis unavailable (fallback to memory): {e}")
        _redis_failed = True
        return None


def _redis_get(key: str) -> Optional[Any]:
    r = _get_redis()
    if not r:
        return None
    try:
        val = r.get(key)
        return json.loads(val) if val else None
    except Exception as e:
        print(f"[intel-cache] Redis get error (ignored): {e}")
        return None


def _redis_set(key: str, value: Any, ttl: int) -> None:
    r = _get_redis()
    if not r:
        return
    try:
        r.setex(key, ttl, json.dumps(value, ensure_ascii=False))
    except Exception as e:
        print(f"[intel-cache] Redis set error (ignored): {e}")


# ── Public interface ──────────────────────────────────────────────────────────
def _build_key(category: str, ip: str) -> str:
    return f"{REDIS_PREFIX}:intel:{category}:{ip}"


def cache_get(category: str, ip: str) -> Optional[Any]:
    """
    Get cached intel result.
    category: 'geoip' | 'threat' | 'asn'
    """
    key = _build_key(category, ip)
    # Try Redis first
    val = _redis_get(key)
    if val is not None:
        return val
    # Fallback to memory
    return _mem_get(key)


def cache_set(category: str, ip: str, value: Any) -> None:
    """
    Store intel result. TTL selected per category.
    """
    ttl_map = {"geoip": GEOIP_TTL, "threat": THREAT_TTL, "asn": ASN_TTL}
    ttl = ttl_map.get(category, THREAT_TTL)
    key = _build_key(category, ip)
    _redis_set(key, value, ttl)
    _mem_set(key, value, ttl)   # also populate memory for same-process fast path


def invalidate(category: str, ip: str) -> None:
    """Force-expire a cached entry (e.g. after a manual recheck)."""
    key = _build_key(category, ip)
    _MEM.pop(key, None)
    r = _get_redis()
    if r:
        try:
            r.delete(key)
        except Exception:
            pass


def cache_stats() -> dict:
    """Return basic cache diagnostics."""
    return {
        "redis_connected": _get_redis() is not None,
        "memory_entries": len(_MEM),
        "memory_max": _MEM_MAX,
        "ttl_geoip_h": GEOIP_TTL // 3600,
        "ttl_threat_h": THREAT_TTL // 3600,
        "ttl_asn_h": ASN_TTL // 3600,
    }
