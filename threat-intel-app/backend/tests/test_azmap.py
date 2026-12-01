"""Regression coverage for the azmap.dev tenant lookup integration.

Covers:
  - Analyzer registered under `azmap`
  - lookup_by_domain happy path (populates brand + related_domains)
  - DOMAIN_NOT_FOUND is a soft 'not in index', not an error row
  - related_count 0 and 1 bump the verdict to SUSPICIOUS (impersonator
    heuristic)
  - lookup_by_tenant reverse path returns org identity
  - enrich_domain wiring: azmap row lands in the output dict
"""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest


@pytest.fixture(autouse=True)
def _reset_enrichment_state():
    """Same pattern as the other new-source test files - clear the
    per-host breaker and the enrichment cache between tests so prior
    runs don't short-circuit our fake session."""
    try:
        from agents.enrichment import get_breaker, _cache
        breaker = get_breaker()
        if hasattr(breaker, "_hosts"):
            lock = getattr(breaker, "_lock", None)
            if lock is not None:
                with lock:
                    breaker._hosts.clear()
            else:
                breaker._hosts.clear()
        _cache.clear()
    except Exception:
        pass
    yield


class _FakeResp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status = status
        self.content_type = "application/json"
        self.headers = {"Content-Type": "application/json"}
    async def __aenter__(self): return self
    async def __aexit__(self, *a): return False
    async def json(self): return self._payload
    async def text(self):
        if isinstance(self._payload, str):
            return self._payload
        import json
        return json.dumps(self._payload)


def _session_returning(responses):
    """Build a session mock that routes any GET whose URL contains one
    of the substring keys to the matching canned response."""
    def _get(url, **kw):
        for sub, p in responses.items():
            if sub in url:
                if isinstance(p, tuple):
                    return _FakeResp(p[0], status=p[1])
                return _FakeResp(p)
        return _FakeResp({"error": "no mock", "error_type": "unreachable"}, status=404)
    s = MagicMock()
    s.get = _get
    s.post = _get
    s.closed = False
    return s


# ─── Registry ──────────────────────────────────────────────────────────────

def test_azmap_analyzer_registered():
    from plugins import registry
    assert registry.get("azmap") is not None, (
        "azmap analyzer didn't register - check module-level register()"
    )


# ─── lookup_by_domain ─────────────────────────────────────────────────────

def test_lookup_by_domain_normalises_brand_and_related():
    """The core happy-path - a known tenant resolves to brand name +
    related domains. If the normalizer ever drops the `related_count`
    field, every verdict downstream goes sideways."""
    from intel.azmap import lookup_by_domain
    session = _session_returning({
        "azmap.dev/api/tenant": {
            "tenant_id":        "72f988bf-86f1-41af-91ab-2d7cd011db47",
            "tenant_name":      "microsoft",
            "brand_name":       "Microsoft",
            "domain":           "microsoft.com",
            "related_domains":  ["microsoft.com", "xbox.com", "github.com"],
            "related_count":    140,
        },
    })
    out = asyncio.run(lookup_by_domain(session, "microsoft.com"))
    assert out["found"] is True
    assert out["brand_name"] == "Microsoft"
    assert out["related_count"] == 140
    assert "microsoft.com" in out["related_domains"]
    assert out["verdict"] == "UNKNOWN"  # 140 >> impersonator threshold


def test_lookup_by_domain_not_indexed_is_soft_miss():
    """DOMAIN_NOT_FOUND must NOT raise and must NOT surface as a dim
    'unavailable' row - it's a legitimate 'this domain isn't an M365
    anchor' signal that should keep the UI quiet."""
    from intel.azmap import lookup_by_domain
    session = _session_returning({
        "azmap.dev/api/tenant": (
            {"error": "DOMAIN_NOT_FOUND",
             "message": "Domain is not associated with an Azure/M365 tenant"},
            404,
        ),
    })
    out = asyncio.run(lookup_by_domain(session, "obvious-fake.xyz"))
    # Note: _get maps status 404 to its payload (not an error). The
    # azmap parser then recognises the vendor-specific error code and
    # converts to a found=False row.
    assert out["found"] is False
    assert "error" not in out or not out.get("error"), (
        f"DOMAIN_NOT_FOUND should be a soft miss, not a surfaced error: {out}"
    )


def test_lookup_by_domain_impersonator_signal_zero_related():
    """0 related domains - the cheapest-tenant flag. Must verdict
    SUSPICIOUS or the impersonator-detection story is broken."""
    from intel.azmap import lookup_by_domain
    session = _session_returning({
        "azmap.dev/api/tenant": {
            "tenant_id":       "00000000-0000-0000-0000-000000000000",
            "brand_name":      "SuspiciousCorp",
            "related_domains": [],
            "related_count":   0,
        },
    })
    out = asyncio.run(lookup_by_domain(session, "suspicious.example"))
    assert out["found"] is True
    assert out["verdict"] == "SUSPICIOUS", (
        f"0 related domains must bump to SUSPICIOUS; got {out['verdict']}"
    )


def test_lookup_by_domain_impersonator_signal_single_related():
    """1 related domain (self only) - also SUSPICIOUS. Captures the
    'single-domain phishing tenant' case."""
    from intel.azmap import lookup_by_domain
    session = _session_returning({
        "azmap.dev/api/tenant": {
            "tenant_id":       "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "brand_name":      "SingleDomainCorp",
            "related_domains": ["singledomaincorp.example"],
            "related_count":   1,
        },
    })
    out = asyncio.run(lookup_by_domain(session, "singledomaincorp.example"))
    assert out["verdict"] == "SUSPICIOUS"


# ─── lookup_by_tenant reverse ─────────────────────────────────────────────

def test_lookup_by_tenant_returns_identity():
    """Given a bare tenant_id (which m365_tenant_recon emits), the
    reverse-lookup must recover the brand + domain roster. This is the
    capability that closes the m365_tenant_recon loop."""
    from intel.azmap import lookup_by_tenant
    session = _session_returning({
        "azmap.dev/api/tenant": {
            "tenant_id":       "72f988bf-86f1-41af-91ab-2d7cd011db47",
            "brand_name":      "Microsoft",
            "related_domains": ["microsoft.com", "xbox.com"],
            "related_count":   140,
        },
    })
    out = asyncio.run(lookup_by_tenant(
        session, "72f988bf-86f1-41af-91ab-2d7cd011db47",
    ))
    assert out["found"] is True
    assert out["brand_name"] == "Microsoft"
    assert out["related_count"] == 140


# ─── enrich_domain wiring ─────────────────────────────────────────────────

def test_enrich_domain_populates_azmap_key():
    """End-to-end: enrich_domain must surface the azmap row when the
    vendor returns data. Catches a wiring break (import error,
    conditional short-circuit, etc.) that would otherwise only show
    in production."""
    from agents.enrichment import enrich_domain, _cache
    _cache.clear()

    azmap_payload = {
        "tenant_id":       "72f988bf-86f1-41af-91ab-2d7cd011db47",
        "brand_name":      "Microsoft",
        "related_domains": ["microsoft.com", "xbox.com"],
        "related_count":   140,
    }
    session = _session_returning({"azmap.dev/api/tenant": azmap_payload})

    out = asyncio.run(enrich_domain(session, "microsoft.com", keys={}))
    assert "azmap" in out, (
        f"azmap row missing from enrich_domain output. keys: "
        f"{sorted(out.keys())}"
    )
    assert out["azmap"]["brand_name"] == "Microsoft"
    assert out["azmap"]["related_count"] == 140
