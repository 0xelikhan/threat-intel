"""azmap.dev keyless Azure/M365 tenant lookup.

Source: https://azmap.dev - an open-source index of Azure/M365 tenants
that surfaces two useful views you can't get from Microsoft's own
openid-configuration endpoint:

  1. Domain -> tenant: brand name, related domains, related count.
  2. Tenant ID -> org identity + full related-domain list.

Complements RECON's existing intel/m365_tenant_recon.py (which picks
up tenant_id + federation posture from the unauthenticated openid /
getuserrealm endpoints but can't tell you WHOSE tenant it is or what
ELSE they own). Together the two give a full picture:

    m365_tenant_recon: 'this domain is federated to tenant X'
    azmap.dev:         'tenant X is Microsoft Corp with 140 related
                        domains; the suspicious one is NOT in them'

Keyless, no account, no rate-limit documented. Returns JSON.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

_log = logging.getLogger("recon.intel.azmap")

_ENDPOINT = "https://azmap.dev/api/tenant"


async def lookup_by_domain(session, domain: str) -> Dict[str, Any]:
    """Resolve a domain -> {tenant_id, brand_name, related_domains, ...}.
    Returns found=False with no error for domains that simply aren't in
    the index (azmap returns 404 for that, which is NOT a service
    failure - just a 'this domain isn't a tenant anchor')."""
    if not isinstance(domain, str) or not domain:
        return {"source": "azmap", "found": False, "error": "missing domain"}
    return await _call(session, {"domain": domain}, domain, kind="domain")


async def lookup_by_tenant(session, tenant_id: str) -> Dict[str, Any]:
    """Reverse: tenant_id (UUID) -> org identity + related domains.
    Useful when m365_tenant_recon has surfaced a tenant_id but the
    operator needs to know which real-world org it belongs to."""
    if not isinstance(tenant_id, str) or not tenant_id:
        return {"source": "azmap", "found": False, "error": "missing tenant_id"}
    return await _call(session, {"tenant_id": tenant_id}, tenant_id, kind="tenant_id")


async def _call(session, params: Dict[str, str], label: str,
                 kind: str) -> Dict[str, Any]:
    """Shared path: issue the GET, categorise the response, normalise
    to a stable shape so downstream renderers can key off the same
    fields regardless of which lookup form fired."""
    from agents.enrichment import _get
    try:
        r = await _get(
            session, _ENDPOINT, params=params,
            headers={"User-Agent": "RECON-ThreatIntel/1.0",
                     "Accept": "application/json"},
        )
    except Exception as e:
        return {"source": "azmap", "error": str(e)[:160],
                "error_type": "unreachable"}

    # The enrichment wrapper never raises - it returns a dict, with an
    # `error` key populated on transport / circuit failures. Separate
    # that from azmap's own 404 "not in index" shape (which also sets
    # `error`, but with a vendor-specific code).
    if not isinstance(r, dict):
        return {"source": "azmap", "error": "unexpected shape",
                "error_type": "unreachable"}
    if r.get("error") and not r.get("tenant_id"):
        err_code = (r.get("error") or "").upper()
        # azmap's "not found" IS its 404 response. Any other error
        # (circuit_open, timed_out, http_error) is a real failure.
        if "DOMAIN_NOT_FOUND" in err_code or "TENANT_NOT_FOUND" in err_code:
            return {"source": "azmap", "found": False,
                    "summary": f"azmap: {label} not indexed as an M365 tenant"}
        return {"source": "azmap", "error": str(r.get("error"))[:160],
                "error_type": r.get("error_type", "unreachable")}

    if not r.get("tenant_id"):
        return {"source": "azmap", "found": False,
                "summary": f"azmap: no tenant data for {label}"}

    related = r.get("related_domains") or []
    related_count = int(r.get("related_count") or len(related))

    # Verdict logic: having an M365 tenant is NOT by itself malicious -
    # most companies run on M365. The signal is how many related
    # domains the tenant owns. A legitimate tenant usually has 5-200
    # related domains (small org to Microsoft). A "tenant" with 0-1
    # related domains is almost always a one-off impersonator or a
    # brand-new throwaway org.
    verdict = "UNKNOWN"
    if related_count == 0:
        verdict = "SUSPICIOUS"
    elif related_count == 1:
        # Only self-referential - no partner / subsidiary / linked domain.
        # Common in fresh tenants used for phishing kits.
        verdict = "SUSPICIOUS"

    return {
        "source":          "azmap",
        "found":           True,
        "tenant_id":       r.get("tenant_id"),
        "tenant_name":     r.get("tenant_name"),
        "brand_name":      r.get("brand_name") or r.get("tenant_name"),
        "domain":          r.get("domain") or (label if kind == "domain" else None),
        "related_domains": related[:30],
        "related_count":   related_count,
        "details_url":     f"https://azmap.dev/t/{r.get('tenant_id')}",
        "verdict":         verdict,
        "summary":         _summarise(r, related_count),
    }


def _summarise(r: Dict[str, Any], related_count: int) -> str:
    brand = r.get("brand_name") or r.get("tenant_name") or "tenant"
    if related_count == 0:
        return f"azmap: {brand} (tenant isolated - no related domains)"
    if related_count == 1:
        return f"azmap: {brand} (single-domain tenant - possible impersonator)"
    return f"azmap: {brand} ({related_count} related domain{'s' if related_count != 1 else ''})"
