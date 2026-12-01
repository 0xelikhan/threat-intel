"""azmap.dev keyless Azure/M365 tenant analyzer.

Wraps intel.azmap.lookup_by_domain for the formal plugin registry.
Supports `domain` IOC type. No required keys.

Companion to the existing m365_tenant_recon analyzer: that one tells
you IF a domain is federated to M365; this one tells you WHICH tenant
(brand name) and what ELSE they own (related-domain count).
"""

from __future__ import annotations

from plugins import Analyzer, AnalysisResult, register
from intel.azmap import lookup_by_domain as _azmap_lookup


class AzmapAnalyzer(Analyzer):
    name = "azmap"
    description = (
        "azmap.dev keyless Azure/M365 tenant lookup. Given a domain, "
        "returns the owning tenant brand + full related-domain list. "
        "Low related-domain counts (0-1) are a strong impersonator "
        "signal. Also usable as a reverse lookup when m365_tenant_recon "
        "has surfaced a bare tenant UUID."
    )
    supported_ioc_types = ["domain"]
    homepage = "https://azmap.dev/"
    free_tier = "keyless, no account"

    async def analyze(self, session, ioc_type, value, keys):
        raw = await _azmap_lookup(session, value)
        return AnalysisResult.from_legacy_dict(raw or {}, ioc_type, value)


register(AzmapAnalyzer)
