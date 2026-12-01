"""Response parsers for `agents.enrichment`.

Pulled out of the 3,443-line `enrichment.py` so the main module can
focus on orchestration (the _get/_post HTTP layer + the enrich_*
public coroutines + run_enrichment). Every function in this file is
a PURE normalizer: takes an HTTP response blob (dict / Exception),
returns a flat human-readable dict with a stable field set. No shared
module-level state. No side effects.

Public contract (what enrichment.py re-imports from here):
  _humanise_exc, _safe, _err, _is_fail, _vt_top_labels,
  _p_abuse, _p_ipinfo, _p_vt_ip, _p_vt_domain, _p_vt_file, _p_vt_url,
  _p_otx, _p_whois, _p_pd, _p_wayback, _p_urlscan, _p_mb, _p_tf,
  _p_robtex, _p_hackertarget, _p_feodo, _p_censys

Every parser:
  - accepts an HTTP response (dict / list / Exception)
  - returns a flat human-readable dict
  - on failure returns {"error": "<reason>", "source": "<name>"}
  - adds a "verdict" field on data-bearing results when the source signal is strong
    enough to call it (MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN)
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional

import aiohttp

_log = logging.getLogger("recon.enrichment.parsers")


# ─── Error / shape helpers ────────────────────────────────────────────────

def _humanise_exc(e: BaseException) -> str:
    """aiohttp's default str() leaks `0, message='', url=URL(...)` which is
    meaningless in a user-visible 'error' field. Map common exception
    types to a short phrase, fall back to the exception class name."""
    if isinstance(e, asyncio.TimeoutError):
        return "request timed out"
    if isinstance(e, getattr(aiohttp, "TooManyRedirects", ())):
        return "too many redirects"
    if isinstance(e, getattr(aiohttp, "InvalidURL", ())):
        return "URL is malformed"
    if isinstance(e, getattr(aiohttp, "ClientConnectorError", ())):
        return "could not connect (DNS or refused)"
    if isinstance(e, getattr(aiohttp, "ServerDisconnectedError", ())):
        return "server closed the connection"
    if isinstance(e, getattr(aiohttp, "ClientPayloadError", ())):
        return "malformed response body"
    if isinstance(e, getattr(aiohttp, "ClientResponseError", ())):
        s = getattr(e, "status", 0) or 0
        m = getattr(e, "message", "") or ""
        if s > 0:
            return f"HTTP {s}" + (f" ({m})" if m else "")
        return "server returned an empty or malformed response"
    msg = str(e).strip()
    if (not msg
            or msg.startswith("0, message=")
            or "message='', url=URL(" in msg):
        cls = type(e).__name__
        return (cls.replace("Error", " error")
                   .replace("Exception", " exception")
                   .strip().lower()) or "unknown error"
    return msg[:200]


def _safe(d, *keys, default=None):
    try:
        for k in keys:
            d = d[k]
        return d
    except Exception:
        return default


def _err(source: str, reason) -> dict:
    # Plain `str(None)` produces the literal 'None' which the frontend
    # renders as "error: None" - meaningless to an analyst. When the
    # source returned no data at all (reason is None), report it that
    # way so the source card can show the right empty state.
    if reason is None:
        return {"error": "no data", "source": source}
    if isinstance(reason, Exception):
        return {"error": _humanise_exc(reason), "source": source}
    # When the parser received a categorical-error dict from _get / _post
    # (circuit_open, auth_failed, rate_limited, timed_out, http_error,
    # unreachable), preserve BOTH the human-readable message AND the
    # error_type so the frontend can render the right translated phrasing
    # instead of stringifying the whole dict via Python repr (which
    # surfaces to the analyst as "{'error': 'circuit open...', 'error_type':
    # 'circuit_open', 'skipped': True}" - looks like a stack trace leak).
    if isinstance(reason, dict):
        inner_err = reason.get("error")
        out = {"source": source}
        if isinstance(inner_err, str) and inner_err.strip():
            out["error"] = inner_err.strip()
        else:
            out["error"] = "no data"
        if reason.get("error_type"):
            out["error_type"] = reason["error_type"]
        if reason.get("skipped"):
            out["skipped"] = True
        return out
    s = str(reason).strip()
    msg = s if s and s.lower() != "none" else "no data"
    return {"error": msg, "source": source}


def _is_fail(r) -> bool:
    return isinstance(r, Exception) or not isinstance(r, (dict, list)) or (
        isinstance(r, dict) and "error" in r and "source" not in r
    )


def _vt_top_labels(attrs: dict) -> list:
    """Pull the most specific detection labels from VT analysis results."""
    results = (attrs.get("last_analysis_results") or {})
    labels = []
    for engine, info in results.items():
        if isinstance(info, dict) and info.get("category") == "malicious":
            lbl = info.get("result")
            if lbl and lbl not in labels:
                labels.append(lbl)
        if len(labels) >= 5:
            break
    return labels


# ─── Per-source parsers ──────────────────────────────────────────────────

def _p_abuse(r):
    if _is_fail(r):
        return _err("abuseipdb", r)
    d = _safe(r, "data", default={}) or {}
    score = d.get("abuseConfidenceScore") or 0
    out = {
        "abuseScore":     score,
        "totalReports":   d.get("totalReports"),
        "country":        d.get("countryCode"),
        "isp":            d.get("isp"),
        "usageType":      d.get("usageType"),
        "lastReportedAt": d.get("lastReportedAt"),
        "isWhitelisted":  d.get("isWhitelisted"),
        "domain":         d.get("domain"),
        "hostnames":      (d.get("hostnames") or [])[:5],
    }
    # Recent 5 reports - categories + reporter country (per spec §3)
    reports = (d.get("reports") or [])[:5]
    if reports:
        out["recent_reports"] = [
            {
                "reportedAt":      x.get("reportedAt"),
                "categories":      x.get("categories"),
                "reporterCountry": x.get("reporterCountryCode"),
                "comment":         (x.get("comment") or "")[:140],
            }
            for x in reports
        ]
    # Flag same-day IP activity (first/last reported within 24 h is high signal)
    last = d.get("lastReportedAt")
    if last:
        try:
            ts = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
            hours = (datetime.now(timezone.utc) - ts).total_seconds() / 3600
            if hours < 24:
                out["recent_activity"] = {"hours_since_last_report": round(hours, 1),
                                          "is_active_today": True}
            elif hours < 168:
                out["recent_activity"] = {"hours_since_last_report": round(hours, 1),
                                          "is_active_this_week": True}
        except Exception:
            pass
    # Source-level verdict - aligned with AbuseIPDB's own published
    # guidance so the verdict we show matches the colour / severity the
    # AbuseIPDB site uses for the same score.
    reports = d.get("totalReports") or 0
    if score >= 75:
        out["verdict"] = "MALICIOUS"
    elif score >= 25:
        out["verdict"] = "SUSPICIOUS"
    elif score == 0 and reports == 0:
        out["verdict"] = "CLEAN"
    else:
        out["verdict"] = "UNKNOWN"
    return out


def _p_ipinfo(r):
    if _is_fail(r):
        return _err("ipinfo", r)
    return {"org": r.get("org"), "country": r.get("country"), "city": r.get("city"),
            "region": r.get("region"), "loc": r.get("loc"), "hostname": r.get("hostname"),
            "asn": (r.get("org") or "").split(" ")[0] if (r.get("org") or "").startswith("AS") else None}


def _p_vt_ip(r):
    if _is_fail(r):
        return _err("virustotal", r)
    attrs = _safe(r, "data", "attributes", default={}) or {}
    s = attrs.get("last_analysis_stats") or {}
    mal = s.get("malicious") or 0
    out = {
        "malicious":      mal,
        "suspicious":     s.get("suspicious"),
        "harmless":       s.get("harmless"),
        "undetected":     s.get("undetected"),
        "reputation":     attrs.get("reputation"),
        "country":        attrs.get("country"),
        "as_owner":       attrs.get("as_owner"),
        "asn":            attrs.get("asn"),
        "network":        attrs.get("network"),
        "last_analysis":  attrs.get("last_analysis_date"),
        "top_labels":     _vt_top_labels(attrs),
    }
    out["verdict"] = "MALICIOUS" if mal > 5 else "SUSPICIOUS" if mal >= 1 else "CLEAN" if (s.get("harmless") or 0) > 0 else "UNKNOWN"
    return out


def _p_vt_domain(r):
    if _is_fail(r):
        return _err("virustotal", r)
    attrs = _safe(r, "data", "attributes", default={}) or {}
    s = attrs.get("last_analysis_stats") or {}
    mal = s.get("malicious") or 0
    out = {
        "malicious":         mal,
        "suspicious":        s.get("suspicious"),
        "harmless":          s.get("harmless"),
        "undetected":        s.get("undetected"),
        "reputation":        attrs.get("reputation"),
        "categories":        attrs.get("categories"),
        "creation_date":     attrs.get("creation_date"),
        "last_modification": attrs.get("last_modification_date"),
        "last_dns_records":  [d.get("value") for d in (attrs.get("last_dns_records") or [])[:5]],
        "top_labels":        _vt_top_labels(attrs),
    }
    out["verdict"] = "MALICIOUS" if mal > 5 else "SUSPICIOUS" if mal >= 1 else "UNKNOWN"
    return out


def _p_vt_file(r):
    if _is_fail(r):
        return _err("virustotal", r)
    attrs = _safe(r, "data", "attributes", default={}) or {}
    s = attrs.get("last_analysis_stats") or {}
    mal = s.get("malicious") or 0
    families = attrs.get("popular_threat_classification") or {}
    out = {
        "malicious":           mal,
        "suspicious":          s.get("suspicious"),
        "harmless":            s.get("harmless"),
        "undetected":          s.get("undetected"),
        "name":                attrs.get("meaningful_name"),
        "type":                attrs.get("type_description"),
        "size":                attrs.get("size"),
        "first_submission":    attrs.get("first_submission_date"),
        "last_analysis":       attrs.get("last_analysis_date"),
        "reputation":          attrs.get("reputation"),
        "malware_family":      families.get("suggested_threat_label"),
        "family_categories":   [c.get("value") for c in (families.get("popular_threat_category") or [])][:3],
        "names":               (attrs.get("names") or [])[:5],
        "tags":                attrs.get("tags") or [],
        "top_labels":          _vt_top_labels(attrs),
    }
    out["verdict"] = "MALICIOUS" if mal > 5 else "SUSPICIOUS" if mal >= 1 else "UNKNOWN"
    return out


def _p_vt_url(r):
    if _is_fail(r):
        return _err("virustotal", r)
    attrs = _safe(r, "data", "attributes", default={}) or {}
    s = attrs.get("last_analysis_stats") or {}
    mal = s.get("malicious") or 0
    out = {
        "malicious":   mal,
        "suspicious":  s.get("suspicious"),
        "harmless":    s.get("harmless"),
        "undetected":  s.get("undetected"),
        "categories":  attrs.get("categories"),
        "last_analysis": attrs.get("last_analysis_date"),
        "title":       attrs.get("title"),
        "top_labels":  _vt_top_labels(attrs),
    }
    out["verdict"] = "MALICIOUS" if mal > 5 else "SUSPICIOUS" if mal >= 1 else "UNKNOWN"
    return out


def _p_otx(r):
    """Pulses + tags + adversaries + linked hashes from related malware samples."""
    if _is_fail(r):
        return _err("otx", r)
    pulses = (_safe(r, "pulse_info", "pulses") or [])
    tags = set()
    adversaries = set()
    related_hashes = set()
    for p in pulses[:10]:
        for t in (p.get("tags") or []):
            tags.add(t.lower())
        if p.get("adversary"):
            adversaries.add(p["adversary"])
        for h in (p.get("indicators") or [])[:5]:
            v = h.get("indicator") if isinstance(h, dict) else None
            t_ = h.get("type") if isinstance(h, dict) else None
            if v and t_ in ("FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256"):
                related_hashes.add(v)
    out = {
        "pulseCount":     _safe(r, "pulse_info", "count") or len(pulses),
        "relatedPulses":  [p.get("name") for p in pulses[:5]],
        "tags":           sorted(tags)[:15],
        "adversaries":    sorted(adversaries),
        "related_hashes": sorted(related_hashes)[:10],
    }
    if out["pulseCount"] >= 5 or adversaries:
        out["verdict"] = "SUSPICIOUS"
    return out


def _p_whois(r):
    if _is_fail(r):
        return _err("whois", r)
    # who-dat.as93.net response shape - pull the fields the frontend
    # source-card actually renders. age_days is derived here so the
    # WHOIS card and the URL-identity banner can both show domain age
    # without re-parsing the date string client-side.
    created = _safe(r, "domain", "created_date") or ""
    age_days = None
    if created:
        try:
            from datetime import datetime as _dt, timezone as _tz
            _s = created.replace("Z", "+00:00")
            _d = _dt.fromisoformat(_s)
            if _d.tzinfo is None:
                _d = _d.replace(tzinfo=_tz.utc)
            age_days = max(0, (_dt.now(_tz.utc) - _d).days)
        except Exception:
            age_days = None
    registrant_country = _safe(r, "registrant", "country") or _safe(r, "registrant", "country_code") or ""
    registrant_org = _safe(r, "registrant", "organization") or ""
    return {
        "registrar":          _safe(r, "registrar", "name"),
        "registrar_iana_id":  _safe(r, "registrar", "iana_id"),
        "registrant_org":     registrant_org,
        "registrant_country": registrant_country,
        "registrant_email":   _safe(r, "registrant", "email"),
        "created":            created,
        "updated":            _safe(r, "domain", "updated_date"),
        "expires":            _safe(r, "domain", "expiration_date"),
        "age_days":           age_days,
        "name_servers":       (r.get("nameservers") or _safe(r, "domain", "name_servers") or [])[:6],
        "status":             (_safe(r, "domain", "status") or [])[:5] if isinstance(_safe(r, "domain", "status"), list) else [],
        "privacy_protected":  bool(registrant_org.lower().startswith(
            ("privacy", "redacted", "withheld", "domains by proxy",
             "whoisguard", "data redacted"))),
    }


def _p_pd(r):
    # Pulsedive returns 200 OK with {"error": "Indicator not found."} when
    # the IOC isn't in their DB. That's a clean miss, not a source failure.
    if isinstance(r, dict) and isinstance(r.get("error"), str) \
            and "not found" in r["error"].lower() and "source" not in r:
        return {"risk": None, "verdict": "CLEAN",
                "note": "Not in Pulsedive database"}
    if _is_fail(r):
        return _err("pulsedive", r)
    risk = (r.get("risk") or "").lower()
    out = {
        "risk":         r.get("risk"),
        "risk_factor":  r.get("riskfactor"),
        "threats":      [t.get("name") for t in (r.get("threats") or [])[:5]],
        "feeds":        [f.get("name") for f in (r.get("feeds") or [])[:10]],
        "links":        [l.get("indicator") for l in (r.get("links") or [])[:8]],
        "manualrisk":   r.get("manualrisk"),
    }
    if risk in {"critical", "high"}:
        out["verdict"] = "MALICIOUS"
    elif risk in {"medium", "low"}:
        out["verdict"] = "SUSPICIOUS"
    return out


def _p_wayback(r):
    if _is_fail(r):
        return _err("wayback", "no wayback")
    snap = (r.get("archived_snapshots") or {}).get("closest") or {}
    if not snap.get("available"):
        return {"has_snapshots": False,
                "note": "Domain not in Wayback Machine - no history at all"}
    ts = snap.get("timestamp", "")
    formatted = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
    return {"has_snapshots":   True,
            "closest_snapshot": formatted,
            "snapshot_url":    snap.get("url"),
            "status":          snap.get("status")}


def _p_urlscan(r):
    if _is_fail(r):
        return _err("urlscan", r)
    hits = r.get("results") or []
    if not hits:
        return _err("urlscan", "No scans found")
    top = hits[0]
    v = (top.get("verdicts") or {}).get("overall") or {}
    page = top.get("page") or {}
    task = top.get("task") or {}
    out = {
        "malicious":     v.get("malicious"),
        "score":         v.get("score"),
        "tags":          v.get("tags") or [],
        "categories":    v.get("categories") or [],
        "screenshot":    task.get("screenshotURL"),
        "report_url":    task.get("reportURL"),
        "page_title":    page.get("title"),
        "page_url":      page.get("url"),
        "page_server":   page.get("server"),
        "page_country":  page.get("country"),
        "technologies":  [t.get("name") for t in (top.get("stats") or {}).get("technologies", [])][:8]
                          if isinstance((top.get("stats") or {}).get("technologies"), list) else [],
    }
    if v.get("malicious"):
        out["verdict"] = "MALICIOUS"
    elif (v.get("score") or 0) >= 50:
        out["verdict"] = "SUSPICIOUS"
    return out


def _p_mb(r):
    """MalwareBazaar - match = MALICIOUS per spec §3."""
    if _is_fail(r):
        return _err("malwarebazaar", r)
    if r.get("query_status") != "ok":
        return {"queryStatus": r.get("query_status")}
    d = (r.get("data") or [{}])[0]
    return {
        "malwareName":    d.get("signature"),
        "malware_family": d.get("signature"),
        "tags":           d.get("tags"),
        "fileType":       d.get("file_type"),
        "fileSize":       d.get("file_size"),
        "firstSeen":      d.get("first_seen"),
        "lastSeen":       d.get("last_seen"),
        "delivery_method": d.get("delivery_method"),
        "yara_rules":     [y.get("rule_name") for y in (d.get("yara_rules") or [])][:5],
        "verdict":        "MALICIOUS",
    }


def _p_tf(r):
    """ThreatFox - match = MALICIOUS per spec §3."""
    if _is_fail(r):
        return _err("threatfox", r)
    if r.get("query_status") != "ok":
        return {"queryStatus": r.get("query_status")}
    d = (r.get("data") or [{}])[0]
    return {
        "malware":        d.get("malware_printable"),
        "malware_family": d.get("malware_printable"),
        "ioc_type":       d.get("ioc_type"),
        "threat_type":    d.get("threat_type"),
        "confidence":     d.get("confidence_level"),
        "first_seen":     d.get("first_seen"),
        "last_seen":      d.get("last_seen"),
        "tags":           d.get("tags") or [],
        "verdict":        "MALICIOUS",
    }


def _p_robtex(r):
    """Robtex free IP/domain lookup - passive DNS + ASN."""
    if _is_fail(r):
        return _err("robtex", r)
    return {
        "asn":        r.get("as"),
        "asnName":    r.get("asname"),
        "country":    r.get("country"),
        "bgproute":   r.get("bgproute"),
        "active_dns": [d.get("o") for d in (r.get("act") or [])[:10]],
        "passive_dns": [d.get("o") for d in (r.get("pas") or [])[:10]],
    }


def _p_hackertarget(r):
    """HackerTarget reverse IP / ASN lookup - plain text lines."""
    if isinstance(r, Exception):
        return _err("hackertarget", r)
    if isinstance(r, dict) and "raw" in r:
        text = r["raw"]
    elif isinstance(r, str):
        text = r
    else:
        return _err("hackertarget", "unexpected format")
    if "API count exceeded" in text or "error" in text.lower()[:60]:
        return _err("hackertarget", text[:120])
    rows = [l.strip() for l in text.splitlines() if l.strip()]
    return {"record_count": len(rows), "rows": rows[:25]}


# Module-level import - feeds_loader is part of our own backend, so a
# missing import is a hard bug, not a runtime degradation case. Importing
# inside the function silently masked the historical case where
# check_feodo didn't exist; now-fixed but moved out so a future regression
# fails loudly at startup instead of one analysis at a time.
from intel.feeds_loader import check_feodo as _check_feodo


def _p_feodo(ip: str) -> dict:
    """Local Feodo Tracker match. Match = MALICIOUS."""
    try:
        hit = _check_feodo(ip)
        if hit:
            return {**hit, "verdict": "MALICIOUS"}
    except Exception as _e:
        _log.debug("feodo lookup failed for %s: %s", ip, _e)
    return {}


def _p_censys(r):
    """Censys host view - handles BOTH the legacy search.censys.io/v2
    response shape and the new api.platform.censys.io/v3 shape.
    The v2 response puts host fields at `result.<field>`; the v3
    Platform response wraps them one deeper at `result.resource.<field>`.
    Field names are the same once you reach the resource level."""
    if _is_fail(r):
        return _err("censys", r)
    res = (r.get("result") or {})
    # Platform v3 wraps the host data under 'resource'; legacy v2 puts
    # the fields directly on result. Detect and unwrap.
    if isinstance(res.get("resource"), dict):
        res = res["resource"]
    services = []
    for s in (res.get("services") or [])[:15]:
        services.append({
            "port":     s.get("port"),
            "transport": s.get("transport_protocol"),
            "service":  s.get("service_name"),
            "product":  _safe(s, "software", 0, "product") or _safe(s, "_decoded"),
            "banner":   (s.get("banner") or "")[:160] or None,
        })
    cert = None
    tls = next((s.get("tls") for s in (res.get("services") or []) if s.get("tls")), None)
    if tls:
        leaf = (tls.get("certificates") or {}).get("leaf_data") or {}
        cert = {
            "subject": _safe(leaf, "subject_dn"),
            "issuer":  _safe(leaf, "issuer_dn"),
            "sha256":  leaf.get("fingerprint_sha256"),
            "expires": _safe(leaf, "validity", "end"),
        }
    asys = res.get("autonomous_system") or {}
    loc = res.get("location") or {}
    return {
        "services":    services,
        "ssl_cert":    cert,
        "asn":         asys.get("asn"),
        "asn_name":    asys.get("name"),
        "bgp_prefix":  asys.get("bgp_prefix"),
        "country":     loc.get("country") or loc.get("country_code"),
        "city":        loc.get("city"),
        "last_updated": res.get("last_updated_at") or res.get("last_observed_at"),
        "os":          _safe(res, "operating_system", "product"),
    }
