/* SourceList.jsx - extracted from App.js (lines 1425-2945).
 *
 * Owns the TI-source-row renderer. Two exports:
 *   - SourceVerdict - a single colour-coded source row (used by
 *     PerIndicatorList + any surface that wants to echo one source).
 *   - ocSources     - the big dispatch table that turns an enrichment
 *     blob into an array of {source, label, color} rows. Previously
 *     a file-local _ocSources function in App.js; renamed on export
 *     to drop the leading underscore but kept otherwise identical.
 *
 * No behaviour changes. Pure code reorg so App.js shrinks from
 * 6,633 lines to ~5,100, and this file is the one to touch when a
 * new TI source wants a bespoke row.
 */
import React from 'react';
import { Box, Typography } from '@mui/material';
import { alpha as muiAlpha } from '@mui/material/styles';
import { ArrowUpRight } from 'lucide-react';
import { sourceUrl } from '../sourceUrls';


export function SourceVerdict({ source, label, color = '#00b4d8', ioc, iocType }) {
  const href = sourceUrl(source, ioc, iocType);
  const labelEl = href ? (
    <Box
      component="a"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={`Open ${source} for ${ioc}`}
      sx={{
        display: 'inline-flex', alignItems: 'center', gap: 0.375,
        fontSize: 10, fontWeight: 600,
        color: 'primary.main',
        textTransform: 'uppercase', letterSpacing: '0.06em',
        textDecoration: 'none', cursor: 'pointer',
        transition: 'color 0.15s ease',
        // Show the link affordance only on the row's hover - keeps the
        // resting state clean, makes the icon a directional cue when the
        // analyst is scanning.
        '& .recon-src-arrow': {
          opacity: 0, transform: 'translate(-2px, 1px)',
          transition: 'opacity 0.15s ease, transform 0.15s ease',
        },
        '&:hover': {
          color: 'primary.light',
          textDecoration: 'underline',
          '& .recon-src-arrow': { opacity: 1, transform: 'translate(0, 1px)' },
        },
      }}
    >
      {source}
      <ArrowUpRight className="recon-src-arrow" size={10}/>
    </Box>
  ) : (
    <Typography sx={{
      fontSize: 10, color: 'text.tertiary',
      textTransform: 'uppercase', letterSpacing: '0.06em',
      fontWeight: 600,
    }}>
      {source}
    </Typography>
  );
  return (
    <Box sx={{
      display: 'grid', gridTemplateColumns: '110px 1fr',
      gap: 1, py: 0.625, alignItems: 'baseline',
      borderRadius: '3px',
      px: 0.5, mx: -0.5,
      transition: 'background-color 0.12s ease',
      '&:hover': { backgroundColor: muiAlpha('#ffffff', 0.025) },
    }}>
      {labelEl}
      <Box>
        <Typography sx={{
          fontSize: 11, color, lineHeight: 1.5,
          fontFamily: '"JetBrains Mono", monospace',
          // break-word respects word boundaries for natural prose (OTX pulse
          // names, AI summaries) but still breaks long unbroken tokens
          // (hashes, URLs) when they don't fit the column.
          wordBreak: 'break-word',
          overflowWrap: 'anywhere',
        }}>
          {label}
        </Typography>
      </Box>
    </Box>
  );
}

// Pull a normalized list of {source, label, color} entries from the
// per-IOC enrichment payload. Each TI source that returned something
// useful contributes one row; sources that errored or had nothing to
// say are skipped. The label is what the analyst reads at a glance.
export function ocSources(result, ioc, type) {
  const enr = result?.enrichments || {};
  // Backend emits ioc_type as 'ip' | 'domain' | 'url' | 'file' (file for
  // hashes - historical name). The enrichment buckets are plural; map
  // each ioc_type to its bucket. Falls through to a no-op for unknown
  // types so the row stays clickable-but-empty rather than crashing.
  const bucket =
      type === 'ip'     ? enr.ips
    : type === 'domain' ? enr.domains
    : type === 'hash'   ? enr.hashes
    : type === 'file'   ? enr.hashes
    : type === 'url'    ? enr.urls
    : type === 'email'  ? enr.emails
    : type === 'cve'    ? enr.cves
    : type === 'crypto' ? enr.crypto
    : type === 'phone'  ? enr.phones
    : null;
  const d = bucket?.[ioc] || {};
  const out = [];
  const red = '#EE3838', orange = '#E6700F', yellow = '#E1B823',
        green = '#16AD34', cyan = '#00b4d8', tert = '#9aa3b8';

  // VirusTotal - show ratio + popular family/name when available.
  if (d.virustotal && !d.virustotal.error) {
    const v = d.virustotal;
    const mal = v.malicious ?? 0;
    const susp = v.suspicious ?? 0;
    const total = (v.harmless ?? 0) + (v.undetected ?? 0) + mal + susp;
    const flagged = mal + susp;
    if (total) {
      const c = mal >= 5 ? red : mal >= 1 ? orange : susp >= 3 ? yellow : green;
      const extra = v.name ? ` · ${v.name}` : v.popular_family ? ` · ${v.popular_family}` : '';
      const why =
          mal >= 5 ? 'High-confidence malicious: 5+ AV engines independently flagged this indicator.'
        : mal >= 1 ? 'Partial AV detection - at least one engine flagged this. Cross-check before acting.'
        : susp >= 3 ? 'No malicious detection, but several engines flagged suspicious behaviour.'
        :            'No AV engine flagged this indicator (clean by consensus).';
      out.push({ source: 'VirusTotal', label: `${flagged}/${total} flagged${extra}`, color: c, why });
    } else if (v.reputation != null) {
      out.push({ source: 'VirusTotal', label: `reputation ${v.reputation}`,
                 color: v.reputation < 0 ? orange : tert,
                 why: 'Community reputation score (-100 = malicious, +100 = trusted).' });
    }
  }

  // AbuseIPDB - abuse confidence %.
  if (d.abuseipdb && !d.abuseipdb.error) {
    const a = d.abuseipdb;
    const score = a.abuseScore ?? a.abuse_confidence ?? null;
    if (score != null) {
      const c = score >= 75 ? red : score >= 25 ? orange : score > 0 ? yellow : green;
      const reports = a.totalReports ? ` · ${a.totalReports} reports` : '';
      const why =
          score >= 75 ? 'Confirmed abuser. AbuseIPDB ≥75% means multiple admins have reported this IP for attacks; safe to block.'
        : score >= 25 ? 'Recent abuse reports but not yet conclusive - verify ASN / recent activity before blocking.'
        : score > 0  ? 'A small number of historical reports - likely noise, but cross-check with other sources.'
        :              'No abuse reports on file - IP is not currently flagged by AbuseIPDB.';
      out.push({ source: 'AbuseIPDB', label: `${score}% confidence${reports}`, color: c, why });
    }
  }

  // MISP feeds - community-curated hash matches (CIRCL OSINT / DigitalSide /
  // Botvrij). A hit here means the hash is in a published MISP event, which
  // is high-signal corroborating evidence.
  if (d.misp_feeds && d.misp_feeds.matched_feeds?.length > 0) {
    const feeds = d.misp_feeds.matched_feeds.slice(0, 3).join(', ');
    out.push({ source: 'MISP Feeds',
               label: `matched in ${feeds}`, color: red,
               why: 'Indicator is in published MISP community events. High-signal corroboration of malicious intent.' });
  }

  // OTX - pulse count + a top pulse name when present. Even when the
  // count is 0 we still emit a row so the analyst sees that OTX WAS
  // queried and confirmed no community attribution; without this, the
  // common case (no hits) makes OTX silently disappear from the source
  // list and people think the integration is broken.
  if (d.otx && !d.otx.error) {
    const pulses = d.otx.pulseCount ?? d.otx.pulse_count ?? 0;
    if (pulses > 0) {
      const top = (d.otx.relatedPulses || d.otx.pulses || [])[0];
      // Cap the pulse-name suffix at 140 chars and cut at the nearest word
      // boundary so it never truncates mid-word ('… Enemy of the State: Order
      // in the C' was the analyst complaint). The container wraps to a second
      // line so 140 still fits cleanly.
      const _trunc = (s, max) => {
        if (!s || s.length <= max) return s || '';
        const cut = s.slice(0, max);
        const sp  = cut.lastIndexOf(' ');
        return (sp > max * 0.6 ? cut.slice(0, sp) : cut) + '…';
      };
      const topStr = top ? _trunc(String(top), 140) : '';
      const why =
          pulses >= 20 ? `Listed in ${pulses} AlienVault OTX community threat-intel pulses - broadly recognised as a known-bad indicator.`
        : pulses >= 5  ? `Listed in ${pulses} OTX pulses - multiple researchers have correlated this with malicious activity.`
        :                `Listed in ${pulses} OTX pulse${pulses === 1 ? '' : 's'} - emerging signal; review the pulse context.`;
      out.push({ source: 'OTX',
                 label: `${pulses} pulse${pulses === 1 ? '' : 's'}${topStr ? ` · ${topStr}` : ''}`,
                 color: pulses >= 5 ? red : pulses >= 1 ? orange : tert, why });
    } else {
      out.push({ source: 'OTX',
                 label: 'no community pulses for this indicator',
                 color: tert,
                 why: 'AlienVault OTX queried but no researcher has tagged this indicator in a public pulse.' });
    }
  }

  // Maltiverse - classification + tags.
  if (d.maltiverse && !d.maltiverse.error) {
    const m = d.maltiverse;
    const cls = m.classification || '';
    if (cls && cls !== 'neutral') {
      const c = /malicious/i.test(cls) ? red
              : /suspicious/i.test(cls) ? orange
              : /benign/i.test(cls) ? green : tert;
      const tags = (m.tag || []).slice(0, 3).join(', ');
      const why =
          /malicious/i.test(cls)  ? 'Maltiverse confirms this indicator is malicious; tags surface the specific category (e.g. tor, botnet, banker).'
        : /suspicious/i.test(cls) ? 'Maltiverse flagged this indicator as suspicious - partial signal; review tags for context.'
        : /benign/i.test(cls)     ? 'Maltiverse confirms this indicator is benign or on a known-good list.'
        :                            'Maltiverse has classification data for this indicator; tags surface the category.';
      out.push({ source: 'Maltiverse', label: `${cls}${tags ? ` · ${tags}` : ''}`, color: c, why });
    }
  }

  // ThreatFox - malware family + first seen.
  if (d.threatfox && !d.threatfox.error) {
    const t = d.threatfox;
    const malware = t.malware || t.malware_alias || '';
    if (malware) {
      const seen = t.first_seen ? ` · first seen ${String(t.first_seen).slice(0,10)}` : '';
      out.push({ source: 'ThreatFox', label: `${malware}${seen}`, color: red,
                 why: 'abuse.ch ThreatFox tracks active malware C2 / payload IOCs in near-real-time. A hit means this indicator is currently in use by the named family.' });
    }
  }

  // MalwareBazaar - file-family lookup (hashes).
  if (d.malwarebazaar && !d.malwarebazaar.error) {
    const mb = d.malwarebazaar;
    const family = mb.malwareName || mb.signature || mb.malware_family || '';
    if (family) out.push({ source: 'MalwareBazaar', label: family, color: red,
                           why: 'abuse.ch curates submitted malware samples with confirmed family attribution. A hit means analysts have studied and labelled this sample.' });
  }

  // URLScan - verdict + first scan.
  if (d.urlscan && !d.urlscan.error) {
    const u = d.urlscan;
    const verdict = u.verdict || u.score_verdict || '';
    if (verdict) {
      const c = /malicious/i.test(verdict) ? red
              : /suspicious/i.test(verdict) ? orange
              : /benign|safe/i.test(verdict) ? green : tert;
      const why =
          /malicious/i.test(verdict)  ? 'URLScan sandboxed this URL and flagged it malicious based on rendered content + network behaviour.'
        : /suspicious/i.test(verdict) ? 'URLScan saw suspicious indicators when it rendered this URL - review the screenshot.'
        : /benign|safe/i.test(verdict)? 'URLScan rendered this URL and found nothing suspicious.'
        :                                'URLScan has a prior public scan for this URL.';
      out.push({ source: 'URLScan.io', label: verdict, color: c, why });
    }
  }

  // Pulsedive - risk level.
  if (d.pulsedive && !d.pulsedive.error) {
    const p = d.pulsedive;
    const risk = p.risk || p.score_label || '';
    if (risk && risk !== 'none') {
      const c = /critical|high/i.test(risk) ? red
              : /medium|moderate/i.test(risk) ? orange
              : /low/i.test(risk) ? yellow : tert;
      out.push({ source: 'Pulsedive', label: `risk ${risk}`, color: c,
                 why: 'Pulsedive aggregates 50+ TI feeds. Risk level is the consensus assessment across all feeds carrying this indicator.' });
    }
  }

  // Spamhaus DBL - domain blocklist.
  if (d.spamhaus_dbl?.hit) {
    out.push({ source: 'Spamhaus DBL',
               label: `${d.spamhaus_dbl.verdict || 'listed'}${d.spamhaus_dbl.code ? ` · ${d.spamhaus_dbl.code}` : ''}`,
               color: red,
               why: 'On the Spamhaus Domain Block List. Used industry-wide for email + DNS filtering - high-confidence malicious.' });
  }

  // Criminal IP - inbound/outbound threat scoring.
  if (d.criminal_ip && !d.criminal_ip.error) {
    const cip = d.criminal_ip;
    const inb = cip.inbound_score, outb = cip.outbound_score;
    if (inb || outb) {
      const worst = [inb, outb].find(s => s === 'critical' || s === 'dangerous')
                 || [inb, outb].find(s => s === 'moderate')
                 || inb || outb;
      const c = /critical|dangerous/i.test(worst) ? red
              : /moderate/i.test(worst)           ? orange
              : /low/i.test(worst)                ? yellow
              : /safe/i.test(worst)               ? green : tert;
      const flags = [];
      if (cip.is_tor) flags.push('TOR');
      if (cip.is_vpn || cip.is_anonymous_vpn) flags.push('VPN');
      if (cip.is_proxy) flags.push('proxy');
      if (cip.is_scanner) flags.push('scanner');
      out.push({
        source: 'Criminal IP',
        label: `inbound ${inb || '?'} · outbound ${outb || '?'}${flags.length ? ` · ${flags.join(', ')}` : ''}`,
        color: c,
        why: 'Inbound = attacks targeting this IP; outbound = attacks originating from it. Anonymity flags (TOR/VPN/proxy) indicate the IP hides its true origin.',
      });
    }
  }

  // IPInfo - ASN + country + org. Always has data for any public IP,
  // so always render a row (was being queried but never surfaced).
  if (d.ipinfo && !d.ipinfo.error && (d.ipinfo.country || d.ipinfo.asn || d.ipinfo.org)) {
    const i = d.ipinfo;
    const bits = [];
    if (i.country) bits.push(i.country);
    if (i.city)    bits.push(i.city);
    if (i.org)     bits.push(i.org);
    else if (i.asn) bits.push(i.asn);
    out.push({ source: 'IPInfo', label: bits.join(' · ') || 'no geo data',
               color: tert,
               why: 'Geolocation + ASN (autonomous system) ownership. Not a threat verdict; useful for spotting impossible-travel or unexpected hosting providers.' });
  }

  // Censys - open ports / services / certs on the host. The backend
  // returns services as an array of dicts {port, transport, service,
  // product, banner}; pull just the port numbers for the label.
  if (d.censys && !d.censys.error) {
    const c = d.censys;
    const portNums = (c.services || []).slice(0, 8)
      .map(s => (typeof s === 'object' ? s.port : s))
      .filter(p => p != null);
    const meta = [];
    if (c.country) meta.push(c.country);
    if (portNums.length) meta.push(`ports ${portNums.join(', ')}`);
    if (meta.length) {
      out.push({ source: 'Censys', label: meta.join(' · '), color: tert,
                 why: 'Censys continuously scans the public internet. Open ports show what services the host exposes - Tor relay ports (9001-9004), open SMB, exposed databases, etc. all tell you what the host actually does.' });
    }
  }

  // Robtex - ASN + passive DNS summary. Parser key is `asnName` (camel),
  // not `as_name` - the snake-case version never existed, which silently
  // dropped the org name from the label.
  if (d.robtex && !d.robtex.error && (d.robtex.asn || d.robtex.asnName)) {
    const r = d.robtex;
    const lbl = [r.asnName, r.asn ? `AS${r.asn}` : null, r.bgproute].filter(Boolean).join(' · ');
    if (lbl) out.push({ source: 'Robtex', label: lbl, color: tert,
                        why: 'ASN ownership + BGP route. Tells you who runs the network. Bulletproof / abuse-tolerant hosters tend to show up repeatedly across malicious investigations.' });
  }

  // Hackertarget - reverse-IP (other hostnames on the same IP). The
  // backend parser returns `rows` + `record_count`; was checking the
  // wrong field name and the row never rendered.
  if (d.hackertarget && !d.hackertarget.error) {
    const n = d.hackertarget.record_count
              ?? (d.hackertarget.rows || []).length
              ?? 0;
    if (n > 0) {
      out.push({ source: 'Hackertarget',
                 label: `${n} hostname${n === 1 ? '' : 's'} share this IP`,
                 color: tert,
                 why: 'Reverse-DNS: other hostnames currently pointing at this IP. Many = shared hosting (lower attribution value); few or one = dedicated (higher attribution value).' });
    }
  }

  // ProxyCheck - VPN / proxy / Tor / hosting-IP classification. Backend
  // queries proxycheck.io when PROXYCHECK_KEY is configured; parser
  // returns {proxy, type, provider, country, asn, risk}. Was being
  // queried but had no UI emitter, so the data never reached the
  // analyst.
  if (d.proxycheck && !d.proxycheck.error) {
    const p = d.proxycheck;
    if (p.proxy || (p.risk != null && p.risk > 0)) {
      const t = (p.type || 'proxy').toUpperCase();
      const c = (p.risk || 0) >= 66 || t === 'TOR' ? red
              : (p.risk || 0) >= 33 || t === 'VPN' ? orange
              :                                      yellow;
      const bits = [t];
      if (p.provider) bits.push(p.provider);
      if (p.risk != null) bits.push(`risk ${p.risk}/100`);
      out.push({
        source: 'ProxyCheck',
        label: bits.join(' · '),
        color: c,
        why: 'IP is identified as VPN / proxy / Tor exit / hosting infrastructure. Anonymity infrastructure hides the true origin; legitimate user traffic from these IPs is rare in enterprise contexts.',
      });
    }
  }

  // Feodo Tracker - abuse.ch active-C2 list match.
  if (d.feodo_tracker && d.feodo_tracker.hit) {
    out.push({ source: 'Feodo Tracker',
               label: 'on active C2 list', color: red,
               why: 'abuse.ch maintains a curated list of active botnet C2 servers (Emotet, Dridex, TrickBot, QakBot). A hit means active malicious infrastructure - block immediately.' });
  }

  // ip-api.com keyless geolocation fallback. Only populated when
  // IPInfo was missing or errored out - so the row explicitly says
  // "fallback" to make it clear which source produced the location.
  if (d.ip_api && d.ip_api.found) {
    const i = d.ip_api;
    const bits = [];
    if (i.country) bits.push(i.country);
    if (i.city)    bits.push(i.city);
    if (i.org)     bits.push(i.org);
    else if (i.asn) bits.push(i.asn);
    out.push({
      source: 'ip-api',
      label:  bits.join(' . ') || 'no geo data',
      color:  tert,
      why:    'ip-api.com keyless geolocation (fallback when IPInfo is unset / rate-limited). Same shape as IPInfo so the Map tab works without any API key.',
    });
  }

  // ThreatCluster per-IOC cluster lookup (keyless REST, 7-day window).
  // Hits carry threat-actor / malware-family attribution tags.
  if (d.threatcluster && d.threatcluster.found) {
    const t = d.threatcluster;
    const bits = [];
    if (t.cluster_count) bits.push(`${t.cluster_count} cluster${t.cluster_count !== 1 ? 's' : ''}`);
    if ((t.families || []).length) bits.push(t.families.join(', '));
    else if ((t.actors || []).length) bits.push(t.actors.join(', '));
    else if ((t.cluster_titles || []).length) bits.push(t.cluster_titles[0]);
    if ((t.categories || []).length) bits.push(t.categories.slice(0, 2).join(', '));
    out.push({
      source: 'ThreatCluster',
      label:  bits.join(' . '),
      color:  t.cluster_count >= 3 ? red : orange,
      why:    'ThreatCluster clustered threat reporting - groups related incidents by actor / family / campaign. Multiple clusters = sustained activity.',
    });
  }

  // ThreatCluster public feed (ingestor cache). Dim row - the per-IOC
  // lookup above is higher-signal; this just says "also on the 30-day
  // feed" for corroboration.
  if (d.threatcluster_feed && d.threatcluster_feed.found && !d.threatcluster?.found) {
    out.push({
      source: 'ThreatCluster feed',
      label:  'on public 30-day blocklist',
      color:  yellow,
      why:    'Appears on ThreatCluster\'s public 30-day IOC blocklist. Lower-signal than the per-IOC cluster lookup but useful corroboration when the cluster window has rolled past.',
    });
  }

  // BGPv6.com keyless BGP + RPKI lookup. Different signal set from
  // Robtex - adds RPKI-validity which Robtex doesn't surface.
  if (d.bgpv6 && d.bgpv6.found) {
    const b = d.bgpv6;
    const bits = [];
    if (b.prefix) bits.push(b.prefix);
    if (b.asn) bits.push(`AS${b.asn}${b.asn_name ? ' ' + b.asn_name : ''}`);
    if (b.rpki_status && b.rpki_status !== 'unknown' && b.rpki_status !== 'notfound') {
      bits.push(`RPKI ${b.rpki_status}`);
    }
    if (bits.length) {
      const c = b.rpki_status === 'invalid' ? red : tert;
      out.push({
        source: 'BGPv6',
        label:  bits.join(' . '),
        color:  c,
        why:    b.rpki_status === 'invalid'
          ? 'RPKI-invalid prefix: the ASN announcing this prefix doesn\'t match the Route Origin Authorization. Hijack indicator - worth checking who legitimately owns the prefix.'
          : 'Prefix + origin ASN + RPKI validity. BGPView successor (that service shut down Nov 2025). Independent of Robtex so useful cross-check for ASN attribution.',
      });
    }
  }

  // Crowdsec community blocklist (populated by the crowdsec ingestor).
  // A hit means the IP has been reported by community sensors in the
  // last 24h. Reports are scenario-attributed (ssh-bf, http-probing,
  // credential-stuffing, etc.) when the paid CTI feed is configured.
  if (d.crowdsec && d.crowdsec.found) {
    const c = d.crowdsec;
    const bits = [];
    if ((c.scenarios || []).length) bits.push(c.scenarios.slice(0, 3).join(', '));
    if (c.attack_count) bits.push(`${c.attack_count} reports`);
    if (c.first_seen) bits.push(`first seen ${String(c.first_seen).slice(0, 10)}`);
    out.push({
      source: 'Crowdsec',
      label:  bits.length ? bits.join(' . ') : 'on community blocklist',
      color:  orange,
      why:    'Crowdsec community sensors reported this IP for malicious behaviour in the last 24h. Scenario tags show WHAT it was reported for (ssh brute, http probing, credential stuffing, exploit attempts).',
    });
  }

  // Local offline feeds (firehol / ipsum / phishing.db). High-signal
  // when matched, so surface even though the source name is generic.
  if (d.local_feeds && d.local_feeds.hit) {
    out.push({ source: 'Local feeds',
               label: d.local_feeds.source || 'matched offline blocklist',
               color: red,
               why: 'Matched a public threat-intel blocklist (firehol / ipsum / phishing-db). The source name shows which list; appearing on multiple lists raises confidence.' });
  }

  // URLhaus URL hit - abuse.ch malware-distribution database.
  if (d.urlhaus_url && !d.urlhaus_url.error) {
    const u = d.urlhaus_url;
    out.push({
      source: 'URLhaus',
      label: `${u.threat || 'malware-distribution'}${u.url_status ? ` · ${u.url_status}` : ''}`,
      color: red,
      why: 'abuse.ch URLhaus tracks live malware-distribution URLs. A hit means this URL has served (or is currently serving) malware. URL status shows whether the URL is still live.',
    });
  }

  // URLhaus payload hit - same database, payload (hash) endpoint.
  if (d.urlhaus_payload && !d.urlhaus_payload.error) {
    const u = d.urlhaus_payload;
    out.push({
      source: 'URLhaus payload',
      label: `${u.signature || 'malware'}${u.url_count ? ` · ${u.url_count} URLs` : ''}`,
      color: red,
      why: 'This hash has been distributed via URLs tracked by URLhaus. URL count = how many distinct URLs have served this payload (higher = more widespread campaign).',
    });
  }

  // CIRCL hashlookup - three branches: known-good (NSRL hit), known-bad
  // (CIRCL explicitly flags it, e.g. EICAR), or just-known (metadata
  // present but no verdict attached). Trust is provenance confidence on
  // the metadata, not a clean/dirty signal - high trust on a malicious
  // sample still means malicious.
  if (d.circl_hashlookup && !d.circl_hashlookup.error) {
    const h = d.circl_hashlookup;
    if (h.verdict === 'CLEAN') {
      out.push({
        source: 'CIRCL hashlookup',
        label: `known-good${h.ProductName ? ` · ${h.ProductName}` : ''}${h.FileName ? ` · ${h.FileName}` : ''}`,
        color: green,
        why: 'Hash is in the NIST National Software Reference Library (NSRL) - confirmed legitimate software. Safe to dismiss as a false positive.',
      });
    } else if (h.known_malicious) {
      out.push({
        source: 'CIRCL hashlookup',
        label: `known-malicious${h.FileName ? ` · ${h.FileName}` : ''}`,
        color: red,
        why: 'CIRCL explicitly flags this hash as known-malicious - independent corroboration alongside VT / MalwareBazaar.',
      });
    } else if (h.trust != null) {
      // Trust ≥80 + a filename means CIRCL recognises the file by name
      // from a curated source. That's identifier context, not a clean
      // signal - verdict still depends on VT / MalwareBazaar.
      const named = h.trust >= 80 && h.FileName;
      out.push({
        source: 'CIRCL hashlookup',
        label: `trust ${h.trust}${h.FileName ? ` · ${h.FileName}` : ''}`,
        color: tert,
        why: named
          ? 'CIRCL recognises this file by name from a curated source. Useful identifier context - verdict still depends on VirusTotal / MalwareBazaar.'
          : 'CIRCL has metadata for this hash but neither known-good nor known-bad. Cross-check with VirusTotal / MalwareBazaar.',
      });
    }
  }

  // Team Cymru Malware Hash Registry - DNS-based hash reputation. Backend
  // returns first_seen + detection_pct only when MHR has the hash, so
  // presence is the hit signal (no .found field).
  if (d.team_cymru_mhr && !d.team_cymru_mhr.error) {
    const t = d.team_cymru_mhr;
    const fs = (t.first_seen || '').slice(0, 10);
    out.push({
      source: 'Team Cymru MHR',
      label: `first seen ${fs || '?'}${t.detection_pct != null ? ` · ${t.detection_pct}% AV consensus` : ''}`,
      color: red,
      why: 'Team Cymru tracks malware hashes seen in the wild + AV consensus. High % consensus across many engines = strong evidence the sample is malicious.',
    });
  }

  // OpenCTI - operator's own CTI instance. Backend's lookup_observable
  // returns {found, score, labels, description, created, report_url}
  // when there's a hit (skipped when OpenCTI isn't configured), so any
  // payload with found=true is a real match.
  if (d.opencti && !d.opencti.error && d.opencti.found) {
    const o = d.opencti;
    const bits = [];
    if (o.score != null) bits.push(`score ${o.score}`);
    const labels = (o.labels || []).filter(Boolean).slice(0, 3);
    if (labels.length) bits.push(labels.join(', '));
    if (!bits.length) bits.push('matched observable');
    out.push({ source: 'OpenCTI', label: bits.join(' · '), color: red,
               why: 'Match in your OpenCTI instance - this indicator has been previously analysed or tracked by your team. Highest-value internal signal.' });
  }

  // ─── Domain-specific rows ────────────────────────────────────────────
  // Wayback Machine - closest snapshot date (parser returns
  // has_snapshots + closest_snapshot; first/last variants don't exist).
  // Surface the "no snapshots" case too, since a brand-new domain
  // missing from the Wayback Machine is itself a useful signal.
  if (d.wayback && !d.wayback.error) {
    const w = d.wayback;
    if (w.has_snapshots && w.closest_snapshot) {
      out.push({ source: 'Wayback',
                 label: `closest snapshot ${String(w.closest_snapshot).slice(0,10)}`,
                 color: tert,
                 why: 'Internet Archive snapshot history. Long history = established legitimate site; brand-new or no snapshots = newly stood up (consistent with phishing or C2 staging).' });
    } else if (w.has_snapshots === false) {
      out.push({ source: 'Wayback', label: 'no archive history', color: orange,
                 why: 'Domain has zero Wayback Machine snapshots - never archived by the Internet Archive. Consistent with newly-registered phishing/C2 staging infrastructure.' });
    }
  }

  // Typosquat detector - flags lookalikes of well-known brands.
  if (d.typosquat && d.typosquat.brand) {
    out.push({
      source: 'Typosquat',
      label: `looks like ${d.typosquat.brand}${d.typosquat.distance != null ? ` (edit distance ${d.typosquat.distance})` : ''}`,
      color: red,
      why: 'Domain is an edit-distance match against a well-known brand. Typosquat domains are almost always set up for phishing or credential theft.',
    });
  }

  // Domain heuristics - DGA score / newly-registered / IDN homoglyph.
  if (d.heuristics && typeof d.heuristics === 'object') {
    const h = d.heuristics;
    const bits = [];
    if (h.nrd?.is_same_day)        bits.push('registered TODAY');
    else if (h.nrd?.age_days != null && h.nrd.age_days < 30)
      bits.push(`registered ${h.nrd.age_days}d ago`);
    if (h.dga?.score != null && h.dga.score >= 0.6)
      bits.push(`DGA score ${h.dga.score.toFixed(2)}`);
    if (h.idn)                     bits.push('IDN homoglyph');
    if (bits.length) {
      const c = (h.nrd?.is_same_day || h.idn || (h.dga?.score || 0) >= 0.8)
        ? red
        : (h.nrd?.age_days != null && h.nrd.age_days < 30) || (h.dga?.score || 0) >= 0.6
        ? orange : tert;
      const whyBits = [];
      if (h.nrd?.is_same_day) whyBits.push('Same-day registration is near-certain phishing/C2 staging.');
      else if (h.nrd?.age_days != null && h.nrd.age_days < 30)
        whyBits.push('Domains <30 days old are the single strongest phishing/FP signal - well above the noise floor.');
      if (h.dga?.score != null && h.dga.score >= 0.6)
        whyBits.push('High DGA score = the domain name looks algorithmically generated (botnet C2 pattern).');
      if (h.idn) whyBits.push('IDN homoglyph uses Unicode chars that visually mimic ASCII - classic brand-impersonation trick.');
      out.push({ source: 'Heuristics', label: bits.join(' · '), color: c,
                 why: whyBits.join(' ') });
    }
  }

  // DNS records (subset of osint) - A/AAAA/MX/NS visibility. Parser
  // returns {records: {A:[…], AAAA:[…], MX:[…], NS:[…]}} (uppercase
  // type keys, nested under `records`). Earlier code read dns.a /
  // dns.aaaa / dns.mx / dns.ns directly, which never matched.
  if (d.osint?.dns_records && !d.osint.dns_records.error) {
    const recs = d.osint.dns_records.records || {};
    const counts = [];
    if ((recs.A    || []).length) counts.push(`${recs.A.length} A`);
    if ((recs.AAAA || []).length) counts.push(`${recs.AAAA.length} AAAA`);
    if ((recs.MX   || []).length) counts.push(`${recs.MX.length} MX`);
    if ((recs.NS   || []).length) counts.push(`${recs.NS.length} NS`);
    if (counts.length) {
      out.push({ source: 'DNS records', label: counts.join(' · '), color: tert,
                 why: 'Live DNS query - what record types the domain currently resolves. MX = receives email; NS = its own nameservers. Useful for triaging email-based attacks.' });
    }
  }

  // Google Safe Browsing - phishing/malware classification. Parser sets
  // {match_count, threat_types, verdict}; `matched` boolean never
  // existed. Trigger on match_count > 0 (verdict==='MALICIOUS' would
  // also work but match_count is the primary signal).
  if (d.osint?.google_safebrowsing && !d.osint.google_safebrowsing.error) {
    const g = d.osint.google_safebrowsing;
    if ((g.match_count || 0) > 0) {
      out.push({
        source: 'Google Safe Browsing',
        label: `flagged: ${(g.threat_types || []).join(', ') || 'unsafe'}`,
        color: red,
        why: 'Google\'s safe-browsing API actively flags this URL/domain. Browsers warn users on visit - high-confidence malicious classification.',
      });
    }
  }

  // ─── URL-specific rows ───────────────────────────────────────────────
  // NVD CVE - score + severity + description summary.
  if (d.nvd && !d.nvd.error && d.nvd.found) {
    const n = d.nvd;
    const score = n.cvss_v3_score;
    const sev = (n.cvss_v3_severity || '').toUpperCase();
    const c = sev === 'CRITICAL' ? red
            : sev === 'HIGH'     ? orange
            : sev === 'MEDIUM'   ? yellow
            :                       tert;
    out.push({
      source: 'NVD',
      label: `CVSS ${score ?? '?'} ${sev || 'unrated'}${n.affected_products?.length ? ` · ${n.affected_products.slice(0,2).join(', ')}` : ''}`,
      color: c,
      why: 'NIST National Vulnerability Database - CVSS score is the standardised severity (10 = maximum impact). HIGH/CRITICAL warrant immediate patching/mitigation.',
    });
  }

  // EPSS - exploitation probability percentile.
  if (d.epss && !d.epss.error && d.epss.found) {
    const e = d.epss;
    const c = e.score >= 0.7 ? red
            : e.score >= 0.1 ? orange
            :                   tert;
    out.push({
      source: 'EPSS',
      label: `${e.score_pct ?? 0}% probability · ${e.percentile_pct ?? 0} percentile`,
      color: c,
      why: 'EPSS predicts the probability a CVE will be exploited in the wild within 30 days. Percentile shows where this CVE ranks vs ALL CVEs. High % + high percentile = patch this first.',
    });
  }

  // CISA KEV - actively exploited check.
  if (d.cisa_kev && !d.cisa_kev.error) {
    const k = d.cisa_kev;
    if (k.in_kev) {
      out.push({
        source: 'CISA KEV',
        label: `ACTIVELY EXPLOITED · added ${k.date_added || '?'}${k.ransomware_use ? ' · ransomware use' : ''}`,
        color: red,
        why: 'CISA confirms this vulnerability is being actively exploited in the wild. US federal agencies have a deadline to patch - your org should treat it as a P0.',
      });
    } else {
      out.push({
        source: 'CISA KEV',
        label: 'not in KEV catalog',
        color: green,
        why: 'CISA is not tracking active exploitation of this CVE. Still patch on CVSS severity, but no urgent-incident pressure from the federal mandate side.',
      });
    }
  }

  // URLScan screenshot - prior public scan for this URL.
  if (d.urlscan_screenshot && !d.urlscan_screenshot.error
      && d.urlscan_screenshot.found) {
    const u = d.urlscan_screenshot;
    const c = u.malicious ? red : u.score >= 50 ? orange : cyan;
    const dateStr = u.scan_date ? ` · scanned ${String(u.scan_date).slice(0, 10)}` : '';
    out.push({
      source: 'URLScan screenshot',
      label: `${u.malicious ? 'malicious' : 'archived scan'}${dateStr}`,
      color: c,
      why: u.malicious
        ? 'URLScan rendered this URL in a real browser and flagged it malicious. The archived screenshot shows exactly what the user saw.'
        : 'URLScan has rendered this URL before (archived screenshot available). Useful for inspecting the page without visiting it yourself.',
    });
  }

  // WHOIS - registrar + age + registrant. Domain age is the single
  // strongest FP-vs-real signal: < 30 d is highly suspicious, < 1 d is
  // near-certain phishing/C2 staging. Show it color-coded by age band.
  if (d.whois && typeof d.whois === 'object' && !d.whois.error) {
    const w = d.whois;
    const bits = [];
    if (w.registrar) bits.push(w.registrar);
    if (w.age_days != null) bits.push(`${w.age_days}d old`);
    if (w.registrant_org) bits.push(w.registrant_org);
    else if (w.registrant_country) bits.push(w.registrant_country);
    if (w.privacy_protected) bits.push('privacy protected');
    if (bits.length) {
      const age = w.age_days;
      const c = age == null ? tert
              : age < 1   ? red
              : age < 30  ? orange
              : age < 180 ? yellow
              :             green;
      const why =
          age == null  ? 'Domain registration data. Registrar + registrant info - useful for attribution and bulk-registration patterns.'
        : age < 1      ? 'Registered today - near-certain phishing or C2 staging. The strongest single FP-vs-real signal.'
        : age < 30     ? 'Newly registered (<30 days). Highly suspicious; legitimate orgs rarely use brand-new domains.'
        : age < 180    ? 'Recently registered (<6 months). Worth a closer look but not by itself damning.'
        :                'Established domain (>6 months). Lower phishing/C2 staging probability.';
      out.push({ source: 'WHOIS', label: bits.join(' · '), color: c, why });
    }
  }

  // Round-14 DGA classifier - domain-only. Renders the trained-model
  // verdict alongside reputation sources so analysts can compare the
  // probability to TI hits. Skips when probability is exactly 0 (label
  // too short to classify - see intel/dga_classifier.classify).
  if (d.dga_classifier && typeof d.dga_classifier === 'object') {
    const dc = d.dga_classifier;
    const pct = typeof dc.probability === 'number' ? dc.probability : 0;
    if (pct > 0) {
      const c = pct >= 0.85 ? red : pct >= 0.6 ? orange : pct >= 0.35 ? yellow : green;
      const pctText = `${(pct * 100).toFixed(1)}% DGA-likeness`;
      const conf = dc.confidence ? ` · ${dc.confidence} confidence` : '';
      const why = dc.summary
        || `Trained classifier (sklearn LogisticRegression over char-bigram TF-IDF + structural features). Higher percentages indicate the label looks algorithmically generated.`;
      out.push({
        source: 'DGA classifier',
        label:  `${pctText}${conf}`,
        color:  c,
        why,
      });
    }
  }

  // Round-14 phishing URL classifier - URL-only. Surfaces the GradientBoosting
  // verdict + the strongest structural drivers (brand-confusable SLD, IP-in-URL,
  // abused TLD, etc.) so analysts see WHY the model flagged.
  if (d.phishing_classifier && typeof d.phishing_classifier === 'object') {
    const pc = d.phishing_classifier;
    const pct = typeof pc.probability === 'number' ? pc.probability : 0;
    if (pct > 0) {
      const c = pct >= 0.85 ? red : pct >= 0.6 ? orange : pct >= 0.35 ? yellow : green;
      const feats = pc.features || {};
      const drivers = [
        feats.brand_confusable    && 'brand-confusable SLD',
        feats.brand_in_subdomain  && 'brand in subdomain',
        feats.brand_in_path       && 'brand in path',
        feats.is_ip_host          && 'IP host',
        feats.nonstd_port         && 'non-standard port',
        feats.abused_tld          && 'abused TLD',
        (feats.n_at || 0) > 0     && '@-obfuscation',
      ].filter(Boolean);
      const driverStr = drivers.length ? ` · ${drivers.slice(0, 3).join(', ')}` : '';
      const pctText = `${(pct * 100).toFixed(1)}% phish-likeness`;
      const conf = pc.confidence ? ` · ${pc.confidence} confidence` : '';
      const why = pc.summary
        || `Trained classifier (sklearn GradientBoosting over 22 URL-structural features incl. brand-distance Levenshtein vs ~60 impersonation targets).`;
      out.push({
        source: 'Phishing URL classifier',
        label:  `${pctText}${conf}${driverStr}`,
        color:  c,
        why,
      });
    }
  }

  // azmap.dev - domain-only. Resolves a domain to its Azure/M365
  // tenant brand + related-domain count. Companion to m365_tenant;
  // this one surfaces WHOSE tenant (not just that one exists). Very
  // low related-domain count (0-1) is a strong impersonator signal.
  if (d.azmap && d.azmap.found) {
    const a = d.azmap;
    const bits = [];
    if (a.brand_name) bits.push(a.brand_name);
    if (a.tenant_id)  bits.push(`tenant ${a.tenant_id.slice(0, 8)}...`);
    if (a.related_count != null) {
      bits.push(`${a.related_count} related domain${a.related_count !== 1 ? 's' : ''}`);
    }
    const c = a.related_count === 0 || a.related_count === 1 ? red
            : a.related_count < 5 ? orange
            : cyan;
    out.push({
      source: 'azmap',
      label:  bits.join(' . '),
      color:  c,
      why:    a.related_count === 0 || a.related_count === 1
        ? 'Tenant has 0-1 related domains - common for throwaway phishing anchors. Legitimate corporate tenants typically have 5-200 related domains (partners, subsidiaries, retired brands).'
        : `Owning Entra tenant per azmap's public index. Related-domain count gives you a scale check - ${a.related_count} domains is consistent with a real organisation.`,
    });
  }

  // Round-15 M365 tenant recon - domain-only. Surfaces tenant ID, brand,
  // federation type, SharePoint / Azure App Service presence.
  if (d.m365_tenant && typeof d.m365_tenant === 'object' && d.m365_tenant.is_m365) {
    const m = d.m365_tenant;
    const fedType = (m.federation_type || '').toLowerCase();
    const c = fedType === 'federated' ? orange : cyan;
    const bits = [
      m.tenant_id && `tenant ${m.tenant_id.slice(0,8)}…`,
      m.cloud_instance,
      m.federation_type,
      m.federation_provider && `idp:${m.federation_provider}`,
      m.sharepoint && 'sharepoint',
      m.azure_app_service && 'azure-app',
    ].filter(Boolean).join(' · ');
    out.push({
      source: 'M365 tenant',
      label:  bits || 'tenant fingerprinted',
      color:  c,
      why:    m.summary || 'Microsoft 365 tenant fingerprinted via unauthenticated probes (openid-configuration + getuserrealm.srf + SharePoint + Azure App Service).',
    });
  }

  // Round-15 Admin endpoint classifier - URL-only. Surfaces admin / panel
  // / customer-service endpoints flagged by subdomain prefix, path
  // segment, or localised CJK keyword. Scam-TLD amplifier bumps color.
  if (d.admin_endpoint && typeof d.admin_endpoint === 'object') {
    const ae = d.admin_endpoint;
    if (ae.indicator) {
      const c = ae.verdict === 'MALICIOUS' ? red
              : ae.verdict === 'SUSPICIOUS' ? orange
              : tert;
      out.push({
        source: 'Admin endpoint',
        label:  ae.indicator,
        color:  c,
        why:    ae.summary || 'Admin / sensitive endpoint indicator detected (subdomain prefix, path segment, or localised keyword).',
      });
    }
  }

  // OFAC SDN - sanctioned crypto address / email / entity. Applies to
  // both email and crypto buckets.
  if (d.ofac_sdn && !d.ofac_sdn.error && d.ofac_sdn.found) {
    const o = d.ofac_sdn;
    const progs = (o.programs || []).slice(0, 3).join(', ');
    out.push({
      source: 'OFAC SDN',
      label:  `${o.entity || 'sanctioned entity'}${progs ? ` · ${progs}` : ''}`,
      color:  red,
      why:    o.summary || 'US Treasury OFAC Specially Designated Nationals list - sanctioned identifier. Any interaction may violate US sanctions.',
    });
  }

  // Ransomwhe.re - crypto payment-address family attribution.
  if (d.ransomwhere && !d.ransomwhere.error && d.ransomwhere.found) {
    const rw = d.ransomwhere;
    const seen = rw.first_seen ? ` · first seen ${String(rw.first_seen).slice(0, 10)}` : '';
    out.push({
      source: 'Ransomwhe.re',
      label:  `${rw.family || 'ransomware payment address'}${seen}`,
      color:  red,
      why:    rw.summary || 'Crowd-sourced ransomware payment-address tracker (Jack Cable). A hit means this address has received extortion payments attributed to the named family.',
    });
  }

  // HIBP breach-by-domain - email-only. Exposure signal without needing
  // the paid per-account endpoint.
  if (d.hibp_breaches && !d.hibp_breaches.error) {
    const h = d.hibp_breaches;
    if (h.found) {
      const c = h.verdict === 'SUSPICIOUS' ? orange : yellow;
      const top = (h.top_breaches || []).slice(0, 3).join(', ');
      out.push({
        source: 'HIBP',
        label:  `${h.breach_count} public breach(es)${top ? ` · ${top}` : ''}`,
        color:  c,
        why:    h.summary || 'Have I Been Pwned public breach index for this mail domain. Higher counts / bigger recent breaches raise the odds the user\'s credentials are already public.',
      });
    }
  }

  // crt.sh Certificate Transparency - domain-only. Recent cert bursts +
  // unrelated SANs signal phishing infra prep. Verdict comes from the
  // backend (SUSPICIOUS when >= 20 in 30d or >= 5 unrelated SANs).
  if (d.crt_sh && !d.crt_sh.error && d.crt_sh.found) {
    const c = d.crt_sh;
    const cvColor = c.verdict === 'SUSPICIOUS' ? orange : tert;
    const bits = [`${c.cert_count} certs`];
    if (c.recent_30d) bits.push(`${c.recent_30d} in 30d`);
    if (c.notable_sans?.length) bits.push(`${c.notable_sans.length} pivots`);
    out.push({
      source: 'crt.sh',
      label:  bits.join(' · '),
      color:  cvColor,
      why:    c.summary || 'Certificate Transparency history from crt.sh. Recent cert bursts or unrelated SANs sharing the cert indicate phishing infrastructure prep.',
    });
  }

  // CIRCL CVE-Search failover - CVE-only. Only surfaces when NVD was
  // thin/unavailable; the row is otherwise identical to the NVD one so
  // the analyst still sees a CVSS score + description.
  if (d.cve_search && !d.cve_search.error && d.cve_search.cve_id) {
    const cs = d.cve_search;
    if (cs.cvss_v3_score != null) {
      const sev = (cs.cvss_v3_severity || '').toUpperCase();
      const c = sev === 'CRITICAL' ? red
              : sev === 'HIGH'     ? orange
              : sev === 'MEDIUM'   ? yellow : tert;
      out.push({
        source: 'CIRCL CVE-Search',
        label:  `CVSS ${cs.cvss_v3_score} ${sev}`,
        color:  c,
        why:    'CIRCL CVE-Search - NVD failover. NVD was slow/unavailable, this is the same CVE record from a mirror.',
      });
    }
  }

  // CISA Vulnrichment ADP - CVE-only. CWE + refined CVSS + SSVC decision
  // when CISA has enriched the record. SSVC 'Act' outranks anything the
  // CNA scored.
  if (d.vulnrichment && !d.vulnrichment.error) {
    const v = d.vulnrichment;
    const opts = v.ssvc?.options || {};
    const expl = opts.Exploitation || opts.exploitation || '';
    const c = expl === 'active' ? red
            : expl === 'poc'    ? orange : tert;
    out.push({
      source: 'CISA Vulnrichment',
      label:  v.summary || 'CISA ADP record',
      color:  c,
      why:    'CISA Vulnrichment ADP - CWE mapping + refined CVSS + SSVC decision. SSVC Exploitation=active means confirmed in-the-wild.',
    });
  }

  // DNSTwister - domain-only. Which of the algorithmic typo permutations
  // are currently registered (someone owns the lookalike right now).
  if (d.dnstwister && !d.dnstwister.error && d.dnstwister.found) {
    const t = d.dnstwister;
    out.push({
      source: 'DNSTwister',
      label:  t.summary,
      color:  orange,
      why:    'DNSTwister generated typo permutations of this domain; local DNS resolution confirmed these are currently registered. High-confidence phishing-infra prep signal.',
    });
  }

  // ThreatView.io - high-confidence Cobalt Strike team-server IPs.
  // Framework-specific attribution the abuse.ch trio doesn't provide.
  if (d.threatview_c2 && !d.threatview_c2.error && d.threatview_c2.found) {
    const tv = d.threatview_c2;
    out.push({
      source: 'ThreatView CS C2',
      label:  `${tv.framework || 'Cobalt Strike'} team server`,
      color:  red,
      why:    tv.summary || 'ThreatView.io Proactive Hunter - high-confidence Cobalt Strike team-server IP. Framework identification beyond the abuse.ch trio.',
    });
  }

  // ViriBack - malware C2 panel index with family attribution. Adds
  // per-IOC family tags when Feodo/ThreatFox/URLhaus lack them.
  if (d.viriback && !d.viriback.error && d.viriback.found) {
    const vb = d.viriback;
    out.push({
      source: 'ViriBack',
      label:  vb.summary,
      color:  red,
      why:    'ViriBack Tracker - malware C2 panel index. Provides family attribution (RedLine / Lumma / Amadey / StealC / Vidar / MetaStealer / etc.) for IPs and URLs where abuse.ch just says \'malicious\'.',
    });
  }

  // StopForumSpam - IP + email spam-source reputation. Independent of
  // AbuseIPDB (which is IPS-focused). SFS's `torexit` flag is a
  // secondary Tor signal alongside intel.deception.
  if (d.stopforumspam && !d.stopforumspam.error && d.stopforumspam.found) {
    const sfs = d.stopforumspam;
    const c = sfs.verdict === 'MALICIOUS' ? red
            : sfs.verdict === 'SUSPICIOUS' ? orange : yellow;
    out.push({
      source: 'StopForumSpam',
      label:  sfs.summary,
      color:  c,
      why:    'StopForumSpam - community-maintained spam-source database. `appears=1` means a real user report; `confidence` is SFS\'s own model estimate.',
    });
  }

  // OpenSanctions - superset of OFAC. Only fires when OFAC didn't hit
  // (backend suppresses it otherwise). Same visual weight as OFAC.
  if (d.opensanctions && !d.opensanctions.error && d.opensanctions.found) {
    const os = d.opensanctions;
    const progs = (os.programs || []).slice(0, 3).join(', ');
    out.push({
      source: 'OpenSanctions',
      label:  `${os.entity || 'sanctioned entity'}${progs ? ` · ${progs}` : ''}`,
      color:  red,
      why:    os.summary || 'OpenSanctions - aggregate of 40+ sanctions bodies (UN / EU / UK / national). Matched when OFAC did not.',
    });
  }

  // ─── SOURCE STATUS PASS ────────────────────────────────────────────────
  // The blocks above only push a row when a source returned USEFUL data
  // (no error AND non-empty). That meant a source which returned an
  // error (auth failure, rate limit, circuit-breaker-open, timeout) was
  // silently hidden - the analyst couldn't tell whether the source ran
  // and said clean, vs ran and got blocked, vs never ran at all. The
  // complaint that triggered this: an IP with 100% AbuseIPDB confidence
  // didn't show because the AbuseIPDB call had errored out and the
  // frontend hid the failure rather than surfacing it.
  //
  // This pass walks every source key on the enrichment dict and appends
  // a dim status row for any source that errored (so the analyst knows
  // to retry or check their API key configuration).
  const _sourceLabels = {
    virustotal: 'VirusTotal',          abuseipdb: 'AbuseIPDB',
    otx: 'OTX',
    shodan_internetdb: 'Shodan',
    maltiverse: 'Maltiverse',           threatfox: 'ThreatFox',
    malwarebazaar: 'MalwareBazaar',     urlscan: 'URLScan.io',
    pulsedive: 'Pulsedive',             spamhaus_dbl: 'Spamhaus DBL',
    criminal_ip: 'Criminal IP',         urlhaus_url: 'URLhaus',
    urlhaus_payload: 'URLhaus payload', circl_hashlookup: 'CIRCL hashlookup',
    nvd: 'NVD',                          epss: 'EPSS',
    cisa_kev: 'CISA KEV',
    whois: 'WHOIS',                      ipinfo: 'IPInfo',
    censys: 'Censys',
    feodo_tracker: 'Feodo Tracker',
    crowdsec:      'Crowdsec',
    ip_api:              'ip-api',
    threatcluster:       'ThreatCluster',
    threatcluster_feed:  'ThreatCluster feed',
    bgpv6:               'BGPv6',
    misp_feeds: 'MISP Feeds',
    // Previously omitted from this map - when these sources errored
    // (timeout, auth fail, circuit-open) the failure was hidden from
    // the analyst entirely. Adding them surfaces the failure state in
    // the same dimmed "source-status" row format as the others.
    proxycheck: 'ProxyCheck',           opencti: 'OpenCTI',
    team_cymru_mhr: 'Team Cymru MHR',   hackertarget: 'Hackertarget',
    robtex: 'Robtex',                   wayback: 'Wayback',
    urlscan_screenshot: 'URLScan screenshot',
    // Round-14 trained classifiers - listed so an error state (sklearn
    // unavailable, heuristic fallback active) is rendered consistently.
    dga_classifier:      'DGA classifier',
    phishing_classifier: 'Phishing URL classifier',
    // Round-15 (cti-expert): M365 tenant recon + admin endpoint classifier.
    m365_tenant:         'M365 tenant',
    azmap:               'azmap',
    admin_endpoint:      'Admin endpoint',
    // Round-16: email + crypto enrichers.
    ofac_sdn:            'OFAC SDN',
    ransomwhere:         'Ransomwhe.re',
    hibp_breaches:       'HIBP',
    // Round-16 free/no-key TI additions.
    crt_sh:              'crt.sh',
    cve_search:          'CIRCL CVE-Search',
    vulnrichment:        'CISA Vulnrichment',
    opensanctions:       'OpenSanctions',
    // Round-17 free/no-key TI additions.
    stopforumspam:       'StopForumSpam',
    // Round-18: DNSTwister live typo-permutation registration check.
    dnstwister:          'DNSTwister',
    // Round-18 Yeti-mined sources.
    threatview_c2:       'ThreatView CS C2',
    viriback:            'ViriBack',
    // Phase 1 TI source additions - labels used by both the error-row
    // fallback below AND the generic positive-result renderer at the
    // bottom of this function.
    yaraify:          'YARAify',
    vulners:          'Vulners',
    phishtank:        'PhishTank',
    phishstats:       'PhishStats',
    stalkphish:       'Stalkphish',
    urldna:           'URLdna',
    securitytrails:   'SecurityTrails',
    leakix:           'LeakIX',
    netlas:           'Netlas',
    onyphe:           'Onyphe',
    hunter_how:       'Hunter.how',
    binaryedge:       'BinaryEdge',
    zoomeye:          'ZoomEye',
    validin:          'Validin',
    emailrep:         'EmailRep',
    hudsonrock:       'Hudson Rock',
    hunter_io:        'Hunter.io',
    polyswarm:        'Polyswarm',
    intezer:          'Intezer',
    hybrid_analysis:  'Hybrid Analysis',
    triage:           'Triage',
    koodous:          'Koodous',
    filescan:         'FileScan',
    mwdb:             'MWDB',
    joesandbox:       'Joe Sandbox',
    phunter:          'Phunter',
    phoneinfoga:      'Phoneinfoga',
    // Tier 1 recon-ng / theHarvester labels
    commoncrawl:      'Common Crawl',
    subdomain_center: 'Subdomain Center',
    rapiddns:         'RapidDNS',
    crtname:          'crt.name',
    githubcode:       'GitHub code',
    gitlabsearch:     'GitLab code',
    sourcegraph:      'Sourcegraph',
  };

  // ─── Bespoke rows for high-signal Phase 1 sources ───────────────────
  // Each block below reads source-specific fields and produces a tight
  // one-liner. Everything else falls through to the generic renderer
  // after this. _vColor is reused by both passes.
  const _vColor = (v) =>
      v === 'MALICIOUS'  ? red
    : v === 'SUSPICIOUS' ? orange
    : v === 'CLEAN'      ? green
    :                      tert;

  // GitHub code search - hits in public repos = shadow IT / leaked secrets
  if (d.githubcode?.found && !d.githubcode.error) {
    const g = d.githubcode;
    out.push({
      source: 'GitHub code',
      label: `${g.total} hit${g.total !== 1 ? 's' : ''} across ${g.repo_count} repo${g.repo_count !== 1 ? 's' : ''}`,
      color: orange,
      why: 'Target domain appears in public GitHub code - common indicator for leaked API tokens, config files, or shadow repos.',
    });
  }

  // Hudson Rock - infostealer-compromised credentials. Any hit is credential compromise.
  if (d.hudsonrock?.found && !d.hudsonrock.error) {
    const h = d.hudsonrock;
    out.push({
      source: 'Hudson Rock',
      label: `${h.stealer_count} infostealer record${h.stealer_count !== 1 ? 's' : ''}`,
      color: red,
      why: 'An attacker has (or had) credentials + session cookies for this address/domain from an infostealer-infected endpoint. Beyond public HIBP dumps.',
    });
  }

  // PhishTank - confirmed phish vs pending
  if (d.phishtank?.found && !d.phishtank.error) {
    const p = d.phishtank;
    const confirmed = p.valid && p.verified;
    out.push({
      source: 'PhishTank',
      label: confirmed ? 'confirmed phishing URL' : 'submitted (pending verification)',
      color: confirmed ? red : yellow,
      why: confirmed
        ? 'Community verified phishing - strong signal to block + alert end-users.'
        : 'Pending community verification. Treat with suspicion; cross-check against PhishStats and URLhaus.',
    });
  }

  // (URLhaus is already handled by a dedicated block further up in
  // this function; no duplicate render here.)

  // Vulners - public exploits + wild-exploitation
  if (d.vulners?.found && !d.vulners.error) {
    const v = d.vulners;
    const bits = [];
    if (v.cvss_score != null) bits.push(`CVSS ${v.cvss_score}`);
    if (v.exploit_count) bits.push(`${v.exploit_count} public exploit${v.exploit_count !== 1 ? 's' : ''}`);
    if (v.wild_exploited) bits.push('EXPLOITED IN THE WILD');
    out.push({
      source: 'Vulners',
      label: bits.join(' · ') || 'CVE catalogued',
      color: v.wild_exploited ? red : (v.exploit_count > 0 ? orange : tert),
      why: v.wild_exploited
        ? 'Vulners flags this CVE as actively exploited in the wild - treat as emergency patch.'
        : v.exploit_count
          ? 'Vulners indexes public PoC / exploit code for this CVE.'
          : 'Vulners has this CVE catalogued but no public exploits are indexed.',
    });
  }

  // Hybrid Analysis - threat score + MITRE
  if (d.hybrid_analysis?.found && !d.hybrid_analysis.error) {
    const h = d.hybrid_analysis;
    const bits = [];
    if (h.verdict_raw) bits.push(h.verdict_raw);
    if (h.threat_score != null) bits.push(`score ${h.threat_score}`);
    if ((h.mitre || []).length) bits.push(`${h.mitre.length} MITRE`);
    out.push({
      source: 'Hybrid Analysis',
      label: bits.join(' · '),
      color: _vColor(h.verdict),
      why: 'CrowdStrike Falcon Sandbox verdict + MITRE technique mapping.',
    });
  }

  // LeakIX - exposed services + leaks
  if (d.leakix?.found && !d.leakix.error) {
    const l = d.leakix;
    const bits = [];
    if (l.service_count) bits.push(`${l.service_count} service${l.service_count !== 1 ? 's' : ''}`);
    if (l.leak_count) bits.push(`${l.leak_count} leak${l.leak_count !== 1 ? 's' : ''}`);
    if (l.threat_score != null) bits.push(`threat ${l.threat_score}`);
    out.push({
      source: 'LeakIX',
      label: bits.join(' · '),
      color: _vColor(l.verdict),
      why: 'LeakIX indexes exposed services + config leaks per host - misconfigured S3/Elasticsearch/MongoDB, open panels, etc.',
    });
  }

  // YARAify - YARA + ClamAV hits for the sample
  if (d.yaraify?.found && !d.yaraify.error) {
    const y = d.yaraify;
    const yc = (y.yara_rules || []).length;
    const cc = (y.clamav_results || []).length;
    out.push({
      source: 'YARAify',
      label: `${yc} YARA · ${cc} ClamAV hit${(yc + cc) !== 1 ? 's' : ''}`,
      color: _vColor(y.verdict),
      why: 'abuse.ch YARAify scanned this sample with the community YARA + ClamAV corpora.',
    });
  }

  // ThreatFox - malware family IOC
  if (d.threatfox && !d.threatfox.error && d.threatfox.count) {
    const t = d.threatfox;
    const first = (t.iocs || [])[0] || {};
    out.push({
      source: 'ThreatFox',
      label: `${first.malwareFamily || 'malware IOC'}${first.threatType ? ' · ' + first.threatType : ''}`,
      color: red,
      why: 'abuse.ch ThreatFox tags this IOC against a known malware family / botnet.',
    });
  }

  // CIRCL hashlookup - known-good short-circuit (clean verdict)
  if (d.circl_hashlookup && !d.circl_hashlookup.error) {
    const c = d.circl_hashlookup;
    if (c.verdict === 'CLEAN') {
      out.push({
        source: 'CIRCL hashlookup',
        label: `known-good: ${c.FileName || c.ProductName || 'trusted file'}`,
        color: green,
        why: 'File is in the NIST NSRL / trusted-software whitelist - safe to short-circuit further hash enrichment.',
      });
    } else if (c.known_malicious) {
      out.push({
        source: 'CIRCL hashlookup',
        label: 'known-malicious',
        color: red,
        why: 'CIRCL hashlookup flags this hash as known-malicious.',
      });
    }
  }

  // Shodan InternetDB - exposed ports / CVEs / risky tags (keyless).
  // Backend key is `shodan_internetdb` - the free endpoint; the paid
  // Shodan endpoint keys live elsewhere. SUSPICIOUS when any known-bad
  // tag (tor, proxy, honeypot, malware) or ≥3 CVEs are present.
  if (d.shodan_internetdb && !d.shodan_internetdb.error && d.shodan_internetdb.found) {
    const s = d.shodan_internetdb;
    const bits = [];
    if ((s.ports || []).length) bits.push(`${s.ports.length} port${s.ports.length !== 1 ? 's' : ''}`);
    if ((s.vulns || []).length) bits.push(`${s.vulns.length} CVE${s.vulns.length !== 1 ? 's' : ''}`);
    const risky = (s.tags || []).filter(t => /tor|vpn|proxy|honeypot|malware|compromised|anonymous/i.test(t));
    if (risky.length) bits.push(`tags: ${risky.join(', ')}`);
    const topPort = (s.ports || [])[0];
    if (bits.length) {
      const c = risky.length ? red : (s.vulns || []).length >= 3 ? orange : tert;
      out.push({
        source: 'Shodan',
        label: bits.join(' · ') + (topPort ? ` · :${topPort}+` : ''),
        color: c,
        why: 'Shodan InternetDB (keyless) - passive view of what the host exposes. Risky tags = anonymity / malware infrastructure; CVE count = known exploitable services.',
      });
    }
  }

  // SecurityTrails - subdomain count + current A record visibility.
  // Big subdomain footprint on a brand-new domain is a sprawl /
  // phishing-prep signal; many MX hosts suggests a mail-serving tenant.
  if (d.securitytrails?.found && !d.securitytrails.error) {
    const s = d.securitytrails;
    const bits = [];
    if (s.subdomain_count) bits.push(`${s.subdomain_count} subdomain${s.subdomain_count !== 1 ? 's' : ''}`);
    if ((s.current_a || []).length) bits.push(`${s.current_a.length} A record${s.current_a.length !== 1 ? 's' : ''}`);
    if ((s.current_mx || []).length) bits.push(`${s.current_mx.length} MX`);
    if (bits.length) {
      out.push({
        source: 'SecurityTrails',
        label: bits.join(' · '),
        color: tert,
        why: 'SecurityTrails provides enumerated subdomains + current DNS. Pivot into subdomains to find staging / dev / phishing-prep infrastructure attached to the same apex.',
      });
    }
  }

  // Netlas - IP whois (CIDR + org). Attribution context, not a verdict.
  if (d.netlas?.found && !d.netlas.error) {
    const n = d.netlas;
    const bits = [];
    if (n.cidr) bits.push(n.cidr);
    if (n.org_name) bits.push(n.org_name);
    else if (n.net_name) bits.push(n.net_name);
    if (n.country) bits.push(n.country);
    if (bits.length) {
      out.push({
        source: 'Netlas',
        label: bits.join(' · '),
        color: tert,
        why: 'Netlas whois lookup. CIDR + organisation ownership - useful when AbuseIPDB / Robtex are thin. Abuse contacts live in the expanded view.',
      });
    }
  }

  // Validin - passive-DNS history. On an IP: how many distinct domains
  // historically pointed here. On a domain: how many IPs it resolved to.
  if (d.validin?.found && !d.validin.error) {
    const v = d.validin;
    const n = v.domain_count ?? v.ip_count ?? 0;
    if (n > 0) {
      const kind = v.domain_count != null ? 'domain' : 'IP';
      out.push({
        source: 'Validin',
        label: `${n} historical ${kind}${n !== 1 ? 's' : ''}`,
        color: tert,
        why: 'Passive-DNS history - Validin shows every domain/IP pairing ever observed. Many shared on one IP = bulk hosting; few + specific = dedicated infrastructure (higher attribution value).',
      });
    }
  }

  // Onyphe - internet-scan aggregate (ports + CVEs across categories).
  // Any CVE presence promotes to SUSPICIOUS (same semantics as Shodan).
  if (d.onyphe?.found && !d.onyphe.error) {
    const o = d.onyphe;
    const bits = [];
    if ((o.ports || []).length) bits.push(`${o.ports.length} port${o.ports.length !== 1 ? 's' : ''}`);
    if ((o.vulns || []).length) bits.push(`${o.vulns.length} CVE${o.vulns.length !== 1 ? 's' : ''}`);
    if (o.record_count) bits.push(`${o.record_count} records`);
    if (bits.length) {
      const c = (o.vulns || []).length >= 3 ? orange : tert;
      out.push({
        source: 'Onyphe',
        label: bits.join(' · '),
        color: c,
        why: 'Onyphe aggregates internet-scan data (ports, DNS, SSL, CVEs). Overlaps with Shodan + Censys - a signal appearing on 2+ scanners is more durable than one.',
      });
    }
  }

  // BinaryEdge - alt scanner (ports + services, or subdomain enum).
  if (d.binaryedge?.found && !d.binaryedge.error) {
    const b = d.binaryedge;
    const bits = [];
    if ((b.ports || []).length) bits.push(`${b.ports.length} port${b.ports.length !== 1 ? 's' : ''}`);
    if ((b.services || []).length) bits.push(b.services.slice(0, 3).join(', '));
    if (b.subdomain_count) bits.push(`${b.subdomain_count} subdomain${b.subdomain_count !== 1 ? 's' : ''}`);
    if (bits.length) {
      out.push({
        source: 'BinaryEdge',
        label: bits.join(' · '),
        color: tert,
        why: 'BinaryEdge internet-scan corpus - a third opinion alongside Shodan / Censys / Onyphe. Divergence between scanners can expose stale or masked exposure.',
      });
    }
  }

  // Hunter.io - email enumeration + pattern. BEC/phishing recon value is
  // the pattern (lets attackers construct plausible emails for employees
  // not in the enumerated set). Disposable + webmail promote to orange.
  if (d.hunter_io?.found && !d.hunter_io.error) {
    const h = d.hunter_io;
    const bits = [];
    if (h.email_count) bits.push(`${h.email_count} email${h.email_count !== 1 ? 's' : ''}`);
    if (h.pattern) bits.push(`pattern ${h.pattern}`);
    if (h.organization) bits.push(h.organization);
    const flagged = h.disposable || h.webmail;
    if (bits.length) {
      out.push({
        source: 'Hunter.io',
        label: bits.join(' · '),
        color: flagged ? orange : tert,
        why: flagged
          ? 'Hunter.io enumerated emails + flagged disposable/webmail - these domains are overrepresented in phishing / throwaway identities.'
          : 'Hunter.io enumerated public emails + the org\'s address pattern. Pattern lets you predict any employee\'s address (strong BEC-recon signal).',
      });
    }
  }

  // EmailRep - email reputation (malicious_activity + breaches + flags).
  // Verdict comes from the backend; just surface the strongest flag.
  if (d.emailrep?.found && !d.emailrep.error) {
    const e = d.emailrep;
    const bits = [];
    if (e.reputation) bits.push(`reputation ${e.reputation}`);
    if (e.malicious_activity) bits.push('malicious activity');
    if (e.credentials_leaked) bits.push('creds leaked');
    if (e.disposable) bits.push('disposable');
    if (e.blacklisted) bits.push('blacklisted');
    if ((e.profiles || []).length) bits.push(`${e.profiles.length} profile${e.profiles.length !== 1 ? 's' : ''}`);
    if (bits.length) {
      out.push({
        source: 'EmailRep',
        label: bits.join(' · '),
        color: _vColor(e.verdict),
        why: 'EmailRep aggregates email reputation across breach dumps, blocklists, social profiles. Malicious_activity / credentials_leaked are high-signal; disposable alone is only a weak suspicious.',
      });
    }
  }

  // Intezer - code-reuse-based family attribution. Family name is the
  // high-signal field; verdict comes from the backend's normalisation.
  if (d.intezer?.found && !d.intezer.error) {
    const i = d.intezer;
    const bits = [];
    if (i.family_name) bits.push(i.family_name);
    if (i.verdict_raw) bits.push(i.verdict_raw);
    if (i.sub_verdict) bits.push(i.sub_verdict);
    if (bits.length) {
      out.push({
        source: 'Intezer',
        label: bits.join(' · '),
        color: _vColor(i.verdict),
        why: 'Intezer uses binary code-reuse analysis to attribute samples to known families - orthogonal to signature-based AV detection. A family name here is strong attribution.',
      });
    }
  }

  // Triage (tria.ge) - Hatching sandbox score + families.
  if (d.triage?.found && !d.triage.error) {
    const t = d.triage;
    const bits = [];
    if (t.latest_score != null) bits.push(`score ${t.latest_score}`);
    if ((t.families || []).length) bits.push(t.families.join(', '));
    if (t.report_count) bits.push(`${t.report_count} report${t.report_count !== 1 ? 's' : ''}`);
    if (bits.length) {
      out.push({
        source: 'Triage',
        label: bits.join(' · '),
        color: _vColor(t.verdict),
        why: 'tria.ge (Hatching) cloud sandbox - score 0-10. ≥8 is confidently malicious; family tags come from Yara + behavioural rules observed during detonation.',
      });
    }
  }

  // ─── Generic fallback for Phase 1 sources without a bespoke block ───
  // Keys given a bespoke renderer above are intentionally omitted so we
  // don't double-render.
  const _phase1Keys = [
    'phishstats', 'stalkphish', 'urldna',
    'hunter_how', 'zoomeye', 'polyswarm',
    'koodous', 'filescan', 'mwdb', 'joesandbox', 'phunter',
    'phoneinfoga',
    // Recon-ng / theHarvester tier 1 additions
    'commoncrawl', 'wayback', 'subdomain_center', 'rapiddns',
    'crtname', 'gitlabsearch', 'sourcegraph',
  ];
  for (const key of _phase1Keys) {
    const blob = d[key];
    if (!blob || blob.error) continue;
    if (!blob.found) continue;
    const label = _sourceLabels[key] || key;
    const summary = blob.summary || `${label} returned data`;
    out.push({
      source: label,
      label:  summary.replace(/^[\w. ]+:\s*/, ''),  // strip "Source: " prefix
      color:  _vColor(blob.verdict),
      why:    blob.verdict && blob.verdict !== 'UNKNOWN'
              ? `${label} verdict: ${blob.verdict}`
              : `Enrichment data from ${label}.`,
    });
  }
  const _surfaced = new Set(out.map(r => r.source));
  for (const [key, blob] of Object.entries(d || {})) {
    const label = _sourceLabels[key];
    if (!label || _surfaced.has(label)) continue;
    if (!blob || typeof blob !== 'object') continue;
    const err = blob.error;
    if (!err) continue;
    // Hide every "nothing useful to show" error class. Previously we
    // surfaced auth_failed + http_error + "no data" as dim rows, which
    // dominated the IOC detail view when the operator hadn't configured
    // every key. That's noise, not signal. Analyst can inspect the raw
    // enrichments dict via the API if they need the specific failure.
    //
    // Hidden error_types:
    //   not_configured  - key unset
    //   missing_key     - same, different vocabulary
    //   auth_failed     - key present but rejected (bad/expired/rotated)
    //   unavailable     - service not reachable / plugin uninstalled
    //   rate_limited    - free-tier daily / burst quota exceeded
    //   timed_out       - upstream slowness
    //   circuit_open    - breaker tripped; auto-recovers
    //   http_error      - upstream 4xx/5xx
    //   "no data"       - source queried but had nothing to say
    //
    // Everything else (unknown error_type) still falls through to a
    // generic dim row so rare / novel failures stay visible.
    const HIDDEN = new Set([
      'not_configured', 'missing_key', 'auth_failed', 'unavailable',
      'rate_limited', 'timed_out', 'circuit_open', 'http_error',
    ]);
    if (HIDDEN.has(blob.error_type)) continue;
    if (typeof err === 'string' && err.toLowerCase() === 'no data') continue;

    out.push({
      source: label,
      label:  `unavailable - ${String(err).slice(0, 100)}`,
      color:  tert,
    });
  }

  return out;
}
