"""
CIPHER AI - Threat Intelligence Connectors

Every connector returns an ``Evidence`` record that says plainly where the data
came from and whether the source was reachable. Nothing here invents results:
an unconfigured connector reports ``not_configured`` and an unreachable one
reports ``unavailable``.

Public, keyless sources (enabled by default):
  * DNS resolution (system resolver)
  * RDAP ownership lookups via rdap.org
  * Shodan InternetDB (open ports, CPEs, known CVEs for an IP)
  * NIST NVD CVE API 2.0

Keyed sources (enabled when the API key is set):
  * AbuseIPDB v2
  * VirusTotal v3
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings

logger = logging.getLogger("cipher.intel")


@dataclass
class Evidence:
    source: str
    status: str  # ok | not_configured | unavailable | not_applicable
    summary: str
    signal: str = "neutral"  # malicious | suspicious | neutral | benign
    weight: int = 0  # contribution to risk score, 0-100
    details: Dict[str, Any] = field(default_factory=dict)
    latency_ms: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


async def _timed(coro) -> Evidence:
    start = time.perf_counter()
    ev: Evidence = await coro
    ev.latency_ms = int((time.perf_counter() - start) * 1000)
    return ev


# --------------------------------------------------------------------------- DNS
async def dns_lookup(value: str, kind: str) -> Evidence:
    if kind not in ("domain", "hostname", "url"):
        return Evidence("DNS", "not_applicable", "Only domains are resolved.")
    host = value
    if kind == "url":
        host = httpx.URL(value).host or value
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=get_settings().OSINT_TIMEOUT_SECONDS,
        )
        ips = sorted({i[4][0] for i in infos})
        return Evidence(
            "DNS",
            "ok",
            f"Resolves to {len(ips)} address{'es' if len(ips) != 1 else ''}: {', '.join(ips[:4])}",
            details={"addresses": ips},
        )
    except (socket.gaierror, asyncio.TimeoutError, OSError):
        return Evidence(
            "DNS",
            "ok",
            "Does not resolve. Parked, taken down, or never registered.",
            signal="suspicious",
            weight=10,
        )


# -------------------------------------------------------------------------- RDAP
async def rdap_lookup(client: httpx.AsyncClient, value: str, kind: str) -> Evidence:
    if kind == "ipv4" or kind == "ipv6":
        if not _is_public_ip(value):
            return Evidence("RDAP", "not_applicable", "Private or reserved address; no public registry record.")
        url = f"https://rdap.org/ip/{value}"
    elif kind in ("domain", "hostname"):
        url = f"https://rdap.org/domain/{value}"
    else:
        return Evidence("RDAP", "not_applicable", "Ownership lookup applies to IPs and domains.")
    try:
        r = await client.get(url, follow_redirects=True)
        if r.status_code == 404:
            return Evidence("RDAP", "ok", "No registry record found.", signal="suspicious", weight=5)
        r.raise_for_status()
        data = r.json()
        name = data.get("name") or data.get("ldhName") or ""
        country = data.get("country", "")
        registered = ""
        for evt in data.get("events", []) or []:
            if evt.get("eventAction") == "registration":
                registered = (evt.get("eventDate") or "")[:10]
        org = ""
        for ent in data.get("entities", []) or []:
            vcard = ent.get("vcardArray")
            if vcard and len(vcard) > 1:
                for item in vcard[1]:
                    if item[0] == "fn":
                        org = item[3]
                        break
            if org:
                break
        parts = [p for p in [org or name, country, f"registered {registered}" if registered else ""] if p]
        return Evidence(
            "RDAP",
            "ok",
            "Owner: " + (", ".join(parts) if parts else "not disclosed"),
            details={"name": name, "organization": org, "country": country, "registered": registered},
        )
    except Exception as exc:  # network errors, JSON errors
        logger.info("RDAP lookup failed for %s: %s", value, exc)
        return Evidence("RDAP", "unavailable", "Registry lookup could not be reached.")


# ------------------------------------------------------------- Shodan InternetDB
async def shodan_internetdb(client: httpx.AsyncClient, value: str, kind: str) -> Evidence:
    if kind not in ("ipv4", "ipv6") or not _is_public_ip(value):
        return Evidence("Shodan", "not_applicable", "Exposure data applies to public IP addresses.")
    try:
        r = await client.get(f"https://internetdb.shodan.io/{value}")
        if r.status_code == 404:
            return Evidence("Shodan", "ok", "No exposed services recorded.", signal="benign")
        r.raise_for_status()
        d = r.json()
        ports = d.get("ports", [])
        vulns = d.get("vulns", [])
        tags = d.get("tags", [])
        signal, weight = "neutral", 0
        if vulns:
            signal, weight = "suspicious", min(30, 8 + 3 * len(vulns))
        if any(t in tags for t in ("malware", "c2", "compromised")):
            signal, weight = "malicious", 40
        elif "tor" in tags:
            signal, weight = "suspicious", max(weight, 25)
        summary = f"{len(ports)} open port{'s' if len(ports) != 1 else ''}"
        if ports:
            summary += f" ({', '.join(map(str, ports[:8]))})"
        if vulns:
            summary += f"; {len(vulns)} known CVE{'s' if len(vulns) != 1 else ''}"
        if tags:
            summary += f"; tagged {', '.join(tags)}"
        return Evidence("Shodan", "ok", summary, signal, weight, details=d)
    except Exception as exc:
        logger.info("Shodan InternetDB failed for %s: %s", value, exc)
        return Evidence("Shodan", "unavailable", "Shodan InternetDB could not be reached.")


# ---------------------------------------------------------------------- AbuseIPDB
async def abuseipdb(client: httpx.AsyncClient, value: str, kind: str) -> Evidence:
    key = get_settings().ABUSEIPDB_API_KEY
    if kind not in ("ipv4", "ipv6"):
        return Evidence("AbuseIPDB", "not_applicable", "Abuse reports apply to IP addresses.")
    if not key:
        return Evidence("AbuseIPDB", "not_configured", "Add ABUSEIPDB_API_KEY to enable abuse reports.")
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": value, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
        r.raise_for_status()
        d = r.json().get("data", {})
        score = int(d.get("abuseConfidenceScore", 0))
        reports = int(d.get("totalReports", 0))
        signal = "malicious" if score >= 75 else "suspicious" if score >= 25 else "benign"
        return Evidence(
            "AbuseIPDB",
            "ok",
            f"Abuse confidence {score}% from {reports} report{'s' if reports != 1 else ''} in 90 days"
            + (" (Tor exit)" if d.get("isTor") else ""),
            signal,
            min(60, int(score * 0.6)),
            details={k: d.get(k) for k in ("isp", "countryCode", "usageType", "domain", "isTor", "lastReportedAt")},
        )
    except Exception as exc:
        logger.info("AbuseIPDB failed for %s: %s", value, exc)
        return Evidence("AbuseIPDB", "unavailable", "AbuseIPDB request failed. Check the API key and quota.")


# --------------------------------------------------------------------- VirusTotal
async def virustotal(client: httpx.AsyncClient, value: str, kind: str) -> Evidence:
    key = get_settings().VIRUSTOTAL_API_KEY
    path = {
        "ipv4": "ip_addresses",
        "ipv6": "ip_addresses",
        "domain": "domains",
        "hostname": "domains",
        "sha256": "files",
        "md5": "files",
        "sha1": "files",
    }.get(kind)
    if not path:
        return Evidence("VirusTotal", "not_applicable", "Reputation applies to IPs, domains and file hashes.")
    if not key:
        return Evidence("VirusTotal", "not_configured", "Add VIRUSTOTAL_API_KEY to enable engine verdicts.")
    try:
        r = await client.get(f"https://www.virustotal.com/api/v3/{path}/{value}", headers={"x-apikey": key})
        if r.status_code == 404:
            return Evidence("VirusTotal", "ok", "Not seen by VirusTotal.")
        r.raise_for_status()
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        signal = "malicious" if mal >= 5 else "suspicious" if mal + sus >= 1 else "benign"
        return Evidence(
            "VirusTotal",
            "ok",
            f"{mal} of {total} engines flag it as malicious" + (f", {sus} as suspicious" if sus else ""),
            signal,
            min(60, mal * 6 + sus * 2),
            details=stats,
        )
    except Exception as exc:
        logger.info("VirusTotal failed for %s: %s", value, exc)
        return Evidence("VirusTotal", "unavailable", "VirusTotal request failed. Check the API key and quota.")


# ----------------------------------------------------------------------------- NVD
async def nvd_cve(client: httpx.AsyncClient, value: str, kind: str) -> Evidence:
    if kind != "cve":
        return Evidence("NVD", "not_applicable", "CVE details apply to CVE identifiers.")
    try:
        r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": value.upper()})
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
        if not vulns:
            return Evidence("NVD", "ok", "No NVD record for this identifier.")
        cve = vulns[0]["cve"]
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score, sev = None, ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m = cve.get("metrics", {}).get(key)
            if m:
                score = m[0]["cvssData"].get("baseScore")
                sev = m[0]["cvssData"].get("baseSeverity") or m[0].get("baseSeverity", "")
                break
        weight = int((score or 0) * 6)
        signal = "malicious" if (score or 0) >= 9 else "suspicious" if (score or 0) >= 7 else "neutral"
        return Evidence(
            "NVD",
            "ok",
            f"CVSS {score} {sev.title()}: {desc[:220]}" if score is not None else desc[:240],
            signal,
            weight,
            details={"published": cve.get("published"), "score": score, "severity": sev},
        )
    except Exception as exc:
        logger.info("NVD failed for %s: %s", value, exc)
        return Evidence("NVD", "unavailable", "NVD could not be reached.")


# ------------------------------------------------------------------- Orchestrator
def score_evidence(evidence: List[Evidence]) -> Dict[str, Any]:
    usable = [e for e in evidence if e.status == "ok"]
    score = min(100, sum(e.weight for e in usable))
    if any(e.signal == "malicious" for e in usable):
        score = max(score, 70)
    level = "CRITICAL" if score >= 80 else "HIGH" if score >= 55 else "MEDIUM" if score >= 25 else "LOW"
    # Confidence grows with the number of sources that actually answered.
    confidence = min(95, 30 + 15 * len(usable)) if usable else 10
    verdict = "malicious" if score >= 55 else "suspicious" if score >= 25 else "benign" if usable else "unknown"
    return {
        "score": score,
        "threatLevel": level,
        "verdict": verdict,
        "confidence": confidence,
        "sourcesAnswered": len(usable),
        "riskFactors": [e.summary for e in usable if e.signal in ("malicious", "suspicious")],
    }


async def investigate(value: str, kind: str) -> Dict[str, Any]:
    settings = get_settings()
    public = settings.OSINT_ENABLE_PUBLIC_SOURCES
    async with httpx.AsyncClient(
        timeout=settings.OSINT_TIMEOUT_SECONDS,
        headers={"User-Agent": f"{settings.APP_NAME}/{settings.APP_VERSION}"},
    ) as client:
        tasks = [
            _timed(abuseipdb(client, value, kind)),
            _timed(virustotal(client, value, kind)),
        ]
        if public:
            tasks = [
                _timed(dns_lookup(value, kind)),
                _timed(rdap_lookup(client, value, kind)),
                _timed(shodan_internetdb(client, value, kind)),
                _timed(nvd_cve(client, value, kind)),
            ] + tasks
        evidence = await asyncio.gather(*tasks)
    evidence = [e for e in evidence if e.status != "not_applicable"]
    return {"target": value, "type": kind, "evidence": [e.to_dict() for e in evidence], **score_evidence(evidence)}


def connector_status() -> List[Dict[str, Any]]:
    s = get_settings()
    public = "ready" if s.OSINT_ENABLE_PUBLIC_SOURCES else "disabled"
    return [
        {"name": "Gemini", "kind": "AI model", "state": "ready" if s.gemini_configured else "not_configured",
         "note": s.GEMINI_MODEL if s.gemini_configured else "Set GEMINI_API_KEY for AI answers"},
        {"name": "AbuseIPDB", "kind": "Reputation", "state": "ready" if s.ABUSEIPDB_API_KEY else "not_configured",
         "note": "IP abuse reports"},
        {"name": "VirusTotal", "kind": "Reputation", "state": "ready" if s.VIRUSTOTAL_API_KEY else "not_configured",
         "note": "Multi-engine verdicts"},
        {"name": "Shodan InternetDB", "kind": "Exposure", "state": public, "note": "Open ports and CVEs, no key"},
        {"name": "RDAP", "kind": "Ownership", "state": public, "note": "Registry ownership, no key"},
        {"name": "NVD", "kind": "Vulnerability", "state": public, "note": "CVE details, no key"},
        {"name": "DNS", "kind": "Resolution", "state": public, "note": "System resolver"},
    ]
