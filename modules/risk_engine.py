"""Explainable Dual-Score Risk Engine & Threat Investigation Orchestrator (Formula v2.0.0)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from modules.threat_intel import run_threat_intelligence
from modules.url_analyzer import analyze_payload
from modules.website_inspector import inspect_website_security

FORMULA_VERSION = "2.0.0"

HEURISTIC_DISCLAIMER = (
    "Assessment Notice: QR Shield combines deterministic URL heuristics, passive website "
    "configuration checks, and external threat-intelligence lookups (VirusTotal API v3 & "
    "abuse.ch URLhaus). No automated assessment can guarantee a website is safe, and "
    "insufficient provider coverage is never treated as proof of safety."
)

NON_URL_INFO_TYPES = {
    "plain_text": "Plain Text",
    "wifi_config": "Wi-Fi Network Config",
    "contact_card": "Contact Card (vCard/MECARD)",
    "phone_number": "Phone Number",
    "email_address": "Email Address",
}


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def classify_threat_score(score: int) -> dict[str, str]:
    """Map numeric Threat Risk Score (0-100) to the 5-band classification rubric."""
    if score >= 80:
        return {
            "label": "Critical",
            "level": "high",
            "color": "red",
            "summary": "Confirmed or severe threat indicators detected. Do NOT visit this destination or submit any data.",
        }
    if score >= 60:
        return {
            "label": "High",
            "level": "high",
            "color": "red",
            "summary": "High-severity phishing, malware, or obfuscation indicators were detected. Avoid opening this link.",
        }
    if score >= 40:
        return {
            "label": "Moderate",
            "level": "medium",
            "color": "yellow",
            "summary": "Multiple suspicious or opaque characteristics were detected. Verify the destination independently before proceeding.",
        }
    if score >= 20:
        return {
            "label": "Guarded",
            "level": "guarded",
            "color": "cyan",
            "summary": "Minor structural warnings or unverified properties were observed. Double-check the domain before trusting it.",
        }
    return {
        "label": "Low",
        "level": "low",
        "color": "green",
        "summary": "No known threats detected by the sources checked and minimal structural risk signals observed.",
    }


def compute_posture_score(
    analysis: dict[str, Any],
    website_security: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute Website Security Posture Score (0-100) purely from observable technical config.

    Completely separate from malicious reputation / phishing heuristics.
    """
    if analysis["content_type"] != "url":
        return {
            "score": None,
            "grade": "N/A",
            "available": False,
            "breakdown": [],
            "note": "Security posture applies only to HTTP/HTTPS websites.",
        }

    if not website_security or not website_security.get("checked"):
        reason = (website_security or {}).get("error") or "Website technical inspection was not run."
        return {
            "score": None,
            "grade": "N/A",
            "available": False,
            "breakdown": [],
            "note": reason,
        }

    if website_security.get("ssrf_blocked"):
        return {
            "score": None,
            "grade": "N/A",
            "available": False,
            "breakdown": [],
            "note": f"Technical inspection blocked by SSRF policy: {website_security.get('ssrf_reason')}",
        }

    if not website_security.get("reachable") and not website_security.get("tls", {}).get("https_available"):
        return {
            "score": None,
            "grade": "N/A",
            "available": False,
            "breakdown": [],
            "note": website_security.get("error") or "Target website was unreachable during passive inspection.",
        }

    score = 0
    breakdown: list[dict[str, Any]] = []
    tls = website_security.get("tls") or {}
    final_scheme = urlsplit(website_security.get("final_url") or analysis.get("normalized_url") or "").scheme.lower()
    https_ok = final_scheme == "https" or bool(tls.get("https_available"))

    if https_ok:
        score += 30
        breakdown.append({"control": "HTTPS Transport", "points": 30, "max_points": 30, "status": "pass"})
    else:
        breakdown.append({"control": "HTTPS Transport", "points": 0, "max_points": 30, "status": "fail"})

    if tls.get("cert_valid") and tls.get("hostname_matched") and not tls.get("expired"):
        score += 20
        breakdown.append({"control": "Valid & Matched SSL Certificate", "points": 20, "max_points": 20, "status": "pass"})
    else:
        breakdown.append({"control": "Valid & Matched SSL Certificate", "points": 0, "max_points": 20, "status": "fail"})

    tls_ver = tls.get("tls_version") or ""
    if tls_ver in {"TLSv1.2", "TLSv1.3"}:
        score += 10
        breakdown.append({"control": f"Modern TLS ({tls_ver})", "points": 10, "max_points": 10, "status": "pass"})
    else:
        breakdown.append({"control": "Modern TLS (1.2 / 1.3)", "points": 0, "max_points": 10, "status": "warn" if https_ok else "fail"})

    headers_info = website_security.get("headers") or {}
    for h_item in headers_info.get("items", []):
        pts = int(h_item["points"]) if h_item.get("present") else 0
        score += pts
        breakdown.append(
            {
                "control": h_item["label"],
                "points": pts,
                "max_points": int(h_item["points"]),
                "status": "pass" if h_item.get("present") else "warn",
            }
        )

    final_posture = min(100, max(0, score))
    if final_posture >= 85:
        grade = "Strong"
    elif final_posture >= 60:
        grade = "Adequate"
    elif final_posture >= 35:
        grade = "Weak"
    else:
        grade = "Poor"

    return {
        "score": final_posture,
        "grade": grade,
        "available": True,
        "breakdown": breakdown,
        "note": (
            "Measures observable HTTPS, TLS, and HTTP security headers only. "
            "A high Security Posture Score does NOT prove a site is legitimate or safe."
        ),
    }


def _build_finding(
    finding_id: str,
    title: str,
    category: str,
    severity: str,
    points: int,
    reason: str,
    evidence: str,
    source: str,
    timestamp: str,
) -> dict[str, Any]:
    return {
        "id": finding_id,
        "title": title,
        "category": category,
        "severity": severity,
        "points": points,
        "reason": reason,
        "evidence": evidence,
        "source": source,
        "timestamp": timestamp,
    }


def evaluate_risk(
    analysis: dict[str, Any],
    *,
    threat_intel: dict[str, Any] | None = None,
    website_security: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute explainable Threat Risk Score, Security Posture Score, Confidence & Report."""
    now_str = _utc_now_str()
    content_type = analysis["content_type"]
    checks = analysis["checks"]
    findings: list[dict[str, Any]] = []
    score = 0

    posture = compute_posture_score(analysis, website_security)

    # ------------------------------------------------------------------
    # 1. Non-URL Payloads (Plain Text, Wi-Fi, Contact Card, Phone, Email)
    # ------------------------------------------------------------------
    if content_type in NON_URL_INFO_TYPES:
        friendly_type = NON_URL_INFO_TYPES[content_type]
        if checks["has_script_payload"]:
            score += 70
            findings.append(
                _build_finding(
                    "script_payload_text",
                    "Executable Script Pattern in Payload",
                    "Suspicious Characters",
                    "high",
                    70,
                    "The payload contains script-like syntax that could execute or trigger injection if handled improperly.",
                    analysis["raw_payload"][:120],
                    "URL & Payload Heuristics",
                    now_str,
                )
            )
        if checks["has_null_or_control"]:
            score += 20
            findings.append(
                _build_finding(
                    "control_chars_text",
                    "Control Characters Detected",
                    "Encoding",
                    "medium",
                    20,
                    "Non-printable control characters or null bytes were detected in the decoded QR text.",
                    "Contains control bytes",
                    "URL & Payload Heuristics",
                    now_str,
                )
            )
        if checks["embedded_urls_in_text"]:
            score += 20
            findings.append(
                _build_finding(
                    "embedded_url_in_text",
                    f"URL Embedded Inside {friendly_type}",
                    "Obfuscation",
                    "medium",
                    20,
                    "A web URL is embedded inside a non-URL payload. Inspect the link independently before visiting.",
                    ", ".join(checks["embedded_urls_in_text"][:3]),
                    "URL & Payload Heuristics",
                    now_str,
                )
            )
        if not findings:
            findings.append(
                _build_finding(
                    "non_url_payload_info",
                    f"{friendly_type} Payload (Not a Website URL)",
                    "Payload Classification",
                    "info",
                    0,
                    f"Identified as a {friendly_type} QR payload. Website threat-intelligence lookups were not required.",
                    analysis.get("classification_note") or friendly_type,
                    "QR Payload Classifier",
                    now_str,
                )
            )

        final_score = min(100, max(0, score))
        band = classify_threat_score(final_score)
        indicators = [
            {"label": "Payload Type", "status": "info", "detail": friendly_type},
            {
                "label": "Script / Injection Check",
                "status": "fail" if checks["has_script_payload"] else "pass",
                "detail": "Script signature found" if checks["has_script_payload"] else "No script signatures",
            },
            {
                "label": "Control Characters",
                "status": "warn" if checks["has_null_or_control"] else "pass",
                "detail": "Control bytes found" if checks["has_null_or_control"] else "Printable payload",
            },
        ]
        recommendations = [
            f"Verify this {friendly_type.lower()} payload matches what you expected from the QR source.",
            "For Wi-Fi QR codes, never join unknown open networks without verifying the SSID with the venue.",
        ]
        coverage = {
            "confidence_level": "High",
            "providers_checked": 0,
            "providers_total": 2,
            "providers_unavailable": 0,
            "usable_evidence_sources": 1,
            "scan_status": "non_url",
            "assessed_at": now_str,
            "formula_version": FORMULA_VERSION,
            "verdict_note": f"Classified as {friendly_type}; URL threat feeds do not apply.",
        }
        return _assemble_return(
            score=final_score,
            classification=band["label"],
            level=band["level"],
            color=band["color"],
            summary=band["summary"],
            posture=posture,
            coverage=coverage,
            findings=findings,
            indicators=indicators,
            recommendations=recommendations,
            analysis=analysis,
            threat_intel=threat_intel,
            website_security=website_security,
        )

    # ------------------------------------------------------------------
    # 2. Dangerous / Non-HTTP URI Schemes (javascript:, data:, file:)
    # ------------------------------------------------------------------
    if content_type == "non_http_scheme":
        scheme = (analysis.get("scheme") or "unknown").lower()
        is_dangerous = scheme in {"javascript", "data", "vbscript", "file"}
        pts = 90 if is_dangerous else 35
        score += pts
        findings.append(
            _build_finding(
                "non_http_scheme",
                f"Dangerous or Non-Web URI Scheme ({scheme}:)",
                "Protocol Security",
                "high" if is_dangerous else "medium",
                pts,
                (
                    f"The '{scheme}:' URI scheme can execute scripts or access local files instead of loading a normal webpage."
                    if is_dangerous
                    else f"The '{scheme}:' scheme is a custom non-HTTP URI handler."
                ),
                analysis["raw_payload"][:120],
                "URL & Payload Heuristics",
                now_str,
            )
        )
        final_score = min(100, max(0, score))
        band = classify_threat_score(final_score)
        indicators = [
            {"label": "URI Scheme", "status": "fail" if is_dangerous else "warn", "detail": f"{scheme}:"},
            {"label": "Execution Risk", "status": "fail" if is_dangerous else "info", "detail": "Script/local scheme" if is_dangerous else "External app handler"},
        ]
        recommendations = [
            "Do NOT open or paste javascript:, data:, vbscript:, or file: URIs into any browser.",
            "Treat QR codes containing executable URI schemes as hostile.",
        ]
        coverage = {
            "confidence_level": "High",
            "providers_checked": 0,
            "providers_total": 2,
            "providers_unavailable": 0,
            "usable_evidence_sources": 1,
            "scan_status": "non_url",
            "assessed_at": now_str,
            "formula_version": FORMULA_VERSION,
            "verdict_note": "Dangerous or custom non-HTTP URI detected locally.",
        }
        return _assemble_return(
            score=final_score,
            classification=band["label"],
            level=band["level"],
            color=band["color"],
            summary=band["summary"],
            posture=posture,
            coverage=coverage,
            findings=findings,
            indicators=indicators,
            recommendations=recommendations,
            analysis=analysis,
            threat_intel=threat_intel,
            website_security=website_security,
        )

    # ------------------------------------------------------------------
    # 3. Malformed URLs
    # ------------------------------------------------------------------
    if content_type == "malformed_url":
        score += 45
        findings.append(
            _build_finding(
                "malformed_url",
                "Malformed URL Structure",
                "URL Syntax",
                "medium",
                45,
                "The decoded QR payload resembles a URL but violates standard RFC URL syntax, indicating broken encoding or parser evasion.",
                analysis.get("parse_error") or "Invalid URL syntax",
                "URL & Payload Heuristics",
                now_str,
            )
        )
        if checks["has_script_payload"]:
            score += 35
            findings.append(
                _build_finding(
                    "malformed_script",
                    "Script Injection Signature",
                    "Suspicious Characters",
                    "high",
                    35,
                    "Script tags or event-handler patterns were found inside the malformed payload.",
                    analysis["raw_payload"][:100],
                    "URL & Payload Heuristics",
                    now_str,
                )
            )
        if checks["has_null_or_control"]:
            score += 15
            findings.append(
                _build_finding(
                    "malformed_control_chars",
                    "Control Characters / Whitespace",
                    "Encoding",
                    "medium",
                    15,
                    "Unexpected whitespace or control bytes appear inside the URL string.",
                    "Non-standard whitespace or control bytes",
                    "URL & Payload Heuristics",
                    now_str,
                )
            )
        final_score = min(100, max(0, score))
        band = classify_threat_score(final_score)
        indicators = [
            {"label": "URL Syntax", "status": "fail", "detail": analysis.get("parse_error") or "Invalid URL format"},
            {"label": "External Intel", "status": "warn", "detail": "Skipped (malformed URL)"},
        ]
        recommendations = [
            "Do not manually edit or visit a malformed QR link unless verified from an official source.",
        ]
        coverage = {
            "confidence_level": "Moderate",
            "providers_checked": 0,
            "providers_total": 2,
            "providers_unavailable": 0,
            "usable_evidence_sources": 1,
            "scan_status": "malformed",
            "assessed_at": now_str,
            "formula_version": FORMULA_VERSION,
            "verdict_note": "Malformed URL flagged by local syntax rules.",
        }
        return _assemble_return(
            score=final_score,
            classification=band["label"],
            level=band["level"],
            color=band["color"],
            summary=band["summary"],
            posture=posture,
            coverage=coverage,
            findings=findings,
            indicators=indicators,
            recommendations=recommendations,
            analysis=analysis,
            threat_intel=threat_intel,
            website_security=website_security,
        )

    # ------------------------------------------------------------------
    # 4. Standard Web URL Scoring (Threat Intel + SSRF + Heuristics + Technical)
    # ------------------------------------------------------------------
    ti_providers = (threat_intel or {}).get("providers") or {}
    vt = ti_providers.get("virustotal") or {}
    uh = ti_providers.get("urlhaus") or {}

    providers_checked = int((threat_intel or {}).get("providers_checked", 0))
    providers_total = int((threat_intel or {}).get("providers_total", 2))
    providers_unavailable = int((threat_intel or {}).get("providers_unavailable", 2 - providers_checked))
    providers_not_indexed = int(
        (threat_intel or {}).get(
            "providers_not_indexed",
            1 if vt.get("status") == "not_found" else 0,
        )
    )
    providers_reachable = int(
        (threat_intel or {}).get(
            "providers_reachable",
            providers_checked + providers_not_indexed,
        )
    )
    vt_not_indexed = vt.get("status") == "not_found"

    confirmed_threat_awarded = False
    confirmed_sources: list[str] = []

    if vt.get("status") == "ok" and vt.get("match_found"):
        vt_details = vt.get("details") or {}
        vt_stats = vt_details.get("stats") or {}
        mal_cnt = int(vt_stats.get("malicious", 0) or 0)
        susp_cnt = int(vt_stats.get("suspicious", 0) or 0)
        total_eng = int(vt_stats.get("total_engines", 0) or 0)
        harmless_cnt = int(vt_stats.get("harmless", 0) or 0)
        undetected_cnt = int(vt_stats.get("undetected", 0) or 0)

        if mal_cnt > 0:
            pts = 75 if not confirmed_threat_awarded else 15
            confirmed_threat_awarded = True
            confirmed_sources.append("VirusTotal")
            score += pts
            findings.append(
                _build_finding(
                    "virustotal_malicious",
                    f"VirusTotal Malicious Detection ({mal_cnt}/{total_eng} engines)",
                    "Threat Intelligence",
                    "high",
                    pts,
                    (
                        f"VirusTotal security engines reported malicious activity for this URL "
                        f"({mal_cnt} malicious, {susp_cnt} suspicious, {harmless_cnt} harmless, "
                        f"{undetected_cnt} undetected)."
                    ),
                    f"Malicious: {mal_cnt}/{total_eng} | Reputation: {vt_details.get('reputation')}",
                    "VirusTotal API v3",
                    vt.get("checked_at") or now_str,
                )
            )
        elif susp_cnt > 0:
            pts = (45 if susp_cnt >= 2 else 35) if not confirmed_threat_awarded else 15
            confirmed_sources.append("VirusTotal (Suspicious)")
            score += pts
            findings.append(
                _build_finding(
                    "virustotal_suspicious",
                    f"VirusTotal Suspicious Flag ({susp_cnt}/{total_eng} engines)",
                    "Threat Intelligence",
                    "medium",
                    pts,
                    (
                        f"VirusTotal engines flagged this URL as suspicious "
                        f"({susp_cnt} suspicious, {harmless_cnt} harmless, {undetected_cnt} undetected)."
                    ),
                    f"Suspicious: {susp_cnt}/{total_eng} | Reputation: {vt_details.get('reputation')}",
                    "VirusTotal API v3",
                    vt.get("checked_at") or now_str,
                )
            )

    if uh.get("status") == "ok" and uh.get("match_found"):
        uh_details = uh.get("details") or {}
        url_status = str(uh_details.get("url_status") or "unknown").lower()
        base_uh_pts = 75 if url_status == "online" else 55
        # Avoid double-counting full confirmed threat points if VirusTotal already fired
        pts = base_uh_pts if not confirmed_threat_awarded else 15
        confirmed_threat_awarded = True
        confirmed_sources.append("URLhaus")
        score += pts
        tags_str = ", ".join(uh_details.get("tags") or []) or "none"
        findings.append(
            _build_finding(
                "urlhaus_threat_match",
                f"Malware Distribution Record Found (URLhaus #{uh_details.get('id')})",
                "Threat Intelligence",
                "high",
                pts,
                f"abuse.ch URLhaus lists this URL as a malware distribution endpoint (status: {url_status}, threat: {uh_details.get('threat') or 'malware'}).",
                f"Tags: {tags_str} | Payloads logged: {len(uh_details.get('payloads') or [])}",
                "abuse.ch URLhaus",
                uh.get("checked_at") or now_str,
            )
        )

    # SSRF block check (e.g., QR pointed to 127.0.0.1, 169.254.169.254, localhost, private LAN IP)
    if website_security and website_security.get("ssrf_blocked"):
        pts = 35
        score += pts
        findings.append(
            _build_finding(
                "ssrf_private_target",
                "Internal, Loopback, or Metadata Network Target",
                "Destination Safety",
                "high",
                pts,
                "The URL points to a private, loopback, link-local, or cloud-metadata address rather than a public website.",
                website_security.get("ssrf_reason") or "Blocked internal destination",
                "SSRF Guard",
                website_security.get("checked_at") or now_str,
            )
        )

    # Deduplicated structural & pattern heuristics
    if checks["uses_http"]:
        pts = 15
        score += pts
        findings.append(
            _build_finding(
                "uses_http",
                "Unencrypted HTTP Protocol",
                "Protocol Security",
                "medium",
                pts,
                (
                    "The URL omitted a protocol scheme and defaults to unencrypted HTTP."
                    if analysis["missing_scheme"]
                    else "The URL uses unencrypted HTTP instead of HTTPS, exposing traffic to interception."
                ),
                f"Scheme: {analysis.get('scheme') or 'missing'}",
                "URL Heuristics",
                now_str,
            )
        )
    elif checks["uses_https"]:
        findings.append(
            _build_finding(
                "uses_https_info",
                "HTTPS Transport Used (Not Proof of Safety)",
                "Protocol Security",
                "info",
                0,
                "HTTPS encrypts transport traffic, but phishing sites also use valid HTTPS certificates. Always verify domain ownership.",
                "Scheme: https",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["uses_ip_address"]:
        pts = 35
        score += pts
        findings.append(
            _build_finding(
                "uses_ip_address",
                "Raw or Obfuscated IP Address Host",
                "Destination Identity",
                "high",
                pts,
                "Legitimate public websites rarely distribute QR codes pointing directly to raw or encoded IP addresses.",
                checks["ip_detail"] or analysis.get("hostname") or "IP host",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["is_url_shortener"]:
        pts = 28
        score += pts
        findings.append(
            _build_finding(
                "url_shortener",
                "URL Shortening Service Detected",
                "Destination Transparency",
                "medium",
                pts,
                "Shortened URLs hide the true final destination until redirects occur.",
                f"Shortener: {checks['shortener_domain']}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["excessive_subdomains"]:
        pts = 15
        score += pts
        findings.append(
            _build_finding(
                "excessive_subdomains",
                "Excessive Subdomain Nesting",
                "Domain Structure",
                "medium",
                pts,
                "Deeply nested subdomains push the real registrable domain out of view on mobile screens.",
                f"Subdomain count: {analysis['subdomain_count']} (Registrable: {analysis.get('registrable_domain')})",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["has_userinfo_at"]:
        pts = 28
        score += pts
        findings.append(
            _build_finding(
                "userinfo_at",
                "Userinfo '@' Obfuscation in URL",
                "Obfuscation",
                "high",
                pts,
                "Text before '@' looks like a trusted host while the browser actually connects to the domain after '@'.",
                f"Actual host: {analysis.get('hostname')}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["has_punycode_or_unicode"]:
        pts = 25
        score += pts
        findings.append(
            _build_finding(
                "idn_homograph",
                "Punycode / Internationalized Domain Characters",
                "Obfuscation",
                "high",
                pts,
                "Punycode ('xn--') or non-ASCII domain characters can visually impersonate legitimate brands (IDN homograph attack).",
                f"Host: {analysis.get('hostname')}",
                "URL Heuristics",
                now_str,
            )
        )

    # Deduplicate brand impersonation vs typosquatting on the same brand
    impersonated = set(checks.get("brand_impersonation") or [])
    typosquatted = set(checks.get("typosquat_matches") or [])
    combined_brand_hits = sorted(impersonated | typosquatted)
    if impersonated:
        pts = 28
        score += pts
        findings.append(
            _build_finding(
                "brand_impersonation",
                "Potential Brand Impersonation in Domain",
                "Misleading Domain",
                "high",
                pts,
                f"The URL references brand name(s) ({', '.join(sorted(impersonated))}) on an unrelated domain ({analysis.get('registrable_domain')}).",
                f"Host: {analysis.get('hostname')}",
                "URL Heuristics",
                now_str,
            )
        )
    elif typosquatted:
        pts = 28
        score += pts
        findings.append(
            _build_finding(
                "typosquatting",
                "Lookalike / Typosquatted Domain Pattern",
                "Misleading Domain",
                "high",
                pts,
                f"Character substitutions resembling ({', '.join(combined_brand_hits)}) were detected in the domain.",
                f"Host: {analysis.get('hostname')}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["has_embedded_url"]:
        pts = 16
        score += pts
        findings.append(
            _build_finding(
                "embedded_url",
                "Embedded Redirect URL in Path or Query",
                "Obfuscation",
                "medium",
                pts,
                "Another URL appears inside the path or query string, suggesting an open redirect or chained link.",
                f"{analysis.get('path')}?{analysis.get('query')}"[:100],
                "URL Heuristics",
                now_str,
            )
        )

    if checks["has_double_slash_in_path"] or checks["has_backslash"]:
        pts = 12
        score += pts
        findings.append(
            _build_finding(
                "path_obfuscation",
                "Suspicious Slashes or Backslashes",
                "Obfuscation",
                "medium",
                pts,
                "Double slashes '//' in path or backslashes '\\' can confuse URL parsers.",
                analysis["raw_payload"][:100],
                "URL Heuristics",
                now_str,
            )
        )

    if checks["non_standard_port"]:
        pts = 12
        score += pts
        findings.append(
            _build_finding(
                "non_standard_port",
                "Non-Standard Network Port",
                "Protocol Security",
                "medium",
                pts,
                "Public web links typically use ports 80 or 443; unusual ports warrant extra scrutiny.",
                f"Port: {analysis.get('port')}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["risky_tld"]:
        pts = 15
        score += pts
        findings.append(
            _build_finding(
                "risky_tld",
                f"High-Abuse Top-Level Domain ({checks['risky_tld']})",
                "Misleading Domain",
                "medium",
                pts,
                "This TLD is frequently observed in disposable phishing campaigns.",
                f"TLD: {checks['risky_tld']}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["phishing_keywords"]:
        kw_list = checks["phishing_keywords"]
        pts = 16 if len(kw_list) >= 2 else 10
        score += pts
        findings.append(
            _build_finding(
                "phishing_keywords",
                "Credential or Urgency Keywords in URL",
                "Misleading Domain",
                "medium" if len(kw_list) >= 2 else "low",
                pts,
                "The URL contains keywords common in credential-harvesting or urgent lure links.",
                "Keywords: " + ", ".join(kw_list[:6]),
                "URL Heuristics",
                now_str,
            )
        )

    if checks["very_long_url"]:
        pts = 14
        score += pts
        findings.append(
            _build_finding(
                "very_long_url",
                "Unusually Long URL (>= 120 characters)",
                "URL Length",
                "medium",
                pts,
                "Very long URLs can conceal redirects or deceptive parameters off mobile screens.",
                f"Length: {analysis['url_length']} chars",
                "URL Heuristics",
                now_str,
            )
        )
    elif checks["unusual_length"]:
        pts = 8
        score += pts
        findings.append(
            _build_finding(
                "unusual_length",
                "Elevated URL Length (>= 75 characters)",
                "URL Length",
                "low",
                pts,
                "Longer-than-average URLs should be inspected carefully.",
                f"Length: {analysis['url_length']} chars",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["has_double_encoding"] or checks["has_null_or_control"] or checks["has_script_payload"]:
        pts = 22
        score += pts
        findings.append(
            _build_finding(
                "dangerous_encoding",
                "Suspicious Encoding or Script Characters",
                "Encoding",
                "high",
                pts,
                "Double percent-encoding (%25), null bytes, or script strings were found in the URL.",
                f"Encoded sequences: {checks['percent_encoded_count']}",
                "URL Heuristics",
                now_str,
            )
        )
    elif checks["has_encoded_delimiter"] or checks["percent_encoded_count"] >= 5:
        pts = 12
        score += pts
        findings.append(
            _build_finding(
                "heavy_encoding",
                "Heavy Percent-Encoding or Encoded Delimiters",
                "Encoding",
                "medium",
                pts,
                "Repeated percent-encoding or encoded delimiters (%40, %2F, %5C) may obscure URL structure.",
                f"Encoded sequences: {checks['percent_encoded_count']}",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["excessive_hyphens"]:
        pts = 10
        score += pts
        findings.append(
            _build_finding(
                "excessive_hyphens",
                "Excessive Hyphens in Domain Name",
                "Domain Structure",
                "low",
                pts,
                "Multiple hyphens are frequently used to construct deceptive lookalike hostnames.",
                f"{checks['hyphen_count']} hyphens",
                "URL Heuristics",
                now_str,
            )
        )

    if checks["excessive_query_params"]:
        pts = 8
        score += pts
        findings.append(
            _build_finding(
                "excessive_query_params",
                "High Number of Query Parameters",
                "URL Structure",
                "low",
                pts,
                "Numerous query parameters can obscure open redirects or tracking tokens.",
                f"{checks['query_param_count']} parameters",
                "URL Heuristics",
                now_str,
            )
        )

    # Website Inspector corroborating signals (redirects, newly registered RDAP age, invalid TLS)
    if website_security and website_security.get("checked") and not website_security.get("ssrf_blocked"):
        redirects = website_security.get("redirect_chain") or []
        if redirects:
            orig_host = analysis.get("hostname") or ""
            final_host = (urlsplit(website_security.get("final_url") or "").hostname or "").lower()
            if final_host and orig_host and final_host != orig_host:
                pts = 15
                score += pts
                findings.append(
                    _build_finding(
                        "cross_domain_redirect",
                        "Cross-Domain Redirect Detected",
                        "Redirects",
                        "medium",
                        pts,
                        f"The destination redirected across domains from '{orig_host}' to '{final_host}'.",
                        f"{len(redirects)} redirect hop(s) -> {website_security.get('final_url')}",
                        "Website Security Inspector",
                        website_security.get("checked_at") or now_str,
                    )
                )

        tls = website_security.get("tls") or {}
        if tls.get("https_available") and not tls.get("cert_valid"):
            pts = 16
            score += pts
            findings.append(
                _build_finding(
                    "invalid_tls_cert",
                    "Invalid or Untrusted SSL/TLS Certificate",
                    "Certificate Security",
                    "medium",
                    pts,
                    "The HTTPS server presented a certificate that failed validation (expired, untrusted issuer, or hostname mismatch).",
                    tls.get("error") or "Certificate validation failed",
                    "Website Security Inspector",
                    website_security.get("checked_at") or now_str,
                )
            )

        rdap = website_security.get("rdap") or {}
        age_days = rdap.get("domain_age_days")
        if isinstance(age_days, int) and age_days < 30:
            pts = 18
            score += pts
            findings.append(
                _build_finding(
                    "newly_registered_domain",
                    f"Newly Registered Domain ({age_days} days old)",
                    "Domain Intelligence",
                    "medium",
                    pts,
                    "Newly registered domains are statistically overrepresented in short-lived phishing campaigns.",
                    f"Registered: {rdap.get('registration_date')} (Registrar: {rdap.get('registrar') or 'Unknown'})",
                    "RDAP Domain Registry",
                    website_security.get("checked_at") or now_str,
                )
            )

    final_score = min(100, max(0, score))

    # Confidence, Coverage & Incomplete Assessment Rule (Part 8.C)
    usable_sources = 1  # Local URL analyzer always ran
    if website_security and website_security.get("checked"):
        usable_sources += 1
    usable_sources += providers_checked

    if providers_checked == 0:
        if final_score >= 40:
            band = classify_threat_score(final_score)
            classification_label = band["label"]
            level = band["level"]
            color = band["color"]
            summary = band["summary"]
            scan_status = "partial"
            confidence_level = "Low"
            verdict_note = (
                "No completed external reputation assessments (VirusTotal has no existing report; URLhaus unavailable); risk flagged from structural heuristics."
                if vt_not_indexed
                else "Threat intelligence feeds were unavailable; risk flagged from structural heuristics."
            )
        else:
            classification_label = "Incomplete Assessment"
            level = "medium"
            color = "yellow"
            summary = (
                "No completed threat-intelligence reputation assessments were available for this URL. "
                "Insufficient evidence is available to declare this URL low risk."
            )
            scan_status = "incomplete"
            confidence_level = "Insufficient"
            verdict_note = (
                "Assessment incomplete: No existing VirusTotal report is available for this URL, and URLhaus did not return a valid assessment."
                if vt_not_indexed
                else "Assessment incomplete: neither VirusTotal nor URLhaus returned a completed reputation assessment."
            )
    else:
        band = classify_threat_score(final_score)
        classification_label = band["label"]
        level = band["level"]
        color = band["color"]
        summary = band["summary"]
        scan_status = "complete" if providers_checked == providers_total else "partial"
        if confirmed_threat_awarded or providers_checked == providers_total:
            confidence_level = "High"
        else:
            confidence_level = "Moderate"
        if confirmed_sources:
            verdict_note = f"Threat match corroborated by {', '.join(confirmed_sources)}."
        elif vt_not_indexed:
            verdict_note = (
                f"No known threats detected by assessed source(s) ({providers_checked}/{providers_total}). "
                "No existing VirusTotal report is available for this URL. This does not guarantee website safety."
            )
        else:
            verdict_note = "No known threats detected by the sources checked. This does not guarantee website safety."

    coverage = {
        "confidence_level": confidence_level,
        "providers_checked": providers_checked,
        "providers_reachable": providers_reachable,
        "providers_not_indexed": providers_not_indexed,
        "providers_total": providers_total,
        "providers_unavailable": providers_unavailable,
        "usable_evidence_sources": usable_sources,
        "scan_status": scan_status,
        "assessed_at": now_str,
        "formula_version": FORMULA_VERSION,
        "verdict_note": verdict_note,
    }

    # Indicators grid
    if confirmed_sources:
        ti_ind_status = "fail"
        ti_ind_detail = f"Matched: {', '.join(confirmed_sources)}"
    elif providers_checked == 0:
        ti_ind_status = "warn"
        ti_ind_detail = (
            "0/2 assessed (VirusTotal: no existing report)"
            if vt_not_indexed
            else "0/2 providers available"
        )
    elif vt_not_indexed:
        ti_ind_status = "warn"
        ti_ind_detail = f"{providers_checked}/{providers_total} assessed (VirusTotal: not indexed)"
    else:
        ti_ind_status = "pass"
        ti_ind_detail = f"No matches ({providers_checked}/{providers_total} assessed)"

    indicators = [
        {
            "label": "Threat Intelligence",
            "status": ti_ind_status,
            "detail": ti_ind_detail,
        },
        {
            "label": "Transport & TLS",
            "status": (
                "warn"
                if checks["uses_http"]
                else (
                    "fail"
                    if (website_security and website_security.get("tls", {}).get("https_available") and not website_security.get("tls", {}).get("cert_valid"))
                    else "info"
                )
            ),
            "detail": "HTTP (Unencrypted)" if checks["uses_http"] else "HTTPS (Verify domain owner)",
        },
        {
            "label": "Host Identity",
            "status": "fail" if checks["uses_ip_address"] else "pass",
            "detail": (
                checks["ip_detail"] or "IP literal"
                if checks["uses_ip_address"]
                else f"Domain: {analysis.get('registrable_domain')}"
            ),
        },
        {
            "label": "URL Shortener",
            "status": "warn" if checks["is_url_shortener"] else "pass",
            "detail": f"Shortener: {checks['shortener_domain']}" if checks["is_url_shortener"] else "Direct destination",
        },
        {
            "label": "Obfuscation & Encoding",
            "status": (
                "fail"
                if (checks["has_userinfo_at"] or checks["has_punycode_or_unicode"] or checks["has_double_encoding"] or checks["has_script_payload"])
                else ("warn" if (checks["has_embedded_url"] or checks["has_double_slash_in_path"] or checks["percent_encoded_count"] >= 5) else "pass")
            ),
            "detail": f"{checks['percent_encoded_count']} encoded sequence(s)",
        },
        {
            "label": "Brand & Domain Spoofing",
            "status": "fail" if combined_brand_hits else ("warn" if (checks["risky_tld"] or len(checks["phishing_keywords"]) >= 2) else "pass"),
            "detail": f"Lookalike: {', '.join(combined_brand_hits)}" if combined_brand_hits else "No spoofing patterns",
        },
    ]

    recommendations = _build_recommendations(
        classification_label=classification_label,
        checks=checks,
        confirmed_sources=confirmed_sources,
        providers_checked=providers_checked,
        vt_not_indexed=vt_not_indexed,
        posture=posture,
    )

    return _assemble_return(
        score=final_score,
        classification=classification_label,
        level=level,
        color=color,
        summary=summary,
        posture=posture,
        coverage=coverage,
        findings=findings,
        indicators=indicators,
        recommendations=recommendations,
        analysis=analysis,
        threat_intel=threat_intel,
        website_security=website_security,
    )


def _build_recommendations(
    *,
    classification_label: str,
    checks: dict[str, Any],
    confirmed_sources: list[str],
    providers_checked: int,
    vt_not_indexed: bool = False,
    posture: dict[str, Any],
) -> list[str]:
    recs: list[str] = []
    if confirmed_sources:
        recs.append(
            f"Do NOT visit this URL. Confirmed threat intelligence ({', '.join(confirmed_sources)}) flagged it as dangerous."
        )
    elif classification_label in {"Critical", "High"}:
        recs.append(
            "Do NOT open this link or enter passwords, OTPs, or payment details."
        )
    elif classification_label == "Incomplete Assessment":
        recs.append(
            "Treat this link with caution because external threat-intelligence feeds were unavailable during this scan."
        )
    elif classification_label in {"Moderate", "Guarded"}:
        recs.append(
            "Verify the exact registrable domain independently before opening the destination."
        )
    else:
        recs.append(
            "No known threats were detected by the checked sources, but always confirm the domain spelling matches your expected organization."
        )

    if checks["uses_http"]:
        recs.append("Avoid transmitting credentials or personal data over unencrypted HTTP links.")
    if checks["is_url_shortener"]:
        recs.append("Confirm who generated the shortened QR link before following any redirect.")
    if posture.get("available") and isinstance(posture.get("score"), int) and posture["score"] < 50:
        recs.append(
            "The target website has weak technical security headers or TLS configuration; avoid sensitive transactions."
        )
    recs.append("Remember: a valid HTTPS padlock or high posture score only measures transport security, not site trustworthiness.")
    if vt_not_indexed:
        recs.append("No existing VirusTotal report is available for this URL; unindexed destinations should still be verified manually.")
    elif providers_checked == 1:
        recs.append("Only 1 of 2 external threat-intelligence providers returned a completed assessment; verify independently for higher confidence.")
    return recs


def _assemble_return(
    *,
    score: int,
    classification: str,
    level: str,
    color: str,
    summary: str,
    posture: dict[str, Any],
    coverage: dict[str, Any],
    findings: list[dict[str, Any]],
    indicators: list[dict[str, Any]],
    recommendations: list[str],
    analysis: dict[str, Any],
    threat_intel: dict[str, Any] | None,
    website_security: dict[str, Any] | None,
) -> dict[str, Any]:
    report = {
        "formula_version": FORMULA_VERSION,
        "coverage": coverage,
        "posture": posture,
        "url_analysis": {
            "raw_payload": analysis["raw_payload"],
            "normalized_url": analysis.get("normalized_url"),
            "content_type": analysis["content_type"],
            "scheme": analysis.get("scheme"),
            "hostname": analysis.get("hostname"),
            "registrable_domain": analysis.get("registrable_domain"),
            "port": analysis.get("port"),
            "path": analysis.get("path"),
            "query": analysis.get("query"),
            "subdomain_count": analysis.get("subdomain_count"),
            "url_length": analysis.get("url_length"),
            "checks": analysis.get("checks"),
        },
        "threat_intel": threat_intel or {
            "providers": {},
            "providers_list": [],
            "providers_checked": 0,
            "providers_total": 2,
            "providers_unavailable": 0,
            "any_match": False,
        },
        "website_security": website_security or {
            "checked": False,
            "reachable": False,
            "ssrf_blocked": False,
            "final_url": analysis.get("normalized_url") or analysis["raw_payload"],
            "redirect_chain": [],
            "dns": {"resolved": False, "ips": [], "reverse_dns": None},
            "tls": {"checked": False},
            "headers": {"present_count": 0, "total_checked": 6, "items": []},
            "rdap": {"available": False},
            "page_signals": {},
        },
    }

    return {
        "score": score,
        "posture_score": posture["score"],
        "classification": classification,
        "level": level,
        "color": color,
        "summary": summary,
        "confidence_level": coverage["confidence_level"],
        "providers_checked": coverage["providers_checked"],
        "providers_total": coverage["providers_total"],
        "scan_status": coverage["scan_status"],
        "findings": findings,
        "indicators": indicators,
        "recommendations": recommendations,
        "disclaimer": HEURISTIC_DISCLAIMER,
        "report": report,
    }


def run_full_investigation(
    raw_payload: str,
    *,
    db_path: Path | str | None = None,
    enable_network: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run full QR/URL investigation: URL heuristics + Threat Intel + Website Security + Dual Scoring."""
    analysis = analyze_payload(raw_payload)
    threat_intel = None
    website_security = None

    if analysis["content_type"] == "url" and enable_network:
        target_url = analysis["normalized_url"]
        reg_domain = analysis.get("registrable_domain")

        with ThreadPoolExecutor(max_workers=2) as pool:
            ti_future = pool.submit(run_threat_intelligence, target_url, db_path=db_path)
            ws_future = pool.submit(
                inspect_website_security,
                target_url,
                registrable_domain=reg_domain,
                enable_network=True,
            )
            threat_intel = ti_future.result()
            website_security = ws_future.result()

        # If a verified redirect landed on a different URL, check the final URL against threat intel too
        final_url = (website_security or {}).get("final_url")
        if (
            final_url
            and final_url != target_url
            and not (website_security or {}).get("ssrf_blocked")
        ):
            final_ti = run_threat_intelligence(final_url, db_path=db_path)
            if final_ti.get("any_match"):
                # Merge final destination threat match into threat_intel
                for p_key, p_val in final_ti.get("providers", {}).items():
                    if p_val.get("match_found"):
                        p_val["details"]["note"] = f"[Final Redirect Destination] {p_val['details'].get('note', '')}"
                        threat_intel["providers"][p_key] = p_val
                threat_intel["providers_list"] = list(threat_intel["providers"].values())
                threat_intel["providers_checked"] = sum(
                    1 for p in threat_intel["providers_list"] if p.get("status") == "ok"
                )
                threat_intel["providers_reachable"] = sum(
                    1 for p in threat_intel["providers_list"] if p.get("status") in ("ok", "not_found")
                )
                threat_intel["providers_not_indexed"] = sum(
                    1 for p in threat_intel["providers_list"] if p.get("status") == "not_found"
                )
                threat_intel["providers_unavailable"] = sum(
                    1 for p in threat_intel["providers_list"] if p.get("status") in ("error", "not_configured")
                )
                threat_intel["any_match"] = True

    risk_report = evaluate_risk(
        analysis,
        threat_intel=threat_intel,
        website_security=website_security,
    )
    return analysis, risk_report
