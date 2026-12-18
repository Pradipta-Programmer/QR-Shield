"""SSRF-safe Website Security Posture & Domain Inspector (passive checks only)."""

from __future__ import annotations

import html
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import requests

from modules.ssrf_guard import safe_fetch_url_metadata, validate_public_url

SECURITY_HEADER_SPECS: list[tuple[str, str, int, str]] = [
    (
        "strict-transport-security",
        "Strict-Transport-Security (HSTS)",
        10,
        "Enforces HTTPS connections and prevents protocol-downgrade attacks.",
    ),
    (
        "content-security-policy",
        "Content-Security-Policy (CSP)",
        10,
        "Restricts script and resource origins to mitigate XSS and injection.",
    ),
    (
        "x-frame-options",
        "X-Frame-Options",
        5,
        "Protects users against clickjacking in embedded frames.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options",
        5,
        "Prevents MIME-type sniffing attacks (expects 'nosniff').",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        5,
        "Controls how much referrer information is shared on outbound navigation.",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        5,
        "Restricts browser features like camera, microphone, and geolocation.",
    ),
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
PASSWORD_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password['\"]?", re.IGNORECASE)


def _format_x509_name(pairs: tuple[Any, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in pairs or ():
        for k, v in rdn:
            out[str(k)] = str(v)
    return out


def _parse_cert_time(cert_time_str: str | None) -> datetime | None:
    if not cert_time_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(cert_time_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def inspect_tls_certificate(
    hostname: str,
    pinned_ip: str,
    port: int = 443,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Inspect TLS protocol version, cipher, and X.509 certificate via pinned IP."""
    result: dict[str, Any] = {
        "checked": True,
        "https_available": False,
        "cert_valid": False,
        "hostname_matched": False,
        "expired": False,
        "tls_version": None,
        "cipher": None,
        "issuer": None,
        "subject_cn": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "san_count": 0,
        "error": None,
    }

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((pinned_ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                cipher_info = tls_sock.cipher()
                result["https_available"] = True
                result["cert_valid"] = True
                result["hostname_matched"] = True
                result["tls_version"] = tls_sock.version()
                result["cipher"] = cipher_info[0] if cipher_info else None

                issuer_map = _format_x509_name(cert.get("issuer", ()))
                subject_map = _format_x509_name(cert.get("subject", ()))
                result["issuer"] = (
                    issuer_map.get("organizationName")
                    or issuer_map.get("commonName")
                    or "Unknown Issuer"
                )
                result["subject_cn"] = subject_map.get("commonName") or hostname

                not_before_dt = _parse_cert_time(cert.get("notBefore"))
                not_after_dt = _parse_cert_time(cert.get("notAfter"))
                result["not_before"] = not_before_dt.strftime("%Y-%m-%d %H:%M UTC") if not_before_dt else cert.get("notBefore")
                result["not_after"] = not_after_dt.strftime("%Y-%m-%d %H:%M UTC") if not_after_dt else cert.get("notAfter")

                if not_after_dt is not None:
                    delta = not_after_dt - datetime.now(timezone.utc)
                    result["days_remaining"] = delta.days
                    result["expired"] = delta.total_seconds() < 0

                san = cert.get("subjectAltName") or ()
                result["san_count"] = len(san)
                return result
    except ssl.SSLCertVerificationError as exc:
        err_text = str(exc)
        result["https_available"] = True
        result["cert_valid"] = False
        result["expired"] = "expired" in err_text.lower()
        result["hostname_matched"] = "mismatch" not in err_text.lower() and "hostname" not in err_text.lower()
        result["error"] = f"Certificate verification failed: {exc.verify_message or err_text}"
        return result
    except (ssl.SSLError, TimeoutError, socket.timeout, OSError) as exc:
        result["error"] = f"TLS handshake unavailable: {exc}"
        return result


def lookup_rdap_domain_info(registrable_domain: str | None, timeout: float = 3.0) -> dict[str, Any]:
    """Passive RDAP lookup for domain age, registrar, and nameservers (best-effort)."""
    base: dict[str, Any] = {
        "available": False,
        "domain": registrable_domain,
        "registrar": None,
        "registration_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "nameservers": [],
        "status": [],
        "note": "RDAP domain registration data unavailable.",
    }
    if not registrable_domain or "." not in registrable_domain:
        return base

    # Skip IP literals
    if registrable_domain.replace(".", "").isdigit() or ":" in registrable_domain:
        base["note"] = "Domain registration lookup not applicable to IP addresses."
        return base

    try:
        resp = requests.get(
            f"https://rdap.org/domain/{registrable_domain}",
            timeout=timeout,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        if resp.status_code != 200:
            base["note"] = f"RDAP returned HTTP {resp.status_code}."
            return base
        data = resp.json()
        if not isinstance(data, dict):
            return base

        reg_date = None
        exp_date = None
        for ev in data.get("events", []):
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction", "")).lower()
            ev_date = ev.get("eventDate")
            if action == "registration" and ev_date:
                reg_date = str(ev_date)
            elif action == "expiration" and ev_date:
                exp_date = str(ev_date)

        age_days = None
        if reg_date:
            try:
                dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            except ValueError:
                pass

        registrar_name = None
        for ent in data.get("entities", []):
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in ent.get("roles", [])]
            if "registrar" in roles:
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar_name = str(item[3])
                            break
                if registrar_name:
                    break

        nameservers = [
            str(ns.get("ldhName")).lower()
            for ns in data.get("nameservers", [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ][:8]

        statuses = [str(s) for s in data.get("status", []) if s][:6]

        return {
            "available": True,
            "domain": registrable_domain,
            "registrar": registrar_name,
            "registration_date": reg_date[:10] if reg_date else None,
            "expiration_date": exp_date[:10] if exp_date else None,
            "domain_age_days": age_days,
            "nameservers": nameservers,
            "status": statuses,
            "note": "Retrieved via public RDAP registry.",
        }
    except (requests.RequestException, ValueError):
        return base


def inspect_website_security(
    url: str,
    *,
    registrable_domain: str | None = None,
    enable_network: bool = True,
) -> dict[str, Any]:
    """Run SSRF-safe passive inspection of DNS, TLS/SSL, security headers, and RDAP."""
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    report: dict[str, Any] = {
        "checked": False,
        "reachable": False,
        "ssrf_blocked": False,
        "ssrf_reason": None,
        "final_url": url,
        "status_code": None,
        "redirect_chain": [],
        "dns": {
            "resolved": False,
            "ips": [],
            "reverse_dns": None,
        },
        "tls": {
            "checked": False,
            "https_available": False,
            "cert_valid": False,
            "hostname_matched": False,
            "expired": False,
            "tls_version": None,
            "cipher": None,
            "issuer": None,
            "subject_cn": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "error": None,
        },
        "headers": {
            "present_count": 0,
            "total_checked": len(SECURITY_HEADER_SPECS),
            "items": [],
        },
        "rdap": {
            "available": False,
            "domain": registrable_domain,
            "registrar": None,
            "registration_date": None,
            "expiration_date": None,
            "domain_age_days": None,
            "nameservers": [],
            "status": [],
            "note": "Not queried.",
        },
        "page_signals": {
            "title": None,
            "has_password_field": False,
            "content_type": "",
        },
        "error": None,
        "checked_at": checked_at,
    }

    if not enable_network:
        report["error"] = "Network inspection disabled."
        return report

    ssrf_check = validate_public_url(url, resolve_dns=True)
    if not ssrf_check["allowed"]:
        report["ssrf_blocked"] = True
        report["ssrf_reason"] = ssrf_check["reason"]
        report["error"] = ssrf_check["reason"]
        return report

    report["checked"] = True
    report["dns"]["resolved"] = bool(ssrf_check["resolved_ips"])
    report["dns"]["ips"] = ssrf_check["resolved_ips"]

    # Reverse DNS (PTR) best-effort
    if ssrf_check.get("pinned_ip"):
        try:
            ptr_host, _, _ = socket.gethostbyaddr(ssrf_check["pinned_ip"])
            report["dns"]["reverse_dns"] = ptr_host
        except (socket.herror, socket.gaierror, OSError):
            pass

    # Passive HTTP/HTTPS header & redirect fetch
    fetch_res = safe_fetch_url_metadata(url)
    report["final_url"] = fetch_res.get("final_url") or url
    report["redirect_chain"] = fetch_res.get("redirect_chain") or []
    report["status_code"] = fetch_res.get("status_code")

    if fetch_res.get("blocked_by_ssrf"):
        report["ssrf_blocked"] = True
        report["ssrf_reason"] = fetch_res.get("error")
        report["error"] = fetch_res.get("error")
        return report

    if fetch_res.get("success"):
        report["reachable"] = True
        raw_headers = fetch_res.get("headers") or {}
        header_items = []
        present_count = 0
        for h_key, h_label, h_pts, h_desc in SECURITY_HEADER_SPECS:
            val = raw_headers.get(h_key)
            present = bool(val and str(val).strip())
            if present:
                present_count += 1
            header_items.append(
                {
                    "header": h_key,
                    "label": h_label,
                    "present": present,
                    "value": str(val)[:180] if present else None,
                    "points": h_pts,
                    "description": h_desc,
                }
            )
        report["headers"]["items"] = header_items
        report["headers"]["present_count"] = present_count

        snippet = fetch_res.get("body_snippet") or ""
        if snippet:
            title_match = TITLE_RE.search(snippet)
            if title_match:
                clean_title = re.sub(r"\s+", " ", html.unescape(title_match.group(1))).strip()
                report["page_signals"]["title"] = clean_title[:120] if clean_title else None
            report["page_signals"]["has_password_field"] = bool(PASSWORD_INPUT_RE.search(snippet))
        report["page_signals"]["content_type"] = fetch_res.get("content_type") or ""
    else:
        report["error"] = fetch_res.get("error")

    # Inspect TLS certificate on the final URL (if HTTPS) or initial host if HTTPS
    final_parsed = urlsplit(report["final_url"])
    if final_parsed.scheme.lower() == "https":
        final_check = validate_public_url(report["final_url"], resolve_dns=True)
        if final_check["allowed"] and final_check.get("pinned_ip"):
            report["tls"] = inspect_tls_certificate(
                hostname=final_check["hostname"],
                pinned_ip=final_check["pinned_ip"],
                port=final_check["port"],
            )
    elif ssrf_check["scheme"] == "https" and ssrf_check.get("pinned_ip"):
        report["tls"] = inspect_tls_certificate(
            hostname=ssrf_check["hostname"],
            pinned_ip=ssrf_check["pinned_ip"],
            port=ssrf_check["port"],
        )

    # Best-effort passive RDAP lookup
    report["rdap"] = lookup_rdap_domain_info(registrable_domain)
    return report
