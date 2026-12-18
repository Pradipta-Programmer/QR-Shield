"""Modular Threat Intelligence providers: Google Web Risk & abuse.ch URLhaus."""

from __future__ import annotations

import hashlib
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from database.db import get_cached_provider_result, set_cached_provider_result

GOOGLE_WEB_RISK_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
GOOGLE_THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]
URLHAUS_LOOKUP_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

PROVIDER_TIMEOUT_SECONDS = 6.0


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _sanitize_error_text(text: str) -> str:
    """Redact any accidental API key query parameter or auth token from error text."""
    redacted = re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", text, flags=re.IGNORECASE)
    redacted = re.sub(r"(Auth-Key\s*[:=]\s*)\S+", r"\1[REDACTED]", redacted, flags=re.IGNORECASE)
    return redacted


def _is_valid_http_url(url: str) -> bool:
    try:
        parsed = urlsplit(url.strip())
        return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)
    except ValueError:
        return False


def _cache_key(provider: str, url: str) -> str:
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
    return f"{provider}:{digest}"


def query_google_web_risk(
    url: str,
    *,
    api_key: str | None = None,
    db_path: Path | str | None = None,
    timeout: float = PROVIDER_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Query Google Web Risk Lookup API (uris:search) for a single URL."""
    checked_at = _utc_now_str()
    resolved_key = (api_key if api_key is not None else os.environ.get("GOOGLE_WEB_RISK_API_KEY", "")).strip()

    base_result: dict[str, Any] = {
        "provider": "google_web_risk",
        "display_name": "Google Web Risk API",
        "configured": bool(resolved_key),
        "status": "not_configured",
        "match_found": False,
        "verdict": "unavailable",
        "details": {
            "threat_types": [],
            "expire_time": None,
            "cached": False,
            "note": "",
        },
        "error_category": None,
        "error_message": None,
        "checked_at": checked_at,
    }

    if not resolved_key:
        base_result["error_category"] = "missing_credentials"
        base_result["error_message"] = "GOOGLE_WEB_RISK_API_KEY is not configured."
        return base_result

    if not _is_valid_http_url(url):
        base_result["status"] = "skipped"
        base_result["verdict"] = "not_applicable"
        base_result["error_category"] = "invalid_url"
        base_result["error_message"] = "Target payload is not a valid HTTP/HTTPS URL."
        return base_result

    # Check safe cache (only populated when provider returned a valid expireTime)
    key_hash = _cache_key("google_web_risk", url)
    if db_path is not None:
        cached = get_cached_provider_result(db_path, key_hash)
        if cached is not None:
            cached["checked_at"] = checked_at
            cached["details"]["cached"] = True
            return cached

    params: list[tuple[str, str]] = [("uri", url), ("key", resolved_key)]
    for t_type in GOOGLE_THREAT_TYPES:
        params.append(("threatTypes", t_type))

    try:
        resp = requests.get(
            GOOGLE_WEB_RISK_ENDPOINT,
            params=params,
            timeout=timeout,
            headers={"Accept": "application/json"},
        )
    except requests.Timeout:
        base_result["status"] = "error"
        base_result["error_category"] = "timeout"
        base_result["error_message"] = "Google Web Risk API request timed out."
        return base_result
    except requests.RequestException as exc:
        base_result["status"] = "error"
        base_result["error_category"] = "network_error"
        base_result["error_message"] = _sanitize_error_text(f"Network error contacting Google Web Risk: {exc}")
        return base_result

    if resp.status_code != 200:
        detail_msg = ""
        try:
            err_body = resp.json().get("error", {})
            if isinstance(err_body, dict) and err_body.get("message"):
                detail_msg = f" {_sanitize_error_text(str(err_body['message']))}"
        except ValueError:
            pass

        if resp.status_code == 429:
            base_result["status"] = "error"
            base_result["error_category"] = "rate_limited"
            base_result["error_message"] = f"Google Web Risk API rate limit or quota exceeded (HTTP 429).{detail_msg}".strip()
            return base_result

        if resp.status_code in (401, 403):
            base_result["status"] = "error"
            base_result["error_category"] = "auth_error"
            base_result["error_message"] = f"Google Web Risk API permission/auth failed (HTTP {resp.status_code}).{detail_msg}".strip()
            return base_result

        if resp.status_code == 400:
            base_result["status"] = "error"
            base_result["error_category"] = "invalid_request"
            base_result["error_message"] = f"Google Web Risk rejected the URL format (HTTP 400).{detail_msg}".strip()
            return base_result

        if resp.status_code >= 500:
            base_result["status"] = "error"
            base_result["error_category"] = "provider_unavailable"
            base_result["error_message"] = f"Google Web Risk service error (HTTP {resp.status_code}).{detail_msg}".strip()
            return base_result

        base_result["status"] = "error"
        base_result["error_category"] = "http_error"
        base_result["error_message"] = f"Unexpected Google Web Risk status code: HTTP {resp.status_code}.{detail_msg}".strip()
        return base_result

    try:
        payload = resp.json()
    except ValueError:
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "Google Web Risk returned malformed JSON."
        return base_result

    if not isinstance(payload, dict):
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "Unexpected Google Web Risk response structure."
        return base_result

    threat = payload.get("threat")
    if isinstance(threat, dict) and threat.get("threatTypes"):
        threat_types = [str(t) for t in threat.get("threatTypes", [])]
        expire_time = threat.get("expireTime")
        result = {
            "provider": "google_web_risk",
            "display_name": "Google Web Risk API",
            "configured": True,
            "status": "ok",
            "match_found": True,
            "verdict": "malicious",
            "details": {
                "threat_types": threat_types,
                "expire_time": expire_time,
                "cached": False,
                "note": f"Matched Google Web Risk list(s): {', '.join(threat_types)}.",
            },
            "error_category": None,
            "error_message": None,
            "checked_at": checked_at,
        }
        if db_path is not None and isinstance(expire_time, str) and expire_time:
            set_cached_provider_result(
                db_path,
                cache_key=key_hash,
                provider="google_web_risk",
                result=result,
                expires_at=expire_time,
            )
        return result

    # Empty object {} indicates no match in checked Google Web Risk lists (not a safety guarantee)
    return {
        "provider": "google_web_risk",
        "display_name": "Google Web Risk API",
        "configured": True,
        "status": "ok",
        "match_found": False,
        "verdict": "clean",
        "details": {
            "threat_types": [],
            "expire_time": None,
            "cached": False,
            "note": "No match found in Google Web Risk (MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE). An empty response does not guarantee safety.",
        },
        "error_category": None,
        "error_message": None,
        "checked_at": checked_at,
    }


def query_urlhaus(
    url: str,
    *,
    auth_key: str | None = None,
    timeout: float = PROVIDER_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Query abuse.ch URLhaus lookup API (strictly read-only lookup)."""
    checked_at = _utc_now_str()
    resolved_key = (auth_key if auth_key is not None else os.environ.get("URLHAUS_AUTH_KEY", "")).strip()

    base_result: dict[str, Any] = {
        "provider": "urlhaus",
        "display_name": "abuse.ch URLhaus",
        "configured": bool(resolved_key),
        "status": "not_configured",
        "match_found": False,
        "verdict": "unavailable",
        "details": {
            "query_status": None,
            "id": None,
            "urlhaus_reference": None,
            "url_status": None,
            "host": None,
            "threat": None,
            "date_added": None,
            "tags": [],
            "payloads": [],
            "blacklists": {},
            "note": "",
        },
        "error_category": None,
        "error_message": None,
        "checked_at": checked_at,
    }

    if not resolved_key:
        base_result["error_category"] = "missing_credentials"
        base_result["error_message"] = "URLHAUS_AUTH_KEY is not configured."
        return base_result

    if not _is_valid_http_url(url):
        base_result["status"] = "skipped"
        base_result["verdict"] = "not_applicable"
        base_result["error_category"] = "invalid_url"
        base_result["error_message"] = "Target payload is not a valid HTTP/HTTPS URL."
        return base_result

    try:
        resp = requests.post(
            URLHAUS_LOOKUP_ENDPOINT,
            data={"url": url},
            headers={
                "Auth-Key": resolved_key,
                "Accept": "application/json",
            },
            timeout=timeout,
        )
    except requests.Timeout:
        base_result["status"] = "error"
        base_result["error_category"] = "timeout"
        base_result["error_message"] = "URLhaus API request timed out."
        return base_result
    except requests.RequestException as exc:
        base_result["status"] = "error"
        base_result["error_category"] = "network_error"
        base_result["error_message"] = _sanitize_error_text(f"Network error contacting URLhaus: {exc}")
        return base_result

    if resp.status_code == 429:
        base_result["status"] = "error"
        base_result["error_category"] = "rate_limited"
        base_result["error_message"] = "URLhaus API rate limit exceeded (HTTP 429)."
        return base_result

    if resp.status_code in (401, 403):
        base_result["status"] = "error"
        base_result["error_category"] = "auth_error"
        base_result["error_message"] = f"URLhaus Auth-Key rejected or unauthorized (HTTP {resp.status_code})."
        return base_result

    if resp.status_code >= 500:
        base_result["status"] = "error"
        base_result["error_category"] = "provider_unavailable"
        base_result["error_message"] = f"URLhaus service unavailable (HTTP {resp.status_code})."
        return base_result

    if resp.status_code != 200:
        base_result["status"] = "error"
        base_result["error_category"] = "http_error"
        base_result["error_message"] = f"Unexpected URLhaus status code: HTTP {resp.status_code}."
        return base_result

    try:
        payload = resp.json()
    except ValueError:
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "URLhaus returned malformed JSON."
        return base_result

    if not isinstance(payload, dict) or "query_status" not in payload:
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "Unexpected URLhaus response payload."
        return base_result

    q_status = str(payload.get("query_status", "")).lower()

    if q_status == "no_results":
        return {
            "provider": "urlhaus",
            "display_name": "abuse.ch URLhaus",
            "configured": True,
            "status": "ok",
            "match_found": False,
            "verdict": "clean",
            "details": {
                "query_status": "no_results",
                "id": None,
                "urlhaus_reference": None,
                "url_status": None,
                "host": None,
                "threat": None,
                "date_added": None,
                "tags": [],
                "payloads": [],
                "blacklists": {},
                "note": "URL was not found in the URLhaus malware database.",
            },
            "error_category": None,
            "error_message": None,
            "checked_at": checked_at,
        }

    if q_status == "invalid_url":
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_url"
        base_result["error_message"] = "URLhaus reported the URL as invalid."
        base_result["details"]["query_status"] = "invalid_url"
        return base_result

    if q_status == "ok":
        raw_payloads = payload.get("payloads") or []
        safe_payloads = []
        if isinstance(raw_payloads, list):
            for p in raw_payloads[:10]:
                if isinstance(p, dict):
                    safe_payloads.append(
                        {
                            "filename": p.get("filename"),
                            "file_type": p.get("file_type"),
                            "file_size": p.get("file_size"),
                            "signature": p.get("signature"),
                            "firstseen": p.get("firstseen"),
                            "sha256": p.get("response_sha256"),
                        }
                    )

        url_status = str(payload.get("url_status") or "unknown").lower()
        verdict = "malicious" if url_status == "online" else "suspicious"
        tags = payload.get("tags") or []
        if not isinstance(tags, list):
            tags = []

        return {
            "provider": "urlhaus",
            "display_name": "abuse.ch URLhaus",
            "configured": True,
            "status": "ok",
            "match_found": True,
            "verdict": verdict,
            "details": {
                "query_status": "ok",
                "id": payload.get("id"),
                "urlhaus_reference": payload.get("urlhaus_reference"),
                "url_status": url_status,
                "host": payload.get("host"),
                "threat": payload.get("threat"),
                "date_added": payload.get("date_added"),
                "tags": [str(t) for t in tags],
                "payloads": safe_payloads,
                "blacklists": payload.get("blacklists") if isinstance(payload.get("blacklists"), dict) else {},
                "note": f"Matched URLhaus record #{payload.get('id')} ({payload.get('threat') or 'malware'}, status: {url_status}).",
            },
            "error_category": None,
            "error_message": None,
            "checked_at": checked_at,
        }

    base_result["status"] = "error"
    base_result["error_category"] = "unexpected_status"
    base_result["error_message"] = f"Unexpected URLhaus query_status: '{q_status}'."
    base_result["details"]["query_status"] = q_status
    return base_result


def run_threat_intelligence(
    url: str,
    *,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Execute all configured threat intelligence providers independently in parallel."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        gwr_future = pool.submit(query_google_web_risk, url, db_path=db_path)
        uh_future = pool.submit(query_urlhaus, url)
        gwr_result = gwr_future.result()
        uh_result = uh_future.result()

    providers = [gwr_result, uh_result]
    successful = [p for p in providers if p["status"] == "ok"]
    unavailable = [p for p in providers if p["status"] in ("error", "not_configured")]
    matches = [p for p in providers if p["match_found"]]

    return {
        "providers": {
            "google_web_risk": gwr_result,
            "urlhaus": uh_result,
        },
        "providers_list": providers,
        "providers_checked": len(successful),
        "providers_total": len(providers),
        "providers_unavailable": len(unavailable),
        "any_match": len(matches) > 0,
        "checked_at": _utc_now_str(),
    }


def get_provider_status_summary() -> list[dict[str, Any]]:
    """Return non-sensitive configuration status for the Dashboard / Settings / Threat Intel views."""
    gwr_ok = bool(os.environ.get("GOOGLE_WEB_RISK_API_KEY", "").strip())
    uh_ok = bool(os.environ.get("URLHAUS_AUTH_KEY", "").strip())
    return [
        {
            "id": "google_web_risk",
            "name": "Google Web Risk API",
            "configured": gwr_ok,
            "endpoint": "webrisk.googleapis.com/v1/uris:search",
            "coverage": "MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE",
        },
        {
            "id": "urlhaus",
            "name": "abuse.ch URLhaus",
            "configured": uh_ok,
            "endpoint": "urlhaus-api.abuse.ch/v1/url/",
            "coverage": "Malware distribution URLs & payload metadata",
        },
    ]
