"""Modular Threat Intelligence providers: VirusTotal API v3 & abuse.ch URLhaus."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from database.db import (
    consume_rate_limit_slot,
    get_cached_provider_result,
    set_cached_provider_result,
)

VIRUSTOTAL_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/{url_id}"
URLHAUS_LOOKUP_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

PROVIDER_TIMEOUT_SECONDS = 6.0

# VirusTotal Public API limits (non-commercial use): 4 requests/min, 500 requests/day
VT_MAX_PER_MINUTE = 4
VT_MAX_PER_DAY = 500
VT_CACHE_TTL_SECONDS = 900       # 15 minutes for existing analyses
VT_NOT_FOUND_TTL_SECONDS = 300   # 5 minutes for 404 NotFound records

_MEM_LOCK = threading.Lock()
_MEM_VT_TIMESTAMPS: deque[float] = deque()


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _sanitize_error_text(text: str) -> str:
    """Redact any accidental API key query parameter or auth header from error text."""
    redacted = re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", text, flags=re.IGNORECASE)
    redacted = re.sub(
        r"((?:Auth-Key|x-apikey)\s*[:=]\s*)\S+",
        r"\1[REDACTED]",
        redacted,
        flags=re.IGNORECASE,
    )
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


def encode_virustotal_url_id(url: str) -> str:
    """Encode a URL into the unpadded URL-safe base64 identifier expected by VirusTotal v3."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _consume_vt_in_memory_slot(
    *,
    max_per_minute: int = VT_MAX_PER_MINUTE,
    max_per_day: int = VT_MAX_PER_DAY,
) -> tuple[bool, str | None]:
    """Thread-safe in-memory rate-limit guard fallback when no SQLite DB path is provided."""
    now = time.time()
    with _MEM_LOCK:
        while _MEM_VT_TIMESTAMPS and (now - _MEM_VT_TIMESTAMPS[0]) >= 86400.0:
            _MEM_VT_TIMESTAMPS.popleft()

        recent_minute = sum(1 for ts in _MEM_VT_TIMESTAMPS if (now - ts) < 60.0)
        if recent_minute >= max_per_minute:
            return False, f"Public API per-minute limit reached ({max_per_minute} requests/minute)."

        if len(_MEM_VT_TIMESTAMPS) >= max_per_day:
            return False, f"Public API daily quota limit reached ({max_per_day} requests/day)."

        _MEM_VT_TIMESTAMPS.append(now)
        return True, None


def reset_in_memory_rate_limits() -> None:
    """Reset fallback in-memory rate-limit timestamps (for unit tests)."""
    with _MEM_LOCK:
        _MEM_VT_TIMESTAMPS.clear()


def _check_vt_rate_limit(db_path: Path | str | None) -> tuple[bool, str | None]:
    if db_path is not None:
        return consume_rate_limit_slot(
            db_path,
            provider="virustotal",
            max_per_minute=VT_MAX_PER_MINUTE,
            max_per_day=VT_MAX_PER_DAY,
        )
    return _consume_vt_in_memory_slot()


def query_virustotal(
    url: str,
    *,
    api_key: str | None = None,
    db_path: Path | str | None = None,
    timeout: float = PROVIDER_TIMEOUT_SECONDS,
    enforce_rate_limit: bool = True,
) -> dict[str, Any]:
    """Query VirusTotal API v3 GET /urls/{id} (strictly read-only; never auto-submits URLs)."""
    checked_at = _utc_now_str()
    resolved_key = (
        api_key if api_key is not None else os.environ.get("VIRUSTOTAL_API_KEY", "")
    ).strip()

    base_result: dict[str, Any] = {
        "provider": "virustotal",
        "display_name": "VirusTotal API v3",
        "configured": bool(resolved_key),
        "status": "not_configured",
        "match_found": False,
        "verdict": "unavailable",
        "details": {
            "url_id": None,
            "stats": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "timeout": 0,
                "total_engines": 0,
            },
            "reputation": None,
            "categories": {},
            "last_analysis_date": None,
            "last_final_url": None,
            "title": None,
            "not_found": False,
            "cached": False,
            "note": "",
        },
        "error_category": None,
        "error_message": None,
        "checked_at": checked_at,
    }

    if not resolved_key:
        base_result["error_category"] = "missing_credentials"
        base_result["error_message"] = "VIRUSTOTAL_API_KEY is not configured."
        return base_result

    if not _is_valid_http_url(url):
        base_result["status"] = "skipped"
        base_result["verdict"] = "not_applicable"
        base_result["error_category"] = "invalid_url"
        base_result["error_message"] = "Target payload is not a valid HTTP/HTTPS URL."
        return base_result

    url_id = encode_virustotal_url_id(url)
    base_result["details"]["url_id"] = url_id

    # Check cache first so repeated scans do not consume Public API quota
    key_hash = _cache_key("virustotal", url)
    if db_path is not None:
        cached = get_cached_provider_result(db_path, key_hash)
        if cached is not None:
            cached["checked_at"] = checked_at
            cached.setdefault("details", {})["cached"] = True
            return cached

    # Enforce VirusTotal Public API rate limits (4/min, 500/day)
    if enforce_rate_limit:
        allowed, limit_reason = _check_vt_rate_limit(db_path)
        if not allowed:
            base_result["status"] = "error"
            base_result["error_category"] = "rate_limited"
            base_result["error_message"] = (
                f"VirusTotal lookup deferred to respect Public API limits: {limit_reason}"
            )
            return base_result

    endpoint = VIRUSTOTAL_URL_ENDPOINT.format(url_id=url_id)
    try:
        resp = requests.get(
            endpoint,
            headers={
                "x-apikey": resolved_key,
                "Accept": "application/json",
            },
            timeout=timeout,
        )
    except requests.Timeout:
        base_result["status"] = "error"
        base_result["error_category"] = "timeout"
        base_result["error_message"] = "VirusTotal API v3 request timed out."
        return base_result
    except requests.RequestException as exc:
        base_result["status"] = "error"
        base_result["error_category"] = "network_error"
        base_result["error_message"] = _sanitize_error_text(
            f"Network error contacting VirusTotal: {exc}"
        )
        return base_result

    # 404 means the URL has not been analyzed/indexed in VirusTotal yet.
    # Represent distinctly as status="not_found", verdict="not_indexed" — NEVER "harmless" or "undetected".
    # Do NOT auto-submit (POST /urls) to respect read-only lookup and Public API limits.
    if resp.status_code == 404:
        result_404 = {
            "provider": "virustotal",
            "display_name": "VirusTotal API v3",
            "configured": True,
            "provider_available": True,
            "status": "not_found",
            "match_found": False,
            "verdict": "not_indexed",
            "details": {
                "url_id": url_id,
                "stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "timeout": 0,
                    "total_engines": 0,
                },
                "reputation": None,
                "categories": {},
                "last_analysis_date": None,
                "last_final_url": None,
                "title": None,
                "not_found": True,
                "cached": False,
                "note": "No existing VirusTotal report is available for this URL.",
            },
            "error_category": None,
            "error_message": None,
            "checked_at": checked_at,
        }
        if db_path is not None:
            exp = (datetime.now(timezone.utc) + timedelta(seconds=VT_NOT_FOUND_TTL_SECONDS)).isoformat()
            set_cached_provider_result(
                db_path,
                cache_key=key_hash,
                provider="virustotal",
                result=result_404,
                expires_at=exp,
            )
        return result_404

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
            base_result["error_message"] = (
                f"VirusTotal Public API rate limit or daily quota exceeded (HTTP 429).{detail_msg}"
            ).strip()
            return base_result

        if resp.status_code in (401, 403):
            base_result["status"] = "error"
            base_result["error_category"] = "auth_error"
            base_result["error_message"] = (
                f"VirusTotal API authentication or permission failed (HTTP {resp.status_code}).{detail_msg}"
            ).strip()
            return base_result

        if resp.status_code == 400:
            base_result["status"] = "error"
            base_result["error_category"] = "invalid_request"
            base_result["error_message"] = (
                f"VirusTotal rejected the URL identifier (HTTP 400).{detail_msg}"
            ).strip()
            return base_result

        if resp.status_code >= 500:
            base_result["status"] = "error"
            base_result["error_category"] = "provider_unavailable"
            base_result["error_message"] = (
                f"VirusTotal service error (HTTP {resp.status_code}).{detail_msg}"
            ).strip()
            return base_result

        base_result["status"] = "error"
        base_result["error_category"] = "http_error"
        base_result["error_message"] = (
            f"Unexpected VirusTotal status code: HTTP {resp.status_code}.{detail_msg}"
        ).strip()
        return base_result

    try:
        payload = resp.json()
    except ValueError:
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "VirusTotal returned malformed JSON."
        return base_result

    if not isinstance(payload, dict):
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "Unexpected VirusTotal response structure."
        return base_result

    data_obj = payload.get("data")
    attrs = data_obj.get("attributes") if isinstance(data_obj, dict) else None
    raw_stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None

    if not isinstance(attrs, dict) or not isinstance(raw_stats, dict):
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "VirusTotal response missing 'data.attributes.last_analysis_stats'."
        return base_result

    try:
        malicious_cnt = int(raw_stats.get("malicious", 0) or 0)
        suspicious_cnt = int(raw_stats.get("suspicious", 0) or 0)
        harmless_cnt = int(raw_stats.get("harmless", 0) or 0)
        undetected_cnt = int(raw_stats.get("undetected", 0) or 0)
        timeout_cnt = int(raw_stats.get("timeout", 0) or 0)
    except (TypeError, ValueError):
        base_result["status"] = "error"
        base_result["error_category"] = "invalid_response"
        base_result["error_message"] = "VirusTotal returned non-numeric analysis stats."
        return base_result

    total_engines = malicious_cnt + suspicious_cnt + harmless_cnt + undetected_cnt + timeout_cnt

    if total_engines == 0:
        # Response had empty engine counts -> no reputation assessment exists
        result_empty = {
            "provider": "virustotal",
            "display_name": "VirusTotal API v3",
            "configured": True,
            "provider_available": True,
            "status": "not_found",
            "match_found": False,
            "verdict": "not_indexed",
            "details": {
                "url_id": str(data_obj.get("id") or url_id),
                "stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "timeout": 0,
                    "total_engines": 0,
                },
                "reputation": attrs.get("reputation"),
                "categories": {},
                "last_analysis_date": None,
                "last_final_url": attrs.get("last_final_url"),
                "title": attrs.get("title"),
                "not_found": True,
                "cached": False,
                "note": "No existing VirusTotal report is available for this URL.",
            },
            "error_category": None,
            "error_message": None,
            "checked_at": checked_at,
        }
        if db_path is not None:
            exp = (datetime.now(timezone.utc) + timedelta(seconds=VT_NOT_FOUND_TTL_SECONDS)).isoformat()
            set_cached_provider_result(
                db_path,
                cache_key=key_hash,
                provider="virustotal",
                result=result_empty,
                expires_at=exp,
            )
        return result_empty

    if malicious_cnt > 0:
        verdict = "malicious"
        match_found = True
        note = (
            f"VirusTotal engines flagged this URL: {malicious_cnt} malicious, "
            f"{suspicious_cnt} suspicious out of {total_engines} engines."
        )
    elif suspicious_cnt > 0:
        verdict = "suspicious"
        match_found = True
        note = (
            f"VirusTotal engines flagged this URL as suspicious: {suspicious_cnt} suspicious "
            f"out of {total_engines} engines."
        )
    elif harmless_cnt > 0:
        verdict = "harmless"
        match_found = False
        note = (
            f"No malicious or suspicious detections in VirusTotal ({harmless_cnt} harmless, "
            f"{undetected_cnt} undetected out of {total_engines} engines)."
        )
    else:
        verdict = "undetected"
        match_found = False
        note = (
            f"No engine detections recorded in VirusTotal ({undetected_cnt} undetected out of "
            f"{total_engines} engines)."
        )

    last_date_iso = None
    raw_date = attrs.get("last_analysis_date")
    if isinstance(raw_date, (int, float)) and raw_date > 0:
        last_date_iso = datetime.fromtimestamp(raw_date, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    categories = attrs.get("categories") if isinstance(attrs.get("categories"), dict) else {}

    result = {
        "provider": "virustotal",
        "display_name": "VirusTotal API v3",
        "configured": True,
        "provider_available": True,
        "status": "ok",
        "match_found": match_found,
        "verdict": verdict,
        "details": {
            "url_id": str(data_obj.get("id") or url_id),
            "stats": {
                "malicious": malicious_cnt,
                "suspicious": suspicious_cnt,
                "harmless": harmless_cnt,
                "undetected": undetected_cnt,
                "timeout": timeout_cnt,
                "total_engines": total_engines,
            },
            "reputation": attrs.get("reputation"),
            "categories": {str(k): str(v) for k, v in list(categories.items())[:8]},
            "last_analysis_date": last_date_iso,
            "last_final_url": attrs.get("last_final_url"),
            "title": attrs.get("title"),
            "not_found": False,
            "cached": False,
            "note": note,
        },
        "error_category": None,
        "error_message": None,
        "checked_at": checked_at,
    }

    if db_path is not None:
        exp = (datetime.now(timezone.utc) + timedelta(seconds=VT_CACHE_TTL_SECONDS)).isoformat()
        set_cached_provider_result(
            db_path,
            cache_key=key_hash,
            provider="virustotal",
            result=result,
            expires_at=exp,
        )

    return result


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
        vt_future = pool.submit(query_virustotal, url, db_path=db_path)
        uh_future = pool.submit(query_urlhaus, url)
        vt_result = vt_future.result()
        uh_result = uh_future.result()

    providers = [vt_result, uh_result]
    # Only providers that returned an actual reputation assessment ("ok") count toward providers_checked.
    # A "not_found" (404 / unindexed URL) means the provider was reachable, NOT that an assessment completed.
    assessed = [p for p in providers if p["status"] == "ok"]
    reachable = [p for p in providers if p["status"] in ("ok", "not_found")]
    not_indexed = [p for p in providers if p["status"] == "not_found"]
    unavailable = [p for p in providers if p["status"] in ("error", "not_configured")]
    matches = [p for p in providers if p["match_found"]]

    return {
        "providers": {
            "virustotal": vt_result,
            "urlhaus": uh_result,
        },
        "providers_list": providers,
        "providers_checked": len(assessed),
        "providers_reachable": len(reachable),
        "providers_not_indexed": len(not_indexed),
        "providers_total": len(providers),
        "providers_unavailable": len(unavailable),
        "any_match": len(matches) > 0,
        "checked_at": _utc_now_str(),
    }


def get_provider_status_summary() -> list[dict[str, Any]]:
    """Return non-sensitive configuration status for the Dashboard / Settings / Threat Intel views."""
    vt_ok = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
    uh_ok = bool(os.environ.get("URLHAUS_AUTH_KEY", "").strip())
    return [
        {
            "id": "virustotal",
            "name": "VirusTotal API v3",
            "configured": vt_ok,
            "endpoint": "www.virustotal.com/api/v3/urls/{id}",
            "coverage": "Multi-engine URL reputation (Public API: 4/min, 500/day, non-commercial)",
        },
        {
            "id": "urlhaus",
            "name": "abuse.ch URLhaus",
            "configured": uh_ok,
            "endpoint": "urlhaus-api.abuse.ch/v1/url/",
            "coverage": "Malware distribution URLs & payload metadata",
        },
    ]
