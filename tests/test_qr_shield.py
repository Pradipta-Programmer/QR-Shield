"""Comprehensive test suite for QR Shield v2 (Privacy, Threat Intel, SSRF, Risk Engine, UI)."""

from __future__ import annotations

import io
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import qrcode
from PIL import Image

from app import create_app
from database.db import get_quarantined_legacy_count, init_db
from modules.risk_engine import FORMULA_VERSION, evaluate_risk
from modules.ssrf_guard import is_ip_public_and_safe, validate_public_url
from modules.threat_intel import query_google_web_risk, query_urlhaus
from modules.url_analyzer import analyze_payload


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_qr_bytes(payload: str, fmt: str = "PNG") -> bytes:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def make_blank_image_bytes(fmt: str = "PNG") -> bytes:
    img = Image.new("RGB", (240, 240), color=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def get_csrf(client, path: str = "/scanner") -> str:
    resp = client.get(path)
    html = resp.get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match, "CSRF token meta tag missing"
    return match.group(1)


@pytest.fixture()
def app_instance(tmp_path: Path):
    db_file = tmp_path / "test_qr_shield.db"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_file,
            "ENABLE_NETWORK_INTEL": False,  # Deterministic offline tests unless mocked
        }
    )
    return app


@pytest.fixture()
def client(app_instance):
    with app_instance.test_client() as test_client:
        yield test_client


# ---------------------------------------------------------------------------
# 1. Core Pages, Security Headers & Original QR Shield Functionality
# ---------------------------------------------------------------------------

def test_all_pages_render_and_security_headers(client):
    for route in (
        "/",
        "/dashboard",
        "/scanner",
        "/investigate",
        "/history",
        "/threat-intel",
        "/reports",
        "/settings",
        "/about",
    ):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers
        assert "no-store" in resp.headers.get("Cache-Control", "")
        html = resp.get_data(as_text=True)
        for forbidden in ('href="/login"', 'href="/register"', 'action="/logout"', "Sign In", "Sign Out", "Create Account"):
            assert forbidden not in html, f"Account link/button '{forbidden}' found on {route}"


def test_removed_auth_routes_return_404(client):
    assert client.get("/login").status_code == 404
    assert client.post("/login").status_code == 404
    assert client.get("/register").status_code == 404
    assert client.post("/register").status_code == 404
    assert client.post("/logout").status_code == 404


def test_valid_qr_upload_png_jpeg_and_no_auto_open(client):
    csrf = get_csrf(client, "/scanner")
    for ext, fmt in (("safe.png", "PNG"), ("safe.jpg", "JPEG")):
        qr_bytes = make_qr_bytes("https://www.python.org/downloads/", fmt=fmt)
        resp = client.post(
            "/scanner",
            data={"csrf_token": csrf, "qr_image": (io.BytesIO(qr_bytes), ext)},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "https://www.python.org/downloads/" in html
        # Never render decoded URL as a clickable external link
        assert 'href="https://www.python.org/downloads/"' not in html
        # Without network providers in offline test mode, clean URL is Incomplete Assessment (never falsely Safe)
        assert "Incomplete Assessment" in html


def test_suspicious_phishing_qr_and_xss_escaping(client):
    csrf = get_csrf(client, "/scanner")
    phish = "https://login.verify.account.paypal-security.tk/signin?next=<script>alert(1)</script>"
    qr_bytes = make_qr_bytes(phish)
    resp = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(qr_bytes), "phish.png")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Potential Brand Impersonation" in html


def test_invalid_blank_oversized_and_non_url_qr_payloads(client):
    csrf = get_csrf(client, "/scanner")

    # Corrupted image disguised as PNG
    r_bad = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(b"not an image"), "fake.png")},
        content_type="multipart/form-data",
    )
    assert r_bad.status_code == 400
    assert "Invalid or corrupted image" in r_bad.get_data(as_text=True)

    # Blank image with no QR code
    r_blank = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(make_blank_image_bytes()), "blank.png")},
        content_type="multipart/form-data",
    )
    assert r_blank.status_code == 400
    assert "No readable QR code was detected" in r_blank.get_data(as_text=True)

    # Wi-Fi config QR payload
    r_wifi = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(make_qr_bytes("WIFI:T:WPA;S:LabGuest;P:secret123;;")), "wifi.png")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert r_wifi.status_code == 200
    assert "Wi-Fi Network Config" in r_wifi.get_data(as_text=True)

    # Malformed URL
    r_mal = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(make_qr_bytes("http://[broken-ipv6-host")), "mal.png")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert r_mal.status_code == 200
    assert "Malformed URL Structure" in r_mal.get_data(as_text=True)

    # Oversized >5 MB
    r_big = client.post(
        "/scanner",
        data={"csrf_token": csrf, "qr_image": (io.BytesIO(b"0" * (5 * 1024 * 1024 + 512)), "huge.png")},
        content_type="multipart/form-data",
    )
    assert r_big.status_code == 413


def test_camera_frame_decode_endpoint(client):
    csrf = get_csrf(client, "/scanner")
    qr_bytes = make_qr_bytes("https://example.org/camera-check")
    resp = client.post(
        "/api/decode-frame",
        headers={"X-CSRF-Token": csrf},
        data={"frame": (io.BytesIO(qr_bytes), "frame.png")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["decoded"] is True
    assert data["data"] == "https://example.org/camera-check"


# ---------------------------------------------------------------------------
# 2. Critical Privacy & Isolation Acceptance Tests (Part 2)
# ---------------------------------------------------------------------------

def test_guest_and_incognito_isolation_and_direct_api_auth(app_instance):
    guest_1 = app_instance.test_client()
    guest_2 = app_instance.test_client()  # Simulates Incognito / second browser
    raw_api = app_instance.test_client()  # Simulates raw curl with no session cookie

    # Direct API requests without valid session return 401 Unauthorized
    assert raw_api.get("/api/history").status_code == 401
    assert raw_api.get("/api/dashboard").status_code == 401
    assert raw_api.get("/api/scans/1").status_code == 401

    # Guest 1 scans 3 destinations anonymously without signing in
    csrf_g1 = get_csrf(guest_1, "/investigate")
    g1_ids = []
    for idx in range(3):
        r1 = guest_1.post(
            "/investigate",
            data={"csrf_token": csrf_g1, "target_url": f"https://guest-one-{idx}.example.org/"},
            follow_redirects=False,
        )
        assert r1.status_code == 302
        g1_ids.append(int(r1.headers["Location"].rsplit("/", 1)[-1]))
    g1_id = g1_ids[0]

    # Guest 2 / Incognito starts empty and cannot see Guest 1's scans
    assert "guest-one-0.example.org" not in guest_2.get("/history").get_data(as_text=True)
    assert "guest-one-0.example.org" not in guest_2.get("/dashboard").get_data(as_text=True)
    assert "guest-one-0.example.org" not in guest_2.get("/reports").get_data(as_text=True)
    assert guest_2.get("/api/history").get_json()["count"] == 0

    # IDOR protections: Guest 2 cannot view, export, rescan, or delete Guest 1's scan ID
    assert guest_2.get(f"/results/{g1_id}").status_code == 403
    assert guest_2.get(f"/api/scans/{g1_id}").status_code == 403
    assert guest_2.get(f"/history/export/{g1_id}").status_code == 403
    csrf_g2 = get_csrf(guest_2, "/history")
    assert guest_2.post(f"/history/rescan/{g1_id}", data={"csrf_token": csrf_g2}).status_code == 403
    assert guest_2.post(f"/history/delete/{g1_id}", data={"csrf_token": csrf_g2, "next": "history"}).status_code == 403

    # Refreshing /results/<id> does NOT duplicate scan records
    guest_1.get(f"/results/{g1_id}")
    guest_1.get(f"/results/{g1_id}")
    api_hist_1 = guest_1.get("/api/history").get_json()
    assert api_hist_1["count"] == 3

    # Resetting Guest 2 session does NOT delete Guest 1's scans
    csrf_g2_settings = get_csrf(guest_2, "/settings")
    guest_2.post("/session/reset-guest", data={"csrf_token": csrf_g2_settings}, follow_redirects=True)
    assert guest_1.get(f"/results/{g1_id}").status_code == 200
    assert guest_1.get("/api/history").get_json()["count"] == 3

    # Client-supplied user_id/guest_id parameters are ignored
    assert guest_2.get(f"/history?user_id=1&owner_id=1").get_data(as_text=True).count("guest-one-") == 0


def test_legacy_records_quarantined_and_preserved(tmp_path: Path):
    db_file = tmp_path / "legacy.db"
    # Simulate an old pre-upgrade database with no owner columns
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute(
            """
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                extracted_url TEXT NOT NULL,
                content_type TEXT NOT NULL DEFAULT 'url',
                risk_score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                findings_json TEXT NOT NULL DEFAULT '[]',
                indicators_json TEXT NOT NULL DEFAULT '[]',
                recommendations_json TEXT NOT NULL DEFAULT '[]',
                decode_method TEXT NOT NULL DEFAULT '',
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO scans (extracted_url, risk_score, classification, scanned_at)
            VALUES ('https://legacy-secret-scan.example/', 10, 'Low Risk', '2026-12-16 00:00:00 UTC')
            """
        )
        conn.commit()

    app = create_app({"TESTING": True, "DATABASE_PATH": db_file, "ENABLE_NETWORK_INTEL": False})
    assert get_quarantined_legacy_count(db_file) == 1

    with app.test_client() as guest:
        assert "legacy-secret-scan.example" not in guest.get("/history").get_data(as_text=True)
        assert guest.get("/results/1").status_code == 403


# ---------------------------------------------------------------------------
# 3. SSRF Guard Tests (Part 7)
# ---------------------------------------------------------------------------

def test_ssrf_blocks_private_loopback_and_metadata_targets():
    for bad_ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.10", "169.254.169.254", "::1"):
        ok, _ = is_ip_public_and_safe(bad_ip)
        assert ok is False

    for bad_url in (
        "http://localhost/admin",
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://2130706433/",
        "http://0x7f000001/",
        "file:///etc/passwd",
    ):
        check = validate_public_url(bad_url, resolve_dns=False)
        assert check["allowed"] is False


# ---------------------------------------------------------------------------
# 4. Google Web Risk & URLhaus Provider Tests (Part 12.C)
# ---------------------------------------------------------------------------

def test_google_web_risk_states(tmp_path: Path):
    db_file = tmp_path / "cache.db"
    init_db(db_file)

    # Missing key
    res_missing = query_google_web_risk("https://example.com/", api_key="")
    assert res_missing["status"] == "not_configured"
    assert res_missing["configured"] is False

    # Invalid URL
    res_bad = query_google_web_risk("not-a-url", api_key="dummy-key")
    assert res_bad["status"] == "skipped"

    # Match found + valid expireTime caching
    future_iso = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    mock_match = MagicMock()
    mock_match.status_code = 200
    mock_match.json.return_value = {
        "threat": {
            "threatTypes": ["SOCIAL_ENGINEERING"],
            "expireTime": future_iso,
        }
    }
    with patch("modules.threat_intel.requests.get", return_value=mock_match) as mocked_get:
        res_hit = query_google_web_risk("https://phish.example/", api_key="dummy-key", db_path=db_file)
        assert res_hit["status"] == "ok"
        assert res_hit["match_found"] is True
        assert "SOCIAL_ENGINEERING" in res_hit["details"]["threat_types"]
        # Second call uses cache within expireTime
        res_cached = query_google_web_risk("https://phish.example/", api_key="dummy-key", db_path=db_file)
        assert res_cached["details"]["cached"] is True
        assert mocked_get.call_count == 1

    # Clean {} response
    mock_clean = MagicMock()
    mock_clean.status_code = 200
    mock_clean.json.return_value = {}
    with patch("modules.threat_intel.requests.get", return_value=mock_clean):
        res_clean = query_google_web_risk("https://clean.example/", api_key="dummy-key")
        assert res_clean["status"] == "ok"
        assert res_clean["match_found"] is False

    # Rate limit 429 & key redaction check
    mock_429 = MagicMock()
    mock_429.status_code = 429
    mock_429.json.return_value = {"error": {"message": "Quota exceeded"}}
    with patch("modules.threat_intel.requests.get", return_value=mock_429):
        res_429 = query_google_web_risk("https://rate.example/", api_key="secret-xyz-123")
        assert res_429["status"] == "error"
        assert res_429["error_category"] == "rate_limited"
        assert "secret-xyz-123" not in (res_429["error_message"] or "")


def test_urlhaus_states():
    # Missing Auth-Key
    res_missing = query_urlhaus("https://example.com/", auth_key="")
    assert res_missing["status"] == "not_configured"

    # Match ok
    mock_ok = MagicMock()
    mock_ok.status_code = 200
    mock_ok.json.return_value = {
        "query_status": "ok",
        "id": "999999",
        "url_status": "online",
        "host": "evil.example",
        "threat": "malware_download",
        "date_added": "2026-12-01 10:00:00 UTC",
        "tags": ["elf", "mirai"],
        "payloads": [{"filename": "bin.sh", "file_type": "sh", "signature": "Mirai"}],
        "blacklists": {"spamhaus_dbl": "listed"},
    }
    with patch("modules.threat_intel.requests.post", return_value=mock_ok):
        res_ok = query_urlhaus("http://evil.example/bin.sh", auth_key="uh-secret")
        assert res_ok["status"] == "ok"
        assert res_ok["match_found"] is True
        assert res_ok["details"]["id"] == "999999"
        assert "mirai" in res_ok["details"]["tags"]

    # no_results
    mock_none = MagicMock()
    mock_none.status_code = 200
    mock_none.json.return_value = {"query_status": "no_results"}
    with patch("modules.threat_intel.requests.post", return_value=mock_none):
        res_none = query_urlhaus("https://example.com/", auth_key="uh-secret")
        assert res_none["status"] == "ok"
        assert res_none["match_found"] is False


# ---------------------------------------------------------------------------
# 5. Dual-Score Explainable Risk Engine Tests (Part 8 & Part 12.D)
# ---------------------------------------------------------------------------

def test_dual_risk_engine_scoring_incomplete_and_deduplication():
    clean_analysis = analyze_payload("https://example.com/")

    # Both providers unavailable -> Incomplete Assessment (never Low/Safe!)
    ti_down = {"providers": {}, "providers_checked": 0, "providers_total": 2, "providers_unavailable": 2}
    rpt_incomplete = evaluate_risk(clean_analysis, threat_intel=ti_down)
    assert rpt_incomplete["classification"] == "Incomplete Assessment"
    assert rpt_incomplete["scan_status"] == "incomplete"

    # Both providers clean + strong HTTPS/headers -> Low risk AND high separate Posture Score
    ti_clean = {
        "providers": {
            "google_web_risk": {"status": "ok", "match_found": False, "checked_at": "now"},
            "urlhaus": {"status": "ok", "match_found": False, "checked_at": "now"},
        },
        "providers_checked": 2,
        "providers_total": 2,
        "providers_unavailable": 0,
    }
    ws_strong = {
        "checked": True,
        "reachable": True,
        "ssrf_blocked": False,
        "final_url": "https://example.com/",
        "redirect_chain": [],
        "tls": {"https_available": True, "cert_valid": True, "hostname_matched": True, "expired": False, "tls_version": "TLSv1.3"},
        "headers": {
            "items": [
                {"label": "HSTS", "present": True, "points": 10},
                {"label": "CSP", "present": True, "points": 10},
                {"label": "XFO", "present": True, "points": 5},
                {"label": "XCTO", "present": True, "points": 5},
                {"label": "RP", "present": True, "points": 5},
                {"label": "PP", "present": True, "points": 5},
            ]
        },
        "rdap": {"available": False},
    }
    rpt_low = evaluate_risk(clean_analysis, threat_intel=ti_clean, website_security=ws_strong)
    assert rpt_low["classification"] == "Low"
    assert rpt_low["score"] == 0
    assert rpt_low["posture_score"] == 100
    assert rpt_low["confidence_level"] == "High"
    assert rpt_low["report"]["formula_version"] == FORMULA_VERSION

    # Confirmed threat by BOTH providers -> primary +75, corroboration +15 (avoid double-counting +150)
    ti_both_hit = {
        "providers": {
            "google_web_risk": {"status": "ok", "match_found": True, "details": {"threat_types": ["MALWARE"]}, "checked_at": "now"},
            "urlhaus": {"status": "ok", "match_found": True, "details": {"id": "12", "url_status": "online", "threat": "malware_download", "tags": []}, "checked_at": "now"},
        },
        "providers_checked": 2,
        "providers_total": 2,
        "providers_unavailable": 0,
    }
    rpt_crit = evaluate_risk(clean_analysis, threat_intel=ti_both_hit, website_security=ws_strong)
    assert rpt_crit["classification"] == "Critical"
    assert rpt_crit["score"] == 90  # 75 + 15 corroboration
    # Technical posture remains 100 even when domain is malicious!
    assert rpt_crit["posture_score"] == 100


def test_production_health_proxy_and_sqlite_persistence(tmp_path: Path, monkeypatch):
    custom_db = tmp_path / "persistent_mount" / "qr_shield.db"
    monkeypatch.setenv("QR_SHIELD_DB", str(custom_db))
    monkeypatch.setenv("QR_SHIELD_SECRET", "prod-test-signing-secret")
    monkeypatch.setenv("RENDER", "true")

    app1 = create_app({"ENABLE_NETWORK_INTEL": False})
    assert app1.debug is False
    assert app1.config["SESSION_COOKIE_SECURE"] is True
    assert custom_db.exists()

    # Verify WAL mode is active
    with sqlite3.connect(str(custom_db)) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"

    with app1.test_client() as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.get_json()["database"] == "ok"

        # Simulate Render reverse-proxy HTTPS headers
        dash = client.get(
            "/dashboard",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "qr-shield.onrender.com"},
        )
        assert dash.status_code == 200
        set_cookie = dash.headers.get("Set-Cookie", "")
        assert "HttpOnly" in set_cookie
        assert "Secure" in set_cookie

        csrf = get_csrf(client, "/investigate")
        r = client.post(
            "/investigate",
            data={"csrf_token": csrf, "target_url": "https://example.com/"},
            follow_redirects=False,
        )
        assert r.status_code == 302
        scan_id = int(r.headers["Location"].rsplit("/", 1)[-1])

        # Re-instantiate app (simulates Gunicorn restart) with same DB + secret
        app2 = create_app({"ENABLE_NETWORK_INTEL": False})
        with app2.test_client() as client2:
            # Copy session cookie from client into client2
            cookie_val = client.get_cookie("qr_shield_sid")
            assert cookie_val is not None
            client2.set_cookie("qr_shield_sid", cookie_val.value)
            assert client2.get(f"/results/{scan_id}").status_code == 200

