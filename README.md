# QR Shield — QR Code Security & Website Threat Intelligence Platform

QR Shield is a privacy-first QR code security and website threat-intelligence platform built with **Python 3**, **Flask**, **OpenCV**, and **SQLite**. It combines a **Veriq-inspired 3D interactive investigation workspace** with **VirusTotal-style technical dossiers** powered by **VirusTotal API v3**, **abuse.ch URLhaus**, and an **SSRF-hardened passive website security inspector**.

---

## Core Capabilities

- **Strict Anonymous Session Isolation**:
  - Direct anonymous guest access with zero sign-in required.
  - Isolated ephemeral guest sessions (non-persistent session cookies with unique random server-side session tokens—never shared across Incognito or other browsers).
  - Owner-scoped SQLite queries (`owner_type` + `owner_id`) and IDOR protection across all reports, history, dashboard analytics, and JSON APIs.
  - Pre-isolation legacy database records are safely quarantined (`legacy_quarantined`) without deletion or exposure.
- **QR Payload Extraction & Camera Scanning**:
  - Upload `PNG`, `JPG`, or `JPEG` QR images (5 MB limit, Pillow signature verification, in-memory OpenCV decoding).
  - Optional browser camera QR scanner (`getUserMedia` + `/api/decode-frame`).
  - Correctly classifies URLs, Wi-Fi configurations, vCard/MECARD contacts, phone/email URIs, dangerous schemes (`javascript:`, `data:`, `file:`), malformed URLs, and plain text.
  - Never automatically opens or navigates to decoded destinations.
- **External Threat Intelligence**:
  - **VirusTotal API v3** (`GET /api/v3/urls/{id}` via `x-apikey` header; read-only lookup without auto-submission, caching + SQLite rate-limit guard respecting the non-commercial Public API limits of 4 requests/minute and 500 requests/day).
  - **abuse.ch URLhaus** read-only URL malware lookup (threat type, status, tags, payload metadata, blacklists).
  - Independent provider execution with explicit error categorization and zero fabricated results.
- **SSRF-Hardened Passive Website Security Inspector**:
  - Blocks localhost, loopback, private IPv4/IPv6, link-local, CGNAT, and cloud metadata IPs (`169.254.169.254`, etc.).
  - DNS-rebinding-safe pinned IP connections and manual redirect revalidation (up to 5 hops).
  - Inspects HTTPS availability, TLS version, cipher, X.509 certificate validity/issuer/expiration, 6 security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), DNS/PTR, and best-effort RDAP domain age.
- **Explainable Dual-Score Risk Engine (`Formula v2.0.0`)**:
  - **Threat Risk Score (`0–100`)**: `0–19 Low`, `20–39 Guarded`, `40–59 Moderate`, `60–79 High`, `80–100 Critical` (or `Incomplete Assessment` when no external threat-intel provider responds on an otherwise low-heuristic URL).
  - **Website Security Posture Score (`0–100`)**: Strictly separated technical score measuring HTTPS, TLS, and headers without equating HTTPS with safety.

---

## Project Structure

```text
qr-shield/
├── app.py                      # Flask application factory, auth middleware, routes & APIs
├── requirements.txt            # Python dependencies
├── .env.example                # Safe placeholder template for environment variables
├── .gitignore                  # Excludes .env, .venv, __pycache__, *.db
├── README.md                   # Project documentation
├── database/
│   ├── __init__.py
│   └── db.py                   # SQLite schema, non-destructive migration & owner-scoped queries
├── modules/
│   ├── __init__.py
│   ├── auth.py                 # Server-side sessions, guest isolation & CSRF verification
│   ├── qr_decoder.py           # Image validation & in-memory OpenCV QR decoding
│   ├── url_analyzer.py         # Payload classification & structural URL heuristics
│   ├── ssrf_guard.py           # SSRF protection, DNS checks & pinned-IP HTTP/TLS client
│   ├── threat_intel.py         # VirusTotal API v3 & abuse.ch URLhaus modular providers
│   ├── website_inspector.py    # Passive TLS, security headers, DNS & RDAP inspector
│   └── risk_engine.py          # Dual-score risk engine v2.0.0 & investigation orchestrator
├── static/
│   ├── css/style.css           # Veriq-inspired 3D glassmorphic dark theme + reduced motion
│   ├── js/script.js            # 3D threat globe, camera QR, report tabs, charts & CSRF helpers
│   └── images/                 # Sample QR images for testing
├── templates/
│   ├── base.html               # Sidebar workspace shell & session controls
│   ├── dashboard.html          # 3D QR cube, 3D threat globe, analytics & recent activity
│   ├── scanner.html            # Drag-drop upload & camera QR scanner
│   ├── investigate.html        # Direct URL investigation console
│   ├── results.html            # VirusTotal-style 6-tab investigation dossier
│   ├── history.html            # Searchable/filterable private scan history
│   ├── threat_intel.html       # Provider health & flagged threats overview
│   ├── reports.html            # Report archive & JSON exports
│   ├── settings.html           # Anonymous guest session & environment readiness
│   ├── about.html              # Dual-scoring methodology & limitations
│   └── error.html              # Error pages (403, 404)
└── tests/
    └── test_qr_shield.py       # Privacy, SSRF, API, risk engine & UI regression tests
```

---

## Running Locally

1. **Create your `.env` from `.env.example`** (if not already present) and set:
   ```env
   QR_SHIELD_SECRET=your-long-random-secret
   VIRUSTOTAL_API_KEY=your_virustotal_api_key
   URLHAUS_AUTH_KEY=your_urlhaus_auth_key
   ```
2. **Create and activate the virtual environment & install dependencies**:
   ```powershell
   cd qr-shield
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Run the automated test suite**:
   ```powershell
   pytest -v
   ```
4. **Start the application**:
   ```powershell
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

---

## Production Deployment Notes

- Set `QR_SHIELD_SECRET`, `VIRUSTOTAL_API_KEY` (non-commercial Public API), and `URLHAUS_AUTH_KEY` in your hosting provider's secret/environment configuration (never commit `.env`).
- Set `QR_SHIELD_HTTPS=1` in production behind HTTPS so `SESSION_COOKIE_SECURE` is enabled.
- Serve with a production WSGI server (e.g., `gunicorn` on Linux or `waitress` on Windows) rather than Flask's built-in development server.
