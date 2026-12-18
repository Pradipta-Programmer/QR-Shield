"""QR Shield — QR Code Security & Website Threat Intelligence Platform."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from database.db import (
    DEFAULT_DB_PATH,
    check_db_health,
    clear_all_scans,
    delete_scan,
    get_all_scans,
    get_dashboard_stats,
    get_quarantined_legacy_count,
    get_scan_by_id,
    init_db,
    insert_scan,
    scan_exists_any_owner,
)
from modules.auth import (
    extract_submitted_csrf,
    reset_session_token,
    resolve_session_context,
    verify_csrf_token,
)
from modules.qr_decoder import MAX_FILE_SIZE_BYTES, decode_qr_from_bytes, validate_image_upload
from modules.risk_engine import FORMULA_VERSION, HEURISTIC_DISCLAIMER, run_full_investigation
from modules.threat_intel import get_provider_status_summary

BASE_DIR = Path(__file__).resolve().parent


def _load_environment() -> None:
    """Load root .env (or fallback .env.txt) without exposing credential values."""
    env_path = BASE_DIR / ".env"
    fallback_path = BASE_DIR / ".env.txt"
    if env_path.exists():
        load_dotenv(env_path, override=False)
    elif fallback_path.exists():
        load_dotenv(fallback_path, override=False)


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory for QR Shield."""
    _load_environment()

    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    env_secret = os.environ.get("QR_SHIELD_SECRET", "").strip()
    app.config["SECRET_KEY"] = env_secret or secrets.token_hex(32)
    app.config["DEBUG"] = False
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE_BYTES
    configured_db = os.environ.get("QR_SHIELD_DB", "").strip()
    app.config["DATABASE_PATH"] = Path(configured_db or str(DEFAULT_DB_PATH))
    app.config["ENABLE_NETWORK_INTEL"] = True
    app.config["ENABLE_CSRF"] = True

    # Secure session cookie hardening (enabled over HTTPS or on Render)
    is_https_env = (
        os.environ.get("QR_SHIELD_HTTPS", "0") == "1"
        or os.environ.get("RENDER", "").lower() == "true"
    )
    app.config["SESSION_COOKIE_NAME"] = "qr_shield_sid"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = is_https_env

    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE_PATH"])

    def _require_csrf() -> bool:
        if not app.config.get("ENABLE_CSRF", True):
            return True
        return verify_csrf_token(extract_submitted_csrf())

    def _save_investigation(
        *,
        owner_type: str,
        owner_id: str,
        raw_payload: str,
        source_type: str,
        decode_method: str,
    ) -> tuple[int, dict[str, Any], dict[str, Any]]:
        analysis, risk_report = run_full_investigation(
            raw_payload,
            db_path=app.config["DATABASE_PATH"],
            enable_network=bool(app.config.get("ENABLE_NETWORK_INTEL", True)),
        )
        ws = risk_report["report"].get("website_security") or {}
        final_url = ws.get("final_url") or analysis.get("normalized_url") or ""
        domain = analysis.get("registrable_domain") or analysis.get("hostname") or ""

        scan_id = insert_scan(
            app.config["DATABASE_PATH"],
            owner_type=owner_type,
            owner_id=owner_id,
            extracted_url=analysis["raw_payload"],
            normalized_url=analysis.get("normalized_url") or "",
            final_url=final_url,
            domain=domain,
            content_type=analysis["content_type"],
            source_type=source_type,
            risk_score=risk_report["score"],
            posture_score=risk_report["posture_score"],
            classification=risk_report["classification"],
            confidence_level=risk_report["confidence_level"],
            providers_checked=risk_report["providers_checked"],
            providers_total=risk_report["providers_total"],
            scan_status=risk_report["scan_status"],
            summary=risk_report["summary"],
            findings=risk_report["findings"],
            indicators=risk_report["indicators"],
            recommendations=risk_report["recommendations"],
            report=risk_report["report"],
            decode_method=decode_method,
        )
        return scan_id, analysis, risk_report

    @app.before_request
    def bind_session_owner():
        if request.path.startswith("/static/"):
            return None

        if request.path.startswith("/api/"):
            if request.path == "/api/health":
                return None
            ctx = resolve_session_context(
                app.config["DATABASE_PATH"], create_guest_if_missing=False
            )
            if ctx is None:
                return (
                    jsonify(
                        {
                            "error": "Authorization required. No active server-side session.",
                            "code": "UNAUTHORIZED",
                        }
                    ),
                    401,
                )
            return None

        resolve_session_context(
            app.config["DATABASE_PATH"], create_guest_if_missing=True
        )
        return None

    @app.context_processor
    def inject_globals():
        ctx = getattr(g, "auth_ctx", None)
        return {
            "auth_ctx": ctx,
            "csrf_token": session.get("_csrf_token", ""),
            "provider_status": get_provider_status_summary(),
            "formula_version": FORMULA_VERSION,
        }

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
            "media-src 'self'; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(413)
    def handle_file_too_large(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Uploaded file exceeds the 5 MB size limit."}), 413
        return (
            render_template(
                "scanner.html",
                active_page="scanner",
                error="Uploaded file exceeds the 5 MB maximum size limit.",
            ),
            413,
        )

    @app.errorhandler(404)
    def handle_not_found(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return (
            render_template(
                "error.html",
                active_page="",
                status_code=404,
                title="Page or Report Not Found",
                message="The requested page or scan report does not exist or is not accessible.",
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_internal_error(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An internal server error occurred."}), 500
        return (
            render_template(
                "error.html",
                active_page="",
                status_code=500,
                title="Unexpected Server Error",
                message="An unexpected error occurred while processing your request. Please try again.",
            ),
            500,
        )

    # ------------------------------------------------------------------
    # Isolated Anonymous Guest Session Management
    # ------------------------------------------------------------------

    @app.route("/session/reset-guest", methods=["POST"])
    def reset_guest():
        if not _require_csrf():
            flash("Invalid security token.", "warning")
            return redirect(url_for("settings"))

        ctx = g.auth_ctx
        if ctx and ctx["owner_type"] == "guest":
            clear_all_scans(
                app.config["DATABASE_PATH"],
                owner_type="guest",
                owner_id=ctx["owner_id"],
            )
        reset_session_token(app.config["DATABASE_PATH"])
        resolve_session_context(app.config["DATABASE_PATH"], create_guest_if_missing=True)
        flash("Guest session wiped and rotated cleanly.", "success")
        return redirect(url_for("dashboard"))

    # ------------------------------------------------------------------
    # Core Workspace Pages (Veriq-inspired Navigation)
    # ------------------------------------------------------------------

    @app.route("/")
    @app.route("/dashboard")
    def dashboard():
        ctx = g.auth_ctx
        stats = get_dashboard_stats(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        return render_template(
            "dashboard.html",
            active_page="dashboard",
            stats=stats,
        )

    @app.route("/scanner", methods=["GET", "POST"])
    def scanner():
        if request.method == "GET":
            return render_template("scanner.html", active_page="scanner", error=None)

        if not _require_csrf():
            return render_template("scanner.html", active_page="scanner", error="Invalid security token. Refresh and retry."), 400

        uploaded = request.files.get("qr_image")
        if uploaded is None or not uploaded.filename:
            return (
                render_template(
                    "scanner.html",
                    active_page="scanner",
                    error="Please select a QR code image (PNG, JPG, or JPEG) before scanning.",
                ),
                400,
            )

        safe_name = secure_filename(uploaded.filename) or "upload"
        file_bytes = uploaded.read()

        is_valid, validation_msg = validate_image_upload(uploaded.filename, file_bytes)
        if not is_valid:
            return (
                render_template(
                    "scanner.html",
                    active_page="scanner",
                    error=validation_msg,
                    selected_filename=safe_name,
                ),
                400,
            )

        decode_result = decode_qr_from_bytes(file_bytes)
        if not decode_result["success"] or not decode_result["data"]:
            return (
                render_template(
                    "scanner.html",
                    active_page="scanner",
                    error=decode_result["error"] or "Could not read QR code from the image.",
                    selected_filename=safe_name,
                ),
                400,
            )

        ctx = g.auth_ctx
        scan_id, _, _ = _save_investigation(
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            raw_payload=decode_result["data"],
            source_type="qr_upload",
            decode_method=decode_result.get("method") or "opencv",
        )
        return redirect(url_for("results", scan_id=scan_id))

    @app.route("/investigate", methods=["GET", "POST"])
    def investigate():
        if request.method == "GET":
            prefill = request.args.get("target", "").strip()
            return render_template(
                "investigate.html",
                active_page="investigate",
                error=None,
                prefill=prefill,
            )

        if not _require_csrf():
            return render_template("investigate.html", active_page="investigate", error="Invalid security token.", prefill=""), 400

        target_url = request.form.get("target_url", "").strip()
        if not target_url:
            return (
                render_template(
                    "investigate.html",
                    active_page="investigate",
                    error="Please enter a URL or domain to investigate.",
                    prefill="",
                ),
                400,
            )

        if len(target_url) > 2048:
            return (
                render_template(
                    "investigate.html",
                    active_page="investigate",
                    error="Input exceeds the 2048 character limit.",
                    prefill=target_url[:200],
                ),
                400,
            )

        ctx = g.auth_ctx
        scan_id, _, _ = _save_investigation(
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            raw_payload=target_url,
            source_type="url_investigate",
            decode_method="direct_url_input",
        )
        return redirect(url_for("results", scan_id=scan_id))

    @app.route("/results/<int:scan_id>")
    def results(scan_id: int):
        ctx = g.auth_ctx
        scan = get_scan_by_id(
            app.config["DATABASE_PATH"],
            scan_id,
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        if scan is None:
            if scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id):
                return (
                    render_template(
                        "error.html",
                        active_page="history",
                        status_code=403,
                        title="Access Denied",
                        message="You are not authorized to view this scan report.",
                    ),
                    403,
                )
            return (
                render_template(
                    "error.html",
                    active_page="history",
                    status_code=404,
                    title="Scan Report Not Found",
                    message=f"Scan #{scan_id} could not be found.",
                ),
                404,
            )

        return render_template(
            "results.html",
            active_page="reports",
            scan=scan,
            disclaimer=HEURISTIC_DISCLAIMER,
        )

    @app.route("/history")
    def history():
        ctx = g.auth_ctx
        risk_filter = request.args.get("risk", "").strip()
        query = request.args.get("q", "").strip()
        date_filter = request.args.get("date", "").strip()
        scans = get_all_scans(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            classification_filter=risk_filter if risk_filter else None,
            search_query=query if query else None,
            date_filter=date_filter if date_filter else None,
        )
        return render_template(
            "history.html",
            active_page="history",
            scans=scans,
            risk_filter=risk_filter,
            search_query=query,
            date_filter=date_filter,
        )

    @app.route("/history/delete/<int:scan_id>", methods=["POST"])
    def remove_scan(scan_id: int):
        if not _require_csrf():
            flash("Invalid security token.", "warning")
            return redirect(url_for("history"))

        ctx = g.auth_ctx
        deleted = delete_scan(
            app.config["DATABASE_PATH"],
            scan_id,
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        if deleted:
            flash(f"Scan #{scan_id} was deleted from your history.", "success")
        elif scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id):
            flash("You are not authorized to delete that scan record.", "warning")
            return redirect(url_for("history")), 403
        else:
            flash(f"Scan #{scan_id} was not found.", "warning")

        next_target = request.form.get("next", "history")
        if next_target == "dashboard":
            return redirect(url_for("dashboard"))
        if next_target == "reports":
            return redirect(url_for("reports"))
        return redirect(url_for("history"))

    @app.route("/history/clear", methods=["POST"])
    def clear_history():
        if not _require_csrf():
            flash("Invalid security token.", "warning")
            return redirect(url_for("history"))

        ctx = g.auth_ctx
        removed_count = clear_all_scans(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        flash(f"Cleared {removed_count} scan record(s) from your session/account history.", "success")
        return redirect(url_for("history"))

    @app.route("/history/rescan/<int:scan_id>", methods=["POST"])
    def rescan(scan_id: int):
        if not _require_csrf():
            flash("Invalid security token.", "warning")
            return redirect(url_for("history"))

        ctx = g.auth_ctx
        existing = get_scan_by_id(
            app.config["DATABASE_PATH"],
            scan_id,
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        if existing is None:
            status = 403 if scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id) else 404
            flash("Scan record not found or not authorized for rescan.", "warning")
            return redirect(url_for("history")), status

        new_id, _, _ = _save_investigation(
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            raw_payload=existing["extracted_url"],
            source_type="rescan",
            decode_method=f"rescan_from_{scan_id}",
        )
        flash(f"Re-scanned destination into new report #{new_id}.", "success")
        return redirect(url_for("results", scan_id=new_id))

    @app.route("/history/export/<int:scan_id>")
    def export_report(scan_id: int):
        ctx = g.auth_ctx
        scan = get_scan_by_id(
            app.config["DATABASE_PATH"],
            scan_id,
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        if scan is None:
            status = 403 if scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id) else 404
            return jsonify({"error": "Not authorized or scan not found."}), status

        export_payload = {
            "exported_by": "QR Shield",
            "formula_version": FORMULA_VERSION,
            "scan_id": scan["id"],
            "scanned_at": scan["scanned_at"],
            "source_type": scan["source_type"],
            "content_type": scan["content_type"],
            "extracted_payload": scan["extracted_url"],
            "normalized_url": scan["normalized_url"],
            "final_url": scan["final_url"],
            "domain": scan["domain"],
            "threat_risk_score": scan["risk_score"],
            "classification": scan["classification"],
            "website_security_posture_score": scan["posture_score"],
            "confidence_level": scan["confidence_level"],
            "providers_checked": scan["providers_checked"],
            "providers_total": scan["providers_total"],
            "summary": scan["summary"],
            "indicators": scan["indicators"],
            "findings": scan["findings"],
            "recommendations": scan["recommendations"],
            "report": scan["report"],
            "disclaimer": HEURISTIC_DISCLAIMER,
        }
        return Response(
            json.dumps(export_payload, indent=2),
            mimetype="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="qr_shield_report_{scan_id}.json"'
            },
        )

    @app.route("/threat-intel")
    def threat_intel():
        ctx = g.auth_ctx
        scans = get_all_scans(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            limit=50,
        )
        flagged = [
            s for s in scans
            if s["classification"] in {"Critical", "High", "Moderate", "High Risk", "Medium Risk"}
        ]
        return render_template(
            "threat_intel.html",
            active_page="threat_intel",
            providers=get_provider_status_summary(),
            flagged_scans=flagged,
            total_user_scans=len(scans),
        )

    @app.route("/reports")
    def reports():
        ctx = g.auth_ctx
        scans = get_all_scans(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            limit=100,
        )
        return render_template(
            "reports.html",
            active_page="reports",
            scans=scans,
        )

    @app.route("/settings")
    def settings():
        ctx = g.auth_ctx
        stats = get_dashboard_stats(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        quarantined = get_quarantined_legacy_count(app.config["DATABASE_PATH"])
        return render_template(
            "settings.html",
            active_page="settings",
            stats=stats,
            quarantined_legacy_count=quarantined,
        )

    @app.route("/about")
    def about():
        return render_template("about.html", active_page="about")

    # ------------------------------------------------------------------
    # Session-Scoped JSON APIs
    # ------------------------------------------------------------------

    @app.route("/api/health")
    def api_health():
        db_ok = check_db_health(app.config["DATABASE_PATH"])
        status_code = 200 if db_ok else 503
        return (
            jsonify(
                {
                    "status": "ok" if db_ok else "degraded",
                    "database": "ok" if db_ok else "unavailable",
                    "formula_version": FORMULA_VERSION,
                }
            ),
            status_code,
        )

    @app.route("/api/dashboard")
    def api_dashboard():
        ctx = g.auth_ctx
        stats = get_dashboard_stats(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        return jsonify({"stats": stats, "providers": get_provider_status_summary()})

    @app.route("/api/history")
    def api_history():
        ctx = g.auth_ctx
        risk_filter = request.args.get("risk", "").strip() or None
        query = request.args.get("q", "").strip() or None
        scans = get_all_scans(
            app.config["DATABASE_PATH"],
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            classification_filter=risk_filter,
            search_query=query,
        )
        return jsonify({"scans": scans, "count": len(scans)})

    @app.route("/api/scans/<int:scan_id>", methods=["GET", "DELETE"])
    def api_scan_detail(scan_id: int):
        ctx = g.auth_ctx
        if request.method == "DELETE":
            if not _require_csrf():
                return jsonify({"error": "Invalid CSRF token."}), 403
            deleted = delete_scan(
                app.config["DATABASE_PATH"],
                scan_id,
                owner_type=ctx["owner_type"],
                owner_id=ctx["owner_id"],
            )
            if not deleted:
                status = 403 if scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id) else 404
                return jsonify({"error": "Not authorized or scan not found."}), status
            return jsonify({"deleted": True, "scan_id": scan_id})

        scan = get_scan_by_id(
            app.config["DATABASE_PATH"],
            scan_id,
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
        )
        if scan is None:
            status = 403 if scan_exists_any_owner(app.config["DATABASE_PATH"], scan_id) else 404
            return jsonify({"error": "Not authorized or scan not found."}), status
        return jsonify({"scan": scan})

    @app.route("/api/decode-frame", methods=["POST"])
    def api_decode_frame():
        """Decode a single camera video frame PNG/JPEG in memory (never auto-opens)."""
        if not _require_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 403

        frame = request.files.get("frame")
        if frame is None:
            return jsonify({"decoded": False, "error": "No frame provided."}), 400
        frame_bytes = frame.read()
        is_valid, msg = validate_image_upload(frame.filename or "frame.png", frame_bytes)
        if not is_valid:
            return jsonify({"decoded": False, "error": msg}), 400

        res = decode_qr_from_bytes(frame_bytes)
        if not res["success"] or not res["data"]:
            return jsonify({"decoded": False, "data": None})
        return jsonify({"decoded": True, "data": res["data"], "method": res["method"]})

    @app.route("/api/investigate", methods=["POST"])
    def api_investigate():
        if not _require_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 403

        data = request.get_json(silent=True) or {}
        target = str(data.get("target_url") or "").strip()
        source_type = str(data.get("source_type") or "url_investigate")
        if source_type not in {"url_investigate", "qr_camera"}:
            source_type = "url_investigate"
        if not target or len(target) > 2048:
            return jsonify({"error": "Provide a valid URL or payload (1-2048 chars)."}), 400

        ctx = g.auth_ctx
        scan_id, _, risk_report = _save_investigation(
            owner_type=ctx["owner_type"],
            owner_id=ctx["owner_id"],
            raw_payload=target,
            source_type=source_type,
            decode_method="camera_opencv" if source_type == "qr_camera" else "direct_url_input",
        )
        return jsonify(
            {
                "scan_id": scan_id,
                "redirect_url": url_for("results", scan_id=scan_id),
                "classification": risk_report["classification"],
                "risk_score": risk_report["score"],
                "posture_score": risk_report["posture_score"],
            }
        )

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0" if os.environ.get("PORT") else "127.0.0.1", port=port, debug=False)
