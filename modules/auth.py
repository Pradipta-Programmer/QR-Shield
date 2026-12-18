"""Server-side anonymous guest-session isolation and CSRF helpers."""

from __future__ import annotations

import hmac
import secrets
from pathlib import Path
from typing import Any

from flask import g, request, session

from database.db import (
    create_server_session,
    revoke_server_session,
    validate_server_session,
)


def _ensure_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(24)
        session["_csrf_token"] = token
    return token


def verify_csrf_token(submitted_token: str | None) -> bool:
    """Validate CSRF token using constant-time comparison."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def resolve_session_context(
    db_path: Path | str, *, create_guest_if_missing: bool
) -> dict[str, Any] | None:
    """Resolve current anonymous guest owner strictly from server-side session state.

    Never reads guest or user IDs from query params, headers, or request bodies.
    """
    token = session.get("qr_session_token")
    if token:
        sess_row = validate_server_session(db_path, token)
        if sess_row is not None and sess_row["owner_type"] == "guest":
            owner_id = sess_row["owner_id"]
            _ensure_csrf_token()
            ctx = {
                "owner_type": "guest",
                "owner_id": owner_id,
                "session_token": token,
                "guest_label": f"Guest-{owner_id[:6].upper()}",
            }
            g.auth_ctx = ctx
            return ctx

        # Revoke any legacy/invalid/non-guest token and clear stale cookie
        revoke_server_session(db_path, token)
        session.clear()

    if not create_guest_if_missing:
        g.auth_ctx = None
        return None

    # Provision a brand-new ephemeral guest session isolated to this browser session
    guest_id = secrets.token_urlsafe(24)
    new_token = create_server_session(db_path, owner_type="guest", owner_id=guest_id)
    session.clear()
    session.permanent = False  # Ephemeral browser-session cookie
    session["qr_session_token"] = new_token
    _ensure_csrf_token()

    ctx = {
        "owner_type": "guest",
        "owner_id": guest_id,
        "session_token": new_token,
        "guest_label": f"Guest-{guest_id[:6].upper()}",
    }
    g.auth_ctx = ctx
    return ctx


def reset_session_token(db_path: Path | str) -> None:
    """Revoke current server-side session and clear client session cookie completely."""
    old_token = session.get("qr_session_token")
    if old_token:
        revoke_server_session(db_path, old_token)
    session.clear()
    g.auth_ctx = None


def extract_submitted_csrf() -> str | None:
    """Extract CSRF token from form body or X-CSRF-Token header."""
    return request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
