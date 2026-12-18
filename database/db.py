"""SQLite persistence layer for QR Shield with strict owner/session isolation."""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "qr_shield.db"

VALID_OWNER_TYPES = {"user", "guest"}
VALID_RISK_BANDS = {
    "Low",
    "Guarded",
    "Moderate",
    "High",
    "Critical",
    "Incomplete Assessment",
    # Legacy classification values supported for older/migrated filters
    "Low Risk",
    "Medium Risk",
    "High Risk",
}


def _connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create tables and perform non-destructive schema migrations."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with _connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login_at TEXT NOT NULL DEFAULT ''
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_token TEXT PRIMARY KEY,
                owner_type TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                result_json TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS provider_rate_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT NOT NULL,
                requested_ts REAL NOT NULL,
                utc_day TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_provider_ts ON provider_rate_log(provider, requested_ts)"
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_type TEXT NOT NULL DEFAULT 'legacy_quarantined',
                owner_id TEXT,
                extracted_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL DEFAULT '',
                final_url TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL DEFAULT '',
                content_type TEXT NOT NULL DEFAULT 'url',
                source_type TEXT NOT NULL DEFAULT 'qr_upload',
                risk_score INTEGER NOT NULL,
                posture_score INTEGER,
                classification TEXT NOT NULL,
                confidence_level TEXT NOT NULL DEFAULT 'Medium',
                providers_checked INTEGER NOT NULL DEFAULT 0,
                providers_total INTEGER NOT NULL DEFAULT 2,
                scan_status TEXT NOT NULL DEFAULT 'complete',
                summary TEXT NOT NULL DEFAULT '',
                findings_json TEXT NOT NULL DEFAULT '[]',
                indicators_json TEXT NOT NULL DEFAULT '[]',
                recommendations_json TEXT NOT NULL DEFAULT '[]',
                report_json TEXT NOT NULL DEFAULT '{}',
                decode_method TEXT NOT NULL DEFAULT '',
                scanned_at TEXT NOT NULL
            )
            """
        )

        # Safe non-destructive migration for pre-existing databases
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        migrations: list[tuple[str, str]] = [
            ("owner_type", "TEXT NOT NULL DEFAULT 'legacy_quarantined'"),
            ("owner_id", "TEXT"),
            ("normalized_url", "TEXT NOT NULL DEFAULT ''"),
            ("final_url", "TEXT NOT NULL DEFAULT ''"),
            ("domain", "TEXT NOT NULL DEFAULT ''"),
            ("source_type", "TEXT NOT NULL DEFAULT 'qr_upload'"),
            ("posture_score", "INTEGER"),
            ("confidence_level", "TEXT NOT NULL DEFAULT 'Medium'"),
            ("providers_checked", "INTEGER NOT NULL DEFAULT 0"),
            ("providers_total", "INTEGER NOT NULL DEFAULT 2"),
            ("scan_status", "TEXT NOT NULL DEFAULT 'complete'"),
            ("report_json", "TEXT NOT NULL DEFAULT '{}'"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

        # Quarantine any legacy records without a verified owner
        conn.execute(
            """
            UPDATE scans
            SET owner_type = 'legacy_quarantined', owner_id = NULL
            WHERE owner_type IS NULL
               OR owner_type NOT IN ('user', 'guest', 'legacy_quarantined')
               OR (owner_type IN ('user', 'guest') AND (owner_id IS NULL OR owner_id = ''))
            """
        )

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_type, owner_id, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_owner ON auth_sessions(owner_type, owner_id)"
        )
        conn.commit()


# ---------------------------------------------------------------------------
# User & Server-Side Session Management
# ---------------------------------------------------------------------------

def create_user(
    db_path: Path | str,
    *,
    username: str,
    password: str,
    display_name: str | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Register a new user with PBKDF2-SHA256 password hashing."""
    clean_username = (username or "").strip().lower()
    clean_display = (display_name or username or "").strip()

    if len(clean_username) < 3 or len(clean_username) > 40:
        return False, "Username must be between 3 and 40 characters.", None
    if not clean_username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        return (
            False,
            "Username may only contain letters, numbers, underscores, hyphens, and dots.",
            None,
        )
    if len(password or "") < 8:
        return False, "Password must be at least 8 characters long.", None

    pw_hash = generate_password_hash(password, method="pbkdf2:sha256")
    now = _utc_now_str()
    try:
        with _connect(db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (username, display_name, password_hash, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (clean_username, clean_display[:60], pw_hash, now, now),
            )
            conn.commit()
            user_id = int(cursor.lastrowid)
    except sqlite3.IntegrityError:
        return False, "That username is already registered. Please sign in instead.", None

    return (
        True,
        "Account created successfully.",
        {
            "id": user_id,
            "username": clean_username,
            "display_name": clean_display[:60],
            "created_at": now,
        },
    )


def authenticate_user(
    db_path: Path | str, *, username: str, password: str
) -> dict[str, Any] | None:
    """Verify username and password and return user profile on success."""
    clean_username = (username or "").strip().lower()
    if not clean_username or not password:
        return None

    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (clean_username,),
        ).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            return None

        now = _utc_now_str()
        conn.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (now, row["id"]),
        )
        conn.commit()

    return {
        "id": int(row["id"]),
        "username": row["username"],
        "display_name": row["display_name"],
        "created_at": row["created_at"],
        "last_login_at": now,
    }


def get_user_by_id(db_path: Path | str, user_id: int | str) -> dict[str, Any] | None:
    """Fetch user profile without password hash."""
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None

    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, display_name, created_at, last_login_at FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
    if row is None:
        return None
    return dict(row)


def update_user_display_name(
    db_path: Path | str, user_id: int | str, display_name: str
) -> bool:
    """Update authenticated user's display name."""
    clean_name = (display_name or "").strip()[:60]
    if not clean_name:
        return False
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return False

    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE users SET display_name = ? WHERE id = ?",
            (clean_name, uid),
        )
        conn.commit()
        return cursor.rowcount > 0


def create_server_session(
    db_path: Path | str, *, owner_type: str, owner_id: str
) -> str:
    """Create a cryptographically random server-side session token."""
    if owner_type not in VALID_OWNER_TYPES or not owner_id:
        raise ValueError("Invalid session owner.")
    token = secrets.token_urlsafe(32)
    now = _utc_now_iso()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO auth_sessions (session_token, owner_type, owner_id, created_at, last_seen_at, revoked)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (token, owner_type, str(owner_id), now, now),
        )
        conn.commit()
    return token


def validate_server_session(
    db_path: Path | str, session_token: str | None
) -> dict[str, Any] | None:
    """Validate that a session token exists server-side and has not been revoked."""
    if not session_token:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT session_token, owner_type, owner_id, created_at, revoked
            FROM auth_sessions
            WHERE session_token = ?
            """,
            (session_token,),
        ).fetchone()
        if row is None or int(row["revoked"]) != 0:
            return None
        if row["owner_type"] not in VALID_OWNER_TYPES or not row["owner_id"]:
            return None
        conn.execute(
            "UPDATE auth_sessions SET last_seen_at = ? WHERE session_token = ?",
            (_utc_now_iso(), session_token),
        )
        conn.commit()
    return {
        "session_token": row["session_token"],
        "owner_type": row["owner_type"],
        "owner_id": row["owner_id"],
        "created_at": row["created_at"],
    }


def revoke_server_session(db_path: Path | str, session_token: str | None) -> None:
    """Revoke a server-side session token."""
    if not session_token:
        return
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE session_token = ?",
            (session_token,),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Owner-Scoped Scan Persistence & Analytics
# ---------------------------------------------------------------------------

def _assert_valid_owner(owner_type: str, owner_id: str | None) -> tuple[str, str]:
    if owner_type not in VALID_OWNER_TYPES or not owner_id or not str(owner_id).strip():
        raise ValueError("Authorized owner_type and owner_id are required.")
    return owner_type, str(owner_id)


def _classification_theme(classification: str) -> tuple[str, str]:
    if classification in {"Critical", "High", "High Risk"}:
        return "high", "red"
    if classification in {"Moderate", "Medium Risk", "Incomplete Assessment"}:
        return "medium", "yellow"
    if classification == "Guarded":
        return "guarded", "cyan"
    return "low", "green"


def _deserialize_row(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a SQLite row into a safe dictionary without exposing internal owner tokens."""
    classification = row["classification"]
    level, color = _classification_theme(classification)
    report = json.loads(row["report_json"] or "{}")

    return {
        "id": row["id"],
        "extracted_url": row["extracted_url"],
        "normalized_url": row["normalized_url"] or row["extracted_url"],
        "final_url": row["final_url"] or "",
        "domain": row["domain"] or "",
        "content_type": row["content_type"],
        "source_type": row["source_type"] or "qr_upload",
        "risk_score": row["risk_score"],
        "posture_score": row["posture_score"],
        "classification": classification,
        "confidence_level": row["confidence_level"] or "Medium",
        "providers_checked": row["providers_checked"] or 0,
        "providers_total": row["providers_total"] or 2,
        "scan_status": row["scan_status"] or "complete",
        "level": level,
        "color": color,
        "summary": row["summary"],
        "findings": json.loads(row["findings_json"] or "[]"),
        "indicators": json.loads(row["indicators_json"] or "[]"),
        "recommendations": json.loads(row["recommendations_json"] or "[]"),
        "report": report,
        "decode_method": row["decode_method"],
        "scanned_at": row["scanned_at"],
    }


def insert_scan(
    db_path: Path | str,
    *,
    owner_type: str,
    owner_id: str,
    extracted_url: str,
    normalized_url: str = "",
    final_url: str = "",
    domain: str = "",
    content_type: str,
    source_type: str = "qr_upload",
    risk_score: int,
    posture_score: int | None = None,
    classification: str,
    confidence_level: str = "Medium",
    providers_checked: int = 0,
    providers_total: int = 2,
    scan_status: str = "complete",
    summary: str,
    findings: list[dict[str, Any]],
    indicators: list[dict[str, Any]],
    recommendations: list[str],
    report: dict[str, Any] | None = None,
    decode_method: str = "",
) -> int:
    """Insert a scan record scoped strictly to its owner."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    timestamp = _utc_now_str()
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                owner_type,
                owner_id,
                extracted_url,
                normalized_url,
                final_url,
                domain,
                content_type,
                source_type,
                risk_score,
                posture_score,
                classification,
                confidence_level,
                providers_checked,
                providers_total,
                scan_status,
                summary,
                findings_json,
                indicators_json,
                recommendations_json,
                report_json,
                decode_method,
                scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                o_type,
                o_id,
                extracted_url,
                normalized_url,
                final_url,
                domain,
                content_type,
                source_type,
                int(risk_score),
                int(posture_score) if posture_score is not None else None,
                classification,
                confidence_level,
                int(providers_checked),
                int(providers_total),
                scan_status,
                summary,
                json.dumps(findings),
                json.dumps(indicators),
                json.dumps(recommendations),
                json.dumps(report or {}),
                decode_method,
                timestamp,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_scan_by_id(
    db_path: Path | str,
    scan_id: int,
    *,
    owner_type: str,
    owner_id: str,
) -> dict[str, Any] | None:
    """Fetch a single scan record ONLY if owned by the specified owner."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ? AND owner_type = ? AND owner_id = ?",
            (int(scan_id), o_type, o_id),
        ).fetchone()
    if row is None:
        return None
    return _deserialize_row(row)


def scan_exists_any_owner(db_path: Path | str, scan_id: int) -> bool:
    """Check if a scan ID exists (used internally to separate 403 vs 404)."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM scans WHERE id = ?",
            (int(scan_id),),
        ).fetchone()
    return row is not None


def get_all_scans(
    db_path: Path | str,
    *,
    owner_type: str,
    owner_id: str,
    classification_filter: str | None = None,
    search_query: str | None = None,
    date_filter: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Retrieve scan history scoped strictly to the authorized owner."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    clauses: list[str] = ["owner_type = ?", "owner_id = ?"]
    params: list[Any] = [o_type, o_id]

    if classification_filter in VALID_RISK_BANDS:
        clauses.append("classification = ?")
        params.append(classification_filter)

    if search_query and search_query.strip():
        like = f"%{search_query.strip()}%"
        clauses.append("(extracted_url LIKE ? OR domain LIKE ?)")
        params.extend([like, like])

    if date_filter and date_filter.strip():
        clauses.append("scanned_at LIKE ?")
        params.append(f"{date_filter.strip()}%")

    where_sql = " AND ".join(clauses)
    params.append(int(limit))

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM scans WHERE {where_sql} ORDER BY id DESC LIMIT ?",
            tuple(params),
        ).fetchall()

    return [_deserialize_row(r) for r in rows]


def delete_scan(
    db_path: Path | str,
    scan_id: int,
    *,
    owner_type: str,
    owner_id: str,
) -> bool:
    """Delete a scan record ONLY if owned by the specified owner."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM scans WHERE id = ? AND owner_type = ? AND owner_id = ?",
            (int(scan_id), o_type, o_id),
        )
        conn.commit()
        return cursor.rowcount > 0


def clear_all_scans(
    db_path: Path | str, *, owner_type: str, owner_id: str
) -> int:
    """Delete all scan history records belonging ONLY to the specified owner."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM scans WHERE owner_type = ? AND owner_id = ?",
            (o_type, o_id),
        )
        conn.commit()
        return int(cursor.rowcount)


def get_dashboard_stats(
    db_path: Path | str, *, owner_type: str, owner_id: str
) -> dict[str, Any]:
    """Compute owner-scoped analytics, risk distribution, and recent activity."""
    o_type, o_id = _assert_valid_owner(owner_type, owner_id)
    with _connect(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN classification IN ('Low', 'Low Risk') THEN 1 ELSE 0 END), 0) AS low_scans,
                COALESCE(SUM(CASE WHEN classification = 'Guarded' THEN 1 ELSE 0 END), 0) AS guarded_scans,
                COALESCE(SUM(CASE WHEN classification IN ('Moderate', 'Medium Risk', 'Incomplete Assessment') THEN 1 ELSE 0 END), 0) AS moderate_scans,
                COALESCE(SUM(CASE WHEN classification IN ('High', 'High Risk') THEN 1 ELSE 0 END), 0) AS high_scans,
                COALESCE(SUM(CASE WHEN classification = 'Critical' THEN 1 ELSE 0 END), 0) AS critical_scans,
                COALESCE(SUM(CASE WHEN classification IN ('Low', 'Low Risk') THEN 1 ELSE 0 END), 0) AS safe_scans,
                COALESCE(SUM(CASE WHEN classification IN ('Guarded', 'Moderate', 'Medium Risk', 'Incomplete Assessment') THEN 1 ELSE 0 END), 0) AS suspicious_scans,
                COALESCE(SUM(CASE WHEN classification IN ('High', 'Critical', 'High Risk') THEN 1 ELSE 0 END), 0) AS malicious_scans,
                COALESCE(ROUND(AVG(risk_score), 1), 0) AS average_score,
                COALESCE(ROUND(AVG(posture_score), 1), 0) AS average_posture_score
            FROM scans
            WHERE owner_type = ? AND owner_id = ?
            """,
            (o_type, o_id),
        ).fetchone()

        recent_rows = conn.execute(
            "SELECT * FROM scans WHERE owner_type = ? AND owner_id = ? ORDER BY id DESC LIMIT 10",
            (o_type, o_id),
        ).fetchall()

        trend_rows = conn.execute(
            """
            SELECT id, risk_score, posture_score, classification, scanned_at
            FROM scans
            WHERE owner_type = ? AND owner_id = ?
            ORDER BY id DESC
            LIMIT 14
            """,
            (o_type, o_id),
        ).fetchall()

    total = int(agg["total_scans"])
    safe_cnt = int(agg["safe_scans"])
    susp_cnt = int(agg["suspicious_scans"])
    mal_cnt = int(agg["malicious_scans"])

    denom = total or 1
    trend_series = [
        {
            "id": r["id"],
            "risk_score": int(r["risk_score"]),
            "posture_score": int(r["posture_score"]) if r["posture_score"] is not None else None,
            "classification": r["classification"],
            "scanned_at": r["scanned_at"],
        }
        for r in reversed(trend_rows)
    ]

    return {
        "total_scans": total,
        "low_risk_scans": safe_cnt,
        "medium_risk_scans": susp_cnt,
        "high_risk_scans": mal_cnt,
        "safe_scans": safe_cnt,
        "suspicious_scans": susp_cnt,
        "malicious_scans": mal_cnt,
        "low_scans": int(agg["low_scans"]),
        "guarded_scans": int(agg["guarded_scans"]),
        "moderate_scans": int(agg["moderate_scans"]),
        "high_scans": int(agg["high_scans"]),
        "critical_scans": int(agg["critical_scans"]),
        "low_pct": round((safe_cnt / denom) * 100, 1) if total else 0.0,
        "medium_pct": round((susp_cnt / denom) * 100, 1) if total else 0.0,
        "high_pct": round((mal_cnt / denom) * 100, 1) if total else 0.0,
        "average_score": float(agg["average_score"]),
        "average_posture_score": float(agg["average_posture_score"]),
        "recent_scans": [_deserialize_row(r) for r in recent_rows],
        "trend_series": trend_series,
    }


def get_quarantined_legacy_count(db_path: Path | str) -> int:
    """Return count of quarantined legacy records (never returns payloads)."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM scans WHERE owner_type = 'legacy_quarantined'"
        ).fetchone()
    return int(row["cnt"]) if row else 0


# ---------------------------------------------------------------------------
# Short-Lived Provider Cache
# ---------------------------------------------------------------------------

def get_cached_provider_result(
    db_path: Path | str, cache_key: str
) -> dict[str, Any] | None:
    """Return cached threat-intel response if still within provider's expireTime."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT result_json, expires_at FROM threat_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
    if row is None:
        return None
    try:
        expires_dt = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= expires_dt:
            return None
        return json.loads(row["result_json"])
    except (ValueError, json.JSONDecodeError):
        return None


def set_cached_provider_result(
    db_path: Path | str,
    *,
    cache_key: str,
    provider: str,
    result: dict[str, Any],
    expires_at: str,
) -> None:
    """Persist a provider response until its provider-specified expiration."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO threat_cache (cache_key, provider, result_json, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (cache_key, provider, json.dumps(result), expires_at),
        )
        conn.commit()


def check_db_health(db_path: Path | str) -> bool:
    """Verify SQLite database read/write readiness without exposing file paths."""
    try:
        with _connect(db_path) as conn:
            row = conn.execute("SELECT 1").fetchone()
            return row is not None and row[0] == 1
    except sqlite3.Error:
        return False


def consume_rate_limit_slot(
    db_path: Path | str,
    *,
    provider: str,
    max_per_minute: int,
    max_per_day: int,
) -> tuple[bool, str | None]:
    """Atomically check and consume a provider API rate-limit slot in SQLite."""
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()
    minute_cutoff = now_ts - 60.0
    prune_cutoff = now_ts - (2 * 86400.0)
    today_str = now_dt.strftime("%Y-%m-%d")

    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "DELETE FROM provider_rate_log WHERE provider = ? AND requested_ts < ?",
            (provider, prune_cutoff),
        )
        min_count = conn.execute(
            "SELECT COUNT(*) FROM provider_rate_log WHERE provider = ? AND requested_ts >= ?",
            (provider, minute_cutoff),
        ).fetchone()[0]
        if int(min_count) >= max_per_minute:
            conn.rollback()
            return False, f"Public API per-minute limit reached ({max_per_minute} requests/minute)."

        day_count = conn.execute(
            "SELECT COUNT(*) FROM provider_rate_log WHERE provider = ? AND utc_day = ?",
            (provider, today_str),
        ).fetchone()[0]
        if int(day_count) >= max_per_day:
            conn.rollback()
            return False, f"Public API daily quota limit reached ({max_per_day} requests/day)."

        conn.execute(
            "INSERT INTO provider_rate_log (provider, requested_ts, utc_day) VALUES (?, ?, ?)",
            (provider, now_ts, today_str),
        )
        conn.commit()
        return True, None
    except sqlite3.Error:
        conn.rollback()
        return True, None
    finally:
        conn.close()
