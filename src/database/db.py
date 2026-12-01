import sqlite3
import os
import json
from pathlib import Path
from typing import Optional, Dict, Any, List

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "spamshield.db"

def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target_path = Path(db_path) if db_path else DEFAULT_DB_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db(db_path: Optional[Path] = None) -> None:
    conn = get_connection(db_path)
    with conn:
        # Users Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        """)

        # Prediction History Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS prediction_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                message TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                model_used TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_history_user_id ON prediction_history(user_id);
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_history_timestamp ON prediction_history(timestamp);
        """)

        # Threat Analysis Table (Phase 8)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                message_preview TEXT NOT NULL,
                risk_score REAL NOT NULL,
                threat_level TEXT NOT NULL,
                indicator_count INTEGER NOT NULL,
                link_count INTEGER NOT NULL,
                ml_prediction TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_threat_user_id ON threat_analysis(user_id);
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_threat_timestamp ON threat_analysis(timestamp);
        """)

        # User Settings Table (Phase 9)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_settings (
                user_id INTEGER PRIMARY KEY,
                settings_json TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)

        # Backward-compatible migrations for Phase 10 (source tracking)
        try:
            cursor = conn.execute("PRAGMA table_info(prediction_history)")
            cols = [row["name"] for row in cursor.fetchall()]
            if "source" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN source TEXT DEFAULT 'Local'")
        except Exception:
            pass

        try:
            cursor = conn.execute("PRAGMA table_info(threat_analysis)")
            cols = [row["name"] for row in cursor.fetchall()]
            if "source" not in cols:
                conn.execute("ALTER TABLE threat_analysis ADD COLUMN source TEXT DEFAULT 'Local'")
        except Exception:
            pass
    conn.close()

# -----------------------------------------------------------------------------
# USER REPOSITORY
# -----------------------------------------------------------------------------
def get_user_by_email(email: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, email, password_hash, salt, created_at FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None

def create_user(full_name: str, email: str, password_hash: str, salt: str, db_path: Optional[Path] = None) -> bool:
    conn = get_connection(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO users (full_name, email, password_hash, salt) VALUES (?, ?, ?, ?)",
                (full_name.strip(), email.strip().lower(), password_hash, salt)
            )
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

# -----------------------------------------------------------------------------
# PREDICTION HISTORY REPOSITORY
# -----------------------------------------------------------------------------
def save_prediction(
    user_id: int,
    message: str,
    prediction: str,
    confidence: float,
    model_used: str,
    source: str = "Local",
    db_path: Optional[Path] = None
) -> int:
    """
    Saves a real prediction to SQLite database with source attribution.
    """
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO prediction_history (user_id, message, prediction, confidence, model_used, source)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, message.strip(), prediction.strip(), float(confidence), model_used.strip(), source.strip())
        )
        record_id = cursor.lastrowid
    conn.close()
    return record_id

def get_user_prediction_history(
    user_id: int,
    prediction_filter: str = "All",
    model_filter: str = "All",
    sort_order: str = "Newest",
    limit: Optional[int] = None,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Retrieves prediction history strictly for the authenticated user,
    with support for prediction filtering, model filtering, sorting, and limiting.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()

    query = "SELECT id, user_id, timestamp, message, prediction, confidence, model_used, source FROM prediction_history WHERE user_id = ?"
    params: List[Any] = [user_id]

    # Prediction Filter
    pred_clean = prediction_filter.upper().strip()
    if pred_clean == "SPAM":
        query += " AND UPPER(prediction) = 'SPAM'"
    elif pred_clean in ["NOT SPAM", "SAFE"]:
        query += " AND UPPER(prediction) = 'NOT SPAM'"

    # Model Filter
    if model_filter.lower() != "all":
        query += " AND LOWER(model_used) LIKE ?"
        params.append(f"%{model_filter.lower().strip()}%")

    # Sorting options: Newest, Oldest, Highest Confidence, Lowest Confidence
    sort_clean = sort_order.lower().strip()
    if "oldest" in sort_clean:
        query += " ORDER BY timestamp ASC, id ASC"
    elif "highest" in sort_clean:
        query += " ORDER BY confidence DESC, timestamp DESC, id DESC"
    elif "lowest" in sort_clean:
        query += " ORDER BY confidence ASC, timestamp DESC, id DESC"
    else:  # Default newest
        query += " ORDER BY timestamp DESC, id DESC"

    # Limit
    if limit is not None:
        query += f" LIMIT {int(limit)}"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_user_history_summary(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Calculates real history statistics for the authenticated user:
    - Total predictions
    - Spam detected
    - Safe detected
    - Average confidence
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT 
            COUNT(*) as total,
            COUNT(CASE WHEN UPPER(prediction) = 'SPAM' THEN 1 END) as spam_count,
            COUNT(CASE WHEN UPPER(prediction) = 'NOT SPAM' THEN 1 END) as safe_count,
            AVG(confidence) as avg_conf
        FROM prediction_history
        WHERE user_id = ?
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()

    total = row["total"] if row and row["total"] else 0
    spam = row["spam_count"] if row and row["spam_count"] else 0
    safe = row["safe_count"] if row and row["safe_count"] else 0
    avg_conf = row["avg_conf"] if row and row["avg_conf"] is not None else 0.0

    return {
        "total_predictions": total,
        "spam_detected": spam,
        "safe_detected": safe,
        "average_confidence": round(float(avg_conf), 2)
    }

def clear_user_prediction_history(user_id: int, db_path: Optional[Path] = None) -> int:
    """
    Deletes all history records for the specified user ONLY.
    """
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("DELETE FROM prediction_history WHERE user_id = ?", (user_id,))
        deleted_count = cursor.rowcount
    conn.close()
    return deleted_count


def clear_user_all_history(user_id: int, db_path: Optional[Path] = None) -> Dict[str, int]:
    """
    Deletes both prediction history and threat analysis records for the specified user ONLY.
    Does NOT touch models, datasets, or user account settings.
    """
    conn = get_connection(db_path)
    with conn:
        c1 = conn.execute("DELETE FROM prediction_history WHERE user_id = ?", (user_id,))
        pred_deleted = c1.rowcount
        c2 = conn.execute("DELETE FROM threat_analysis WHERE user_id = ?", (user_id,))
        threat_deleted = c2.rowcount
    conn.close()
    return {
        "predictions_deleted": pred_deleted,
        "threats_deleted": threat_deleted,
        "total_deleted": pred_deleted + threat_deleted
    }


# -----------------------------------------------------------------------------
# ANALYTICS REPOSITORY (Phase 6)
# -----------------------------------------------------------------------------

def _period_filter_clause(period: str) -> str:
    """
    Returns a SQL WHERE fragment that restricts timestamp to the given period.
    'period' is one of: 'All Time', 'Today', 'Last 7 Days', 'Last 30 Days'.
    The clause starts with ' AND ' so it is safe to concatenate after an
    existing WHERE condition.
    """
    if period == "Today":
        return " AND DATE(timestamp) = DATE('now', 'localtime')"
    elif period == "Last 7 Days":
        return " AND timestamp >= DATETIME('now', '-7 days', 'localtime')"
    elif period == "Last 30 Days":
        return " AND timestamp >= DATETIME('now', '-30 days', 'localtime')"
    return ""  # All Time — no additional filter


def get_analytics_summary(
    user_id: int,
    period: str = "All Time",
    db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Returns aggregated analytics metrics for the authenticated user, optionally
    filtered to a time period. All values are derived from real DB records.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    period_clause = _period_filter_clause(period)
    cursor.execute(f"""
        SELECT
            COUNT(*) AS total,
            COUNT(CASE WHEN UPPER(prediction) = 'SPAM' THEN 1 END) AS spam_count,
            COUNT(CASE WHEN UPPER(prediction) = 'NOT SPAM' THEN 1 END) AS safe_count,
            AVG(confidence) AS avg_conf,
            MAX(confidence) AS max_conf,
            MIN(confidence) AS min_conf
        FROM prediction_history
        WHERE user_id = ?{period_clause}
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()

    total = row["total"] if row and row["total"] else 0
    spam = row["spam_count"] if row and row["spam_count"] else 0
    safe = row["safe_count"] if row and row["safe_count"] else 0
    avg_conf = float(row["avg_conf"]) if row and row["avg_conf"] is not None else 0.0
    max_conf = float(row["max_conf"]) if row and row["max_conf"] is not None else 0.0
    min_conf = float(row["min_conf"]) if row and row["min_conf"] is not None else 0.0
    spam_rate = round((spam / total) * 100, 2) if total > 0 else 0.0

    return {
        "total": total,
        "spam": spam,
        "safe": safe,
        "spam_rate": spam_rate,
        "avg_confidence": round(avg_conf, 2),
        "max_confidence": round(max_conf, 2),
        "min_confidence": round(min_conf, 2),
    }


def get_prediction_trend(
    user_id: int,
    period: str = "All Time",
    group_by: str = "Day",
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Returns daily or weekly prediction counts for trend charts.
    Each row: { 'period': str, 'count': int }
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    period_clause = _period_filter_clause(period)

    if group_by == "Week":
        date_expr = "STRFTIME('%Y-W%W', timestamp)"
    else:
        date_expr = "DATE(timestamp)"

    cursor.execute(f"""
        SELECT {date_expr} AS period, COUNT(*) AS count
        FROM prediction_history
        WHERE user_id = ?{period_clause}
        GROUP BY period
        ORDER BY period ASC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [{"period": r["period"], "count": r["count"]} for r in rows]


def get_spam_trend(
    user_id: int,
    period: str = "All Time",
    group_by: str = "Day",
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Returns daily or weekly spam detection counts.
    Each row: { 'period': str, 'spam_count': int }
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    period_clause = _period_filter_clause(period)

    if group_by == "Week":
        date_expr = "STRFTIME('%Y-W%W', timestamp)"
    else:
        date_expr = "DATE(timestamp)"

    cursor.execute(f"""
        SELECT {date_expr} AS period,
               COUNT(CASE WHEN UPPER(prediction) = 'SPAM' THEN 1 END) AS spam_count
        FROM prediction_history
        WHERE user_id = ?{period_clause}
        GROUP BY period
        ORDER BY period ASC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [{"period": r["period"], "spam_count": r["spam_count"]} for r in rows]


def get_confidence_breakdown(
    user_id: int,
    period: str = "All Time",
    db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Returns average confidence values split by prediction type (SPAM / NOT SPAM),
    plus all individual confidence values for histogram plotting.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    period_clause = _period_filter_clause(period)

    cursor.execute(f"""
        SELECT prediction, AVG(confidence) AS avg_conf, COUNT(*) AS cnt
        FROM prediction_history
        WHERE user_id = ?{period_clause}
        GROUP BY UPPER(prediction)
    """, (user_id,))
    averages = {r["prediction"].upper(): {"avg": round(float(r["avg_conf"]), 2), "count": r["cnt"]}
                for r in cursor.fetchall()}

    cursor.execute(f"""
        SELECT prediction, confidence
        FROM prediction_history
        WHERE user_id = ?{period_clause}
        ORDER BY timestamp ASC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()

    spam_conf = [r["confidence"] for r in rows if r["prediction"].upper() == "SPAM"]
    safe_conf = [r["confidence"] for r in rows if r["prediction"].upper() == "NOT SPAM"]

    return {
        "averages": averages,
        "spam_confidences": spam_conf,
        "safe_confidences": safe_conf,
    }


def get_model_usage(
    user_id: int,
    period: str = "All Time",
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Returns per-model prediction count and average confidence.
    Each row: { 'model_used': str, 'count': int, 'avg_confidence': float }
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    period_clause = _period_filter_clause(period)

    cursor.execute(f"""
        SELECT model_used, COUNT(*) AS count, AVG(confidence) AS avg_conf
        FROM prediction_history
        WHERE user_id = ?{period_clause}
        GROUP BY model_used
        ORDER BY count DESC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "model_used": r["model_used"],
            "count": r["count"],
            "avg_confidence": round(float(r["avg_conf"]), 2)
        }
        for r in rows
    ]


# -----------------------------------------------------------------------------
# THREAT ANALYSIS REPOSITORY (Phase 8)
# -----------------------------------------------------------------------------

def save_threat_analysis(
    user_id: int,
    risk_score: float,
    threat_level: str,
    indicator_count: int,
    link_count: int,
    ml_prediction: str = "",
    message_preview: str = "",
    source: str = "Local",
    db_path: Optional[Path] = None
) -> int:
    """
    Saves a threat intelligence analysis record for the authenticated user.
    """
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO threat_analysis (
                user_id, risk_score, threat_level, indicator_count, link_count, ml_prediction, message_preview, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                float(risk_score),
                threat_level.strip(),
                int(indicator_count),
                int(link_count),
                ml_prediction.strip(),
                message_preview.strip()[:120],
                source.strip()
            )
        )
        record_id = cursor.lastrowid
    conn.close()
    return record_id


def get_user_threat_history(
    user_id: int,
    limit: Optional[int] = None,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Retrieves threat analysis history for the authenticated user.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    query = """
        SELECT id, user_id, timestamp, risk_score, threat_level, indicator_count, link_count, ml_prediction, message_preview, source
        FROM threat_analysis
        WHERE user_id = ?
        ORDER BY timestamp DESC, id DESC
    """
    if limit is not None:
        query += f" LIMIT {int(limit)}"

    cursor.execute(query, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_threat_history_summary(
    user_id: int,
    db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Aggregates threat intelligence summary metrics for the authenticated user.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            COUNT(*) AS total_analyses,
            AVG(risk_score) AS avg_score,
            MAX(risk_score) AS max_score,
            COUNT(CASE WHEN UPPER(threat_level) IN ('HIGH RISK', 'CRITICAL RISK') THEN 1 END) AS high_critical_count
        FROM threat_analysis
        WHERE user_id = ?
    """, (user_id,))
    row = cursor.fetchone()

    cursor.execute("""
        SELECT threat_level, risk_score, timestamp
        FROM threat_analysis
        WHERE user_id = ?
        ORDER BY timestamp DESC, id DESC
        LIMIT 1
    """, (user_id,))
    latest = cursor.fetchone()
    conn.close()

    total = row["total_analyses"] if row and row["total_analyses"] else 0
    avg_score = round(float(row["avg_score"]), 1) if row and row["avg_score"] is not None else 0.0
    max_score = round(float(row["max_score"]), 1) if row and row["max_score"] is not None else 0.0
    high_critical = row["high_critical_count"] if row and row["high_critical_count"] else 0

    return {
        "total_analyses": total,
        "avg_risk_score": avg_score,
        "max_risk_score": max_score,
        "high_critical_count": high_critical,
        "latest_threat_level": latest["threat_level"] if latest else "None",
        "latest_risk_score": latest["risk_score"] if latest else None,
        "latest_timestamp": latest["timestamp"] if latest else None
    }


# -----------------------------------------------------------------------------
# USER SETTINGS REPOSITORY (Phase 9)
# -----------------------------------------------------------------------------

DEFAULT_USER_SETTINGS: Dict[str, Any] = {
    # Prediction Settings
    "default_model": "Naive Bayes",
    "confidence_threshold": 70,
    # Analysis Settings
    "enable_threat_intelligence": True,
    "enable_url_analysis": True,
    "enable_keyword_analysis": True,
    "enable_urgency_phishing_analysis": True,
    # Display Settings
    "show_confidence_score": True,
    "show_probability_breakdown": True,
    "show_threat_score": True,
    "show_recommendations": True,
    # History Settings
    "save_history": True,
}


def get_user_settings(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Retrieves user settings from SQLite database, falling back to safe defaults
    and populating any missing keys.
    """
    settings = dict(DEFAULT_USER_SETTINGS)
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT settings_json FROM user_settings WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()

    if row and row["settings_json"]:
        try:
            stored = json.loads(row["settings_json"])
            if isinstance(stored, dict):
                settings.update(stored)
        except Exception:
            pass

    return settings


def save_user_settings(user_id: int, settings: Dict[str, Any], db_path: Optional[Path] = None) -> bool:
    """
    Persists user settings into SQLite as a JSON blob.
    """
    conn = get_connection(db_path)
    clean_settings = dict(DEFAULT_USER_SETTINGS)
    clean_settings.update(settings)
    payload = json.dumps(clean_settings)

    try:
        with conn:
            conn.execute("""
                INSERT INTO user_settings (user_id, settings_json, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id) DO UPDATE SET
                    settings_json = excluded.settings_json,
                    updated_at = CURRENT_TIMESTAMP
            """, (user_id, payload))
        return True
    except Exception:
        return False
    finally:
        conn.close()


def reset_user_settings(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Restores the safe default settings for the user in the database.
    """
    default_settings = dict(DEFAULT_USER_SETTINGS)
    save_user_settings(user_id, default_settings, db_path)
    return default_settings


