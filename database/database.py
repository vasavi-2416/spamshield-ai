import sqlite3
import json
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime, timedelta

from config.settings import DB_PATH, DEFAULT_USER_SETTINGS, DEFAULT_USER

def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target_path = Path(db_path) if db_path else DB_PATH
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
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")

        # Prediction History Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS prediction_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                sender TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                message TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                risk_score REAL DEFAULT 0.0,
                threat_level TEXT DEFAULT 'LOW',
                model_used TEXT NOT NULL,
                source TEXT DEFAULT 'Manual Analysis',
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_history_user_id ON prediction_history(user_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_history_timestamp ON prediction_history(timestamp);")

        # Threat Analysis Table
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
                source TEXT DEFAULT 'Manual Analysis',
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_threat_user_id ON threat_analysis(user_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_threat_timestamp ON threat_analysis(timestamp);")

        # User Settings Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_settings (
                user_id INTEGER PRIMARY KEY,
                settings_json TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)

        # Gmail Scans Table (Dedicated storage for real scanned Gmail messages)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS gmail_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT NOT NULL,
                thread_id TEXT DEFAULT '',
                account_email TEXT NOT NULL,
                sender TEXT DEFAULT '',
                recipient TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                body_text TEXT DEFAULT '',
                snippet TEXT DEFAULT '',
                received_at TIMESTAMP,
                labels TEXT DEFAULT '[]',
                is_read INTEGER DEFAULT 1,
                has_attachments INTEGER DEFAULT 0,
                ml_prediction TEXT NOT NULL,
                ml_confidence REAL NOT NULL,
                model_used TEXT NOT NULL,
                risk_score REAL DEFAULT 0.0,
                threat_level TEXT DEFAULT 'LOW',
                threat_type TEXT DEFAULT 'None',
                suspicious_keywords TEXT DEFAULT '[]',
                suspicious_urls TEXT DEFAULT '[]',
                urgency_indicators TEXT DEFAULT '[]',
                phishing_indicators TEXT DEFAULT '[]',
                sender_analysis TEXT DEFAULT '',
                recommendations TEXT DEFAULT '[]',
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                scan_status TEXT DEFAULT 'analyzed',
                UNIQUE(account_email, message_id)
            );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_msg_id ON gmail_scans(message_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_account ON gmail_scans(account_email);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_account_msg ON gmail_scans(account_email, message_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_received ON gmail_scans(received_at);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_prediction ON gmail_scans(ml_prediction);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_threat ON gmail_scans(threat_level);")

        # Migrate legacy gmail_scans table if it used single-column UNIQUE(message_id)
        try:
            cursor = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='gmail_scans'")
            row = cursor.fetchone()
            if row and "message_id TEXT UNIQUE" in row[0]:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS gmail_scans_v2 (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        message_id TEXT NOT NULL,
                        thread_id TEXT DEFAULT '',
                        account_email TEXT NOT NULL,
                        sender TEXT DEFAULT '',
                        recipient TEXT DEFAULT '',
                        subject TEXT DEFAULT '',
                        body_text TEXT DEFAULT '',
                        snippet TEXT DEFAULT '',
                        received_at TIMESTAMP,
                        labels TEXT DEFAULT '[]',
                        is_read INTEGER DEFAULT 1,
                        has_attachments INTEGER DEFAULT 0,
                        ml_prediction TEXT NOT NULL,
                        ml_confidence REAL NOT NULL,
                        model_used TEXT NOT NULL,
                        risk_score REAL DEFAULT 0.0,
                        threat_level TEXT DEFAULT 'LOW',
                        threat_type TEXT DEFAULT 'None',
                        suspicious_keywords TEXT DEFAULT '[]',
                        suspicious_urls TEXT DEFAULT '[]',
                        urgency_indicators TEXT DEFAULT '[]',
                        phishing_indicators TEXT DEFAULT '[]',
                        sender_analysis TEXT DEFAULT '',
                        recommendations TEXT DEFAULT '[]',
                        scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        scan_status TEXT DEFAULT 'analyzed',
                        UNIQUE(account_email, message_id)
                    );
                """)
                conn.execute("INSERT OR IGNORE INTO gmail_scans_v2 SELECT * FROM gmail_scans")
                conn.execute("DROP TABLE gmail_scans")
                conn.execute("ALTER TABLE gmail_scans_v2 RENAME TO gmail_scans")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_scans_account_msg ON gmail_scans(account_email, message_id);")
        except Exception:
            pass

        # Gmail Sync State Table (Stores synchronization state for incremental and background sync)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS gmail_sync_state (
                account_email TEXT PRIMARY KEY,
                history_id TEXT DEFAULT '',
                last_sync_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                watch_expiration TIMESTAMP,
                last_scan_status TEXT DEFAULT 'idle'
            );
        """)

        # OAuth Transactions Table
        # Stores temporary server-side OAuth state for CSRF protection.
        # The 'state' value is generated before redirecting to Google and
        # looked up when Google redirects back.  Each row expires after
        # OAUTH_TRANSACTION_TTL_SECONDS seconds and is deleted on first use,
        # so it cannot be replayed or shared between concurrent users.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS oauth_transactions (
                state        TEXT PRIMARY KEY,
                redirect_uri TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                expires_at   TEXT NOT NULL
            );
        """)

        # Backward compatibility / Migrations: Ensure all columns exist in prediction_history
        try:
            cursor = conn.execute("PRAGMA table_info(prediction_history)")
            cols = [row["name"] for row in cursor.fetchall()]
            if "sender" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN sender TEXT DEFAULT ''")
            if "subject" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN subject TEXT DEFAULT ''")
            if "risk_score" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN risk_score REAL DEFAULT 0.0")
            if "threat_level" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN threat_level TEXT DEFAULT 'LOW'")
            if "source" not in cols:
                conn.execute("ALTER TABLE prediction_history ADD COLUMN source TEXT DEFAULT 'Manual Analysis'")
        except Exception:
            pass

        try:
            cursor = conn.execute("PRAGMA table_info(threat_analysis)")
            cols = [row["name"] for row in cursor.fetchall()]
            if "source" not in cols:
                conn.execute("ALTER TABLE threat_analysis ADD COLUMN source TEXT DEFAULT 'Manual Analysis'")
        except Exception:
            pass

        # Seed default user if not exists
        cursor = conn.execute("SELECT id FROM users WHERE id = ?", (DEFAULT_USER["id"],))
        user_row = cursor.fetchone()
        if not user_row:
            conn.execute("""
                INSERT OR IGNORE INTO users (id, full_name, email, password_hash, salt)
                VALUES (?, ?, ?, 'default_hash', 'default_salt')
            """, (DEFAULT_USER["id"], DEFAULT_USER["full_name"], DEFAULT_USER["email"]))
    conn.close()


# ---------------------------------------------------------------------------
# OAuth Transaction Store  (server-side, survives browser redirects)
# ---------------------------------------------------------------------------

OAUTH_TRANSACTION_TTL_SECONDS = 600  # 10 minutes


def create_oauth_transaction(
    state: str,
    redirect_uri: str,
    db_path: Optional[Path] = None,
) -> None:
    """
    Persists an OAuth state token server-side before redirecting to Google.
    Each row is automatically cleaned up on first use or after TTL expiry.
    Concurrent users each get their own unique state row — no cross-user leakage.
    """
    now     = datetime.utcnow()
    expires = now + timedelta(seconds=OAUTH_TRANSACTION_TTL_SECONDS)
    conn = get_connection(db_path)
    with conn:
        # Purge any expired transactions opportunistically
        conn.execute(
            "DELETE FROM oauth_transactions WHERE expires_at < ?",
            (now.isoformat(),),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO oauth_transactions
                (state, redirect_uri, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (state, redirect_uri, now.isoformat(), expires.isoformat()),
        )
    conn.close()


def consume_oauth_transaction(
    state: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """
    Retrieves and DELETES an OAuth transaction by state.
    Returns None when the state is unknown or has expired.
    Deleting on first retrieval prevents replay attacks and ensures
    each authorization code can only be exchanged once.
    """
    now  = datetime.utcnow()
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT state, redirect_uri, created_at, expires_at
            FROM   oauth_transactions
            WHERE  state = ? AND expires_at > ?
            """,
            (state, now.isoformat()),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        data = dict(row)
        with conn:
            conn.execute("DELETE FROM oauth_transactions WHERE state = ?", (state,))
        return data
    finally:
        conn.close()


def cleanup_expired_oauth_transactions(db_path: Optional[Path] = None) -> int:
    """Housekeeping: removes all expired OAuth transactions. Returns count deleted."""
    now  = datetime.utcnow()
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute(
            "DELETE FROM oauth_transactions WHERE expires_at < ?",
            (now.isoformat(),),
        )
        deleted = cursor.rowcount
    conn.close()
    return deleted


def get_user_by_id(user_id: int, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, email, created_at FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_user_by_email(email: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, email, created_at FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def save_prediction(
    user_id: int,
    message: str,
    prediction: str,
    confidence: float,
    model_used: str,
    sender: str = "",
    subject: str = "",
    risk_score: float = 0.0,
    threat_level: str = "LOW",
    source: str = "Manual Analysis",
    db_path: Optional[Path] = None
) -> int:
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("""
            INSERT INTO prediction_history (
                user_id, sender, subject, message, prediction, confidence,
                risk_score, threat_level, model_used, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id, sender or "", subject or "", message, prediction,
            float(confidence), float(risk_score), threat_level, model_used, source
        ))
        record_id = cursor.lastrowid
    conn.close()
    return record_id

def get_user_prediction_history(
    user_id: int,
    search: Optional[str] = None,
    filter_result: Optional[str] = None,
    date_range: Optional[str] = None,
    source_filter: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    query = "SELECT * FROM prediction_history WHERE user_id = ?"
    params: List[Any] = [user_id]

    if filter_result and filter_result.lower() != "all":
        query += " AND (LOWER(prediction) LIKE ? OR LOWER(threat_level) LIKE ?)"
        params.extend([f"%{filter_result.lower()}%", f"%{filter_result.lower()}%"])

    if source_filter and source_filter.lower() != "all":
        query += " AND LOWER(source) = ?"
        params.append(source_filter.lower())

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query += " AND (LOWER(message) LIKE ? OR LOWER(sender) LIKE ? OR LOWER(subject) LIKE ?)"
        params.extend([term, term, term])

    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        query += " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        query += " AND timestamp >= ?"
        params.append(cutoff)

    query += " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def count_user_prediction_history(
    user_id: int,
    search: Optional[str] = None,
    filter_result: Optional[str] = None,
    date_range: Optional[str] = None,
    source_filter: Optional[str] = None,
    db_path: Optional[Path] = None
) -> int:
    conn = get_connection(db_path)
    query = "SELECT COUNT(*) FROM prediction_history WHERE user_id = ?"
    params: List[Any] = [user_id]

    if filter_result and filter_result.lower() != "all":
        query += " AND (LOWER(prediction) LIKE ? OR LOWER(threat_level) LIKE ?)"
        params.extend([f"%{filter_result.lower()}%", f"%{filter_result.lower()}%"])

    if source_filter and source_filter.lower() != "all":
        query += " AND LOWER(source) = ?"
        params.append(source_filter.lower())

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query += " AND (LOWER(message) LIKE ? OR LOWER(sender) LIKE ? OR LOWER(subject) LIKE ?)"
        params.extend([term, term, term])

    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        query += " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        query += " AND timestamp >= ?"
        params.append(cutoff)

    cursor = conn.cursor()
    cursor.execute(query, params)
    total = cursor.fetchone()[0]
    conn.close()
    return total

def delete_prediction(user_id: int, record_id: int, db_path: Optional[Path] = None) -> bool:
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("DELETE FROM prediction_history WHERE id = ? AND user_id = ?", (record_id, user_id))
        deleted = cursor.rowcount > 0
    conn.close()
    return deleted

def clear_user_prediction_history(user_id: int, db_path: Optional[Path] = None) -> int:
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("DELETE FROM prediction_history WHERE user_id = ?", (user_id,))
        count = cursor.rowcount
    conn.close()
    return count

def get_user_history_summary(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN LOWER(prediction) LIKE '%spam%' AND LOWER(prediction) NOT LIKE '%not%' THEN 1 ELSE 0 END) AS spam_count,
            SUM(CASE WHEN LOWER(prediction) LIKE '%safe%' OR LOWER(prediction) LIKE '%ham%' OR LOWER(prediction) LIKE '%not spam%' THEN 1 ELSE 0 END) AS safe_count,
            SUM(CASE WHEN LOWER(threat_level) = 'medium' OR LOWER(threat_level) = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
            SUM(CASE WHEN LOWER(threat_level) = 'high' OR LOWER(threat_level) = 'critical' THEN 1 ELSE 0 END) AS high_risk_count,
            AVG(confidence) AS avg_confidence,
            AVG(risk_score) AS avg_risk_score
        FROM prediction_history
        WHERE user_id = ?
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()

    total = row["total"] or 0
    spam_cnt = row["spam_count"] or 0
    safe_cnt = row["safe_count"] or 0
    susp_cnt = row["suspicious_count"] or 0
    high_risk_cnt = row["high_risk_count"] or 0
    avg_conf = round(float(row["avg_confidence"] or 0.0), 1)
    avg_risk = round(float(row["avg_risk_score"] or 0.0), 1)

    return {
        "total": total,
        "spam_count": spam_cnt,
        "safe_count": safe_cnt,
        "suspicious_count": susp_cnt,
        "high_risk_count": high_risk_cnt,
        "phish_count": high_risk_cnt,
        "avg_confidence": avg_conf,
        "avg_risk_score": avg_risk,
        "spam_rate": round((spam_cnt / total * 100), 1) if total > 0 else 0.0,
        "safe_rate": round((safe_cnt / total * 100), 1) if total > 0 else 0.0,
        "threat_rate": round((high_risk_cnt / total * 100), 1) if total > 0 else 0.0
    }

def save_threat_analysis(
    user_id: int,
    message_preview: str,
    risk_score: float,
    threat_level: str,
    indicator_count: int,
    link_count: int,
    ml_prediction: Optional[str] = None,
    source: str = "Manual Analysis",
    db_path: Optional[Path] = None
) -> int:
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("""
            INSERT INTO threat_analysis (
                user_id, message_preview, risk_score, threat_level,
                indicator_count, link_count, ml_prediction, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id, message_preview[:300], float(risk_score), threat_level,
            indicator_count, link_count, ml_prediction, source
        ))
        record_id = cursor.lastrowid
    conn.close()
    return record_id

def get_threat_history_summary(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN threat_level = 'LOW' THEN 1 ELSE 0 END) AS low_count,
            SUM(CASE WHEN threat_level = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_count,
            SUM(CASE WHEN threat_level = 'HIGH' THEN 1 ELSE 0 END) AS high_count,
            SUM(CASE WHEN threat_level = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
            AVG(risk_score) AS avg_risk,
            SUM(indicator_count) AS total_indicators,
            SUM(link_count) AS total_links
        FROM threat_analysis
        WHERE user_id = ?
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()

    total = row["total"] or 0
    return {
        "total": total,
        "low_count": row["low_count"] or 0,
        "medium_count": row["medium_count"] or 0,
        "high_count": row["high_count"] or 0,
        "critical_count": row["critical_count"] or 0,
        "avg_risk": round(float(row["avg_risk"] or 0.0), 1),
        "total_indicators": row["total_indicators"] or 0,
        "total_links": row["total_links"] or 0
    }

def get_analytics_summary(user_id: int, date_range: str = "All Time", db_path: Optional[Path] = None) -> Dict[str, Any]:
    conn = get_connection(db_path)
    cursor = conn.cursor()

    time_filter = ""
    params: List[Any] = [user_id]
    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN LOWER(prediction) LIKE '%spam%' AND LOWER(prediction) NOT LIKE '%not%' THEN 1 ELSE 0 END) AS spam_count,
            SUM(CASE WHEN LOWER(prediction) LIKE '%safe%' OR LOWER(prediction) LIKE '%ham%' OR LOWER(prediction) LIKE '%not spam%' THEN 1 ELSE 0 END) AS safe_count,
            SUM(CASE WHEN LOWER(threat_level) = 'medium' OR LOWER(threat_level) = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
            SUM(CASE WHEN LOWER(threat_level) = 'high' OR LOWER(threat_level) = 'critical' THEN 1 ELSE 0 END) AS high_risk_count,
            AVG(confidence) AS avg_confidence,
            AVG(risk_score) AS avg_risk_score
        FROM prediction_history
        WHERE user_id = ? {time_filter}
    """, params)
    row = cursor.fetchone()
    conn.close()

    total = row["total"] or 0
    spam_cnt = row["spam_count"] or 0
    safe_cnt = row["safe_count"] or 0
    susp_cnt = row["suspicious_count"] or 0
    high_risk_cnt = row["high_risk_count"] or 0
    avg_conf = round(float(row["avg_confidence"] or 0.0), 1)

    return {
        "total": total,
        "spam_count": spam_cnt,
        "safe_count": safe_cnt,
        "suspicious_count": susp_cnt,
        "high_risk_count": high_risk_cnt,
        "phish_count": high_risk_cnt,
        "other_count": 0,
        "spam_rate": round((spam_cnt / total * 100), 1) if total > 0 else 0.0,
        "safe_rate": round((safe_cnt / total * 100), 1) if total > 0 else 0.0,
        "threat_rate": round((high_risk_cnt / total * 100), 1) if total > 0 else 0.0,
        "avg_confidence": avg_conf
    }

def get_prediction_trend(user_id: int, date_range: str = "All Time", db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    time_filter = ""
    params: List[Any] = [user_id]
    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT
            DATE(timestamp) AS scan_date,
            COUNT(*) AS total_scans,
            SUM(CASE WHEN LOWER(prediction) LIKE '%spam%' AND LOWER(prediction) NOT LIKE '%not%' THEN 1 ELSE 0 END) AS spam_scans,
            SUM(CASE WHEN LOWER(prediction) LIKE '%safe%' OR LOWER(prediction) LIKE '%ham%' OR LOWER(prediction) LIKE '%not spam%' THEN 1 ELSE 0 END) AS safe_scans
        FROM prediction_history
        WHERE user_id = ? {time_filter}
        GROUP BY DATE(timestamp)
        ORDER BY scan_date ASC
    """, params)
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_confidence_breakdown(user_id: int, date_range: str = "All Time", db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    time_filter = ""
    params: List[Any] = [user_id]
    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT confidence, prediction, threat_level
        FROM prediction_history
        WHERE user_id = ? {time_filter}
    """, params)
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_model_usage(user_id: int, date_range: str = "All Time", db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    time_filter = ""
    params: List[Any] = [user_id]
    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter = " AND timestamp >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT model_used, COUNT(*) AS count
        FROM prediction_history
        WHERE user_id = ? {time_filter}
        GROUP BY model_used
        ORDER BY count DESC
    """, params)
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_user_settings(user_id: int, db_path: Optional[Path] = None) -> Dict[str, Any]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT settings_json FROM user_settings WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()

    settings = dict(DEFAULT_USER_SETTINGS)
    if row and row["settings_json"]:
        try:
            saved = json.loads(row["settings_json"])
            settings.update(saved)
        except Exception:
            pass
    return settings

def save_user_settings(user_id: int, settings: Dict[str, Any], db_path: Optional[Path] = None) -> bool:
    conn = get_connection(db_path)
    with conn:
        conn.execute("""
            INSERT INTO user_settings (user_id, settings_json, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(user_id) DO UPDATE SET
                settings_json = excluded.settings_json,
                updated_at = CURRENT_TIMESTAMP
        """, (user_id, json.dumps(settings)))
    conn.close()
    return True

def reset_user_settings(user_id: int, db_path: Optional[Path] = None) -> bool:
    return save_user_settings(user_id, DEFAULT_USER_SETTINGS, db_path)

# =============================================================================
# GMAIL SCANS & SYNCHRONIZATION DATABASE LAYER
# =============================================================================

def is_gmail_message_scanned(message_id: str, account_email: Optional[str] = None, db_path: Optional[Path] = None) -> bool:
    """Checks whether a Gmail message_id has already been processed for the specified account."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    if account_email:
        cursor.execute(
            "SELECT id FROM gmail_scans WHERE message_id = ? AND LOWER(account_email) = LOWER(?)",
            (message_id, account_email)
        )
    else:
        cursor.execute("SELECT id FROM gmail_scans WHERE message_id = ?", (message_id,))
    row = cursor.fetchone()
    conn.close()
    return bool(row)

def save_gmail_scan(data: Dict[str, Any], db_path: Optional[Path] = None) -> int:
    """
    Persists a scanned Gmail email analysis record.
    Uses INSERT OR IGNORE / ON CONFLICT to guarantee message_id uniqueness.
    """
    conn = get_connection(db_path)
    with conn:
        cursor = conn.execute("""
            INSERT OR REPLACE INTO gmail_scans (
                message_id, thread_id, account_email, sender, recipient,
                subject, body_text, snippet, received_at, labels,
                is_read, has_attachments, ml_prediction, ml_confidence,
                model_used, risk_score, threat_level, threat_type,
                suspicious_keywords, suspicious_urls, urgency_indicators,
                phishing_indicators, sender_analysis, recommendations,
                scanned_at, scan_status
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                CURRENT_TIMESTAMP, ?
            )
        """, (
            data.get("message_id"),
            data.get("thread_id", ""),
            data.get("account_email", ""),
            data.get("sender", ""),
            data.get("recipient", ""),
            data.get("subject", ""),
            data.get("body_text", ""),
            data.get("snippet", ""),
            data.get("received_at") or datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            json.dumps(data.get("labels", [])),
            1 if data.get("is_read", True) else 0,
            1 if data.get("has_attachments", False) else 0,
            data.get("ml_prediction", "SAFE"),
            float(data.get("ml_confidence", 0.0)),
            data.get("model_used", "Naive Bayes"),
            float(data.get("risk_score", 0.0)),
            data.get("threat_level", "LOW"),
            data.get("threat_type", "None"),
            json.dumps(data.get("suspicious_keywords", [])),
            json.dumps(data.get("suspicious_urls", [])),
            json.dumps(data.get("urgency_indicators", [])),
            json.dumps(data.get("phishing_indicators", [])),
            data.get("sender_analysis", ""),
            json.dumps(data.get("recommendations", [])),
            data.get("scan_status", "analyzed")
        ))
        record_id = cursor.lastrowid
    conn.close()
    return record_id

def get_gmail_scans(
    account_email: Optional[str] = None,
    filter_result: Optional[str] = None,
    threat_level: Optional[str] = None,
    search: Optional[str] = None,
    sort_by: str = "newest",
    limit: int = 50,
    offset: int = 0,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    query = "SELECT * FROM gmail_scans WHERE 1=1"
    params: List[Any] = []

    if account_email and account_email != "All":
        query += " AND LOWER(account_email) = LOWER(?)"
        params.append(account_email)

    if filter_result and filter_result.lower() != "all":
        query += " AND LOWER(ml_prediction) = LOWER(?)"
        params.append(filter_result)

    if threat_level and threat_level.lower() != "all":
        query += " AND LOWER(threat_level) = LOWER(?)"
        params.append(threat_level)

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query += " AND (LOWER(subject) LIKE ? OR LOWER(sender) LIKE ? OR LOWER(snippet) LIKE ? OR LOWER(body_text) LIKE ?)"
        params.extend([term, term, term, term])

    # Sorting
    if sort_by == "oldest":
        query += " ORDER BY received_at ASC, id ASC"
    elif sort_by == "highest_risk":
        query += " ORDER BY risk_score DESC, received_at DESC"
    elif sort_by == "highest_confidence":
        query += " ORDER BY ml_confidence DESC, received_at DESC"
    else:  # newest
        query += " ORDER BY received_at DESC, id DESC"

    query += " LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = []
    for r in cursor.fetchall():
        d = dict(r)
        # Parse JSON fields safely
        for json_field in ("labels", "suspicious_keywords", "suspicious_urls", "urgency_indicators", "phishing_indicators", "recommendations"):
            val = d.get(json_field)
            if isinstance(val, str):
                try:
                    d[json_field] = json.loads(val)
                except Exception:
                    d[json_field] = []
        rows.append(d)
    conn.close()
    return rows

def count_gmail_scans(
    account_email: Optional[str] = None,
    filter_result: Optional[str] = None,
    threat_level: Optional[str] = None,
    search: Optional[str] = None,
    db_path: Optional[Path] = None
) -> int:
    conn = get_connection(db_path)
    query = "SELECT COUNT(*) FROM gmail_scans WHERE 1=1"
    params: List[Any] = []

    if account_email and account_email != "All":
        query += " AND LOWER(account_email) = LOWER(?)"
        params.append(account_email)

    if filter_result and filter_result.lower() != "all":
        query += " AND LOWER(ml_prediction) = LOWER(?)"
        params.append(filter_result)

    if threat_level and threat_level.lower() != "all":
        query += " AND LOWER(threat_level) = LOWER(?)"
        params.append(threat_level)

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query += " AND (LOWER(subject) LIKE ? OR LOWER(sender) LIKE ? OR LOWER(snippet) LIKE ?)"
        params.extend([term, term, term])

    cursor = conn.cursor()
    cursor.execute(query, params)
    total = cursor.fetchone()[0]
    conn.close()
    return total

def get_gmail_scan_by_id(scan_id: int, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM gmail_scans WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    for json_field in ("labels", "suspicious_keywords", "suspicious_urls", "urgency_indicators", "phishing_indicators", "recommendations"):
        val = d.get(json_field)
        if isinstance(val, str):
            try:
                d[json_field] = json.loads(val)
            except Exception:
                d[json_field] = []
    return d

def get_gmail_scan_by_message_id(message_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM gmail_scans WHERE message_id = ?", (message_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    for json_field in ("labels", "suspicious_keywords", "suspicious_urls", "urgency_indicators", "phishing_indicators", "recommendations"):
        val = d.get(json_field)
        if isinstance(val, str):
            try:
                d[json_field] = json.loads(val)
            except Exception:
                d[json_field] = []
    return d

def get_gmail_dashboard_summary(account_email: Optional[str] = None, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Computes exact real dashboard statistics exclusively from gmail_scans table.
    Never mixes training dataset or manual prediction history.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()

    params: List[Any] = []
    filter_sql = ""
    if account_email:
        filter_sql = " WHERE LOWER(account_email) = LOWER(?)"
        params.append(account_email)

    today_str = datetime.utcnow().strftime("%Y-%m-%d")

    cursor.execute(f"""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN LOWER(ml_prediction) = 'safe' OR LOWER(ml_prediction) = 'not spam' THEN 1 ELSE 0 END) AS safe_count,
            SUM(CASE WHEN LOWER(ml_prediction) = 'spam' THEN 1 ELSE 0 END) AS spam_count,
            SUM(CASE WHEN LOWER(threat_level) = 'medium' OR LOWER(threat_level) = 'suspicious' THEN 1 ELSE 0 END) AS medium_count,
            SUM(CASE WHEN LOWER(threat_level) = 'high' THEN 1 ELSE 0 END) AS high_risk_count,
            SUM(CASE WHEN LOWER(threat_level) = 'critical' THEN 1 ELSE 0 END) AS critical_count,
            AVG(ml_confidence) AS avg_confidence,
            AVG(risk_score) AS avg_risk_score,
            SUM(CASE WHEN DATE(scanned_at) = '{today_str}' THEN 1 ELSE 0 END) AS emails_scanned_today,
            MAX(scanned_at) AS last_scan_time
        FROM gmail_scans
        {filter_sql}
    """, params)
    row = cursor.fetchone()

    # Query sync state for last sync
    sync_state = None
    if account_email:
        cursor.execute("SELECT * FROM gmail_sync_state WHERE LOWER(account_email) = LOWER(?)", (account_email,))
        sync_row = cursor.fetchone()
        if sync_row:
            sync_state = dict(sync_row)

    conn.close()

    total = row["total"] or 0
    safe_cnt = row["safe_count"] or 0
    spam_cnt = row["spam_count"] or 0
    med_cnt = row["medium_count"] or 0
    high_cnt = row["high_risk_count"] or 0
    crit_cnt = row["critical_count"] or 0
    avg_conf = round(float(row["avg_confidence"] or 0.0), 1)
    avg_risk = round(float(row["avg_risk_score"] or 0.0), 1)
    today_cnt = row["emails_scanned_today"] or 0
    last_scan = row["last_scan_time"]

    last_sync_str = "Never"
    if sync_state and sync_state.get("last_sync_time"):
        last_sync_str = str(sync_state["last_sync_time"])[:16]
    elif last_scan:
        last_sync_str = str(last_scan)[:16]

    return {
        "total": total,
        "safe_count": safe_cnt,
        "spam_count": spam_cnt,
        "medium_count": med_cnt,
        "high_risk_count": high_cnt,
        "critical_count": crit_cnt,
        "avg_confidence": avg_conf,
        "avg_risk_score": avg_risk,
        "emails_scanned_today": today_cnt,
        "new_emails_detected": 0,
        "last_sync_time": last_sync_str,
        "safe_rate": round((safe_cnt / total * 100), 1) if total > 0 else 0.0,
        "spam_rate": round((spam_cnt / total * 100), 1) if total > 0 else 0.0,
        "threat_rate": round(((high_cnt + crit_cnt) / total * 100), 1) if total > 0 else 0.0
    }

def get_gmail_analytics_summary(account_email: Optional[str] = None, date_range: str = "All Time", db_path: Optional[Path] = None) -> Dict[str, Any]:
    conn = get_connection(db_path)
    cursor = conn.cursor()

    time_filter = ""
    params: List[Any] = []
    if account_email:
        time_filter += " AND LOWER(account_email) = LOWER(?)"
        params.append(account_email)

    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter += " AND received_at >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter += " AND received_at >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN LOWER(ml_prediction) = 'safe' OR LOWER(ml_prediction) = 'not spam' THEN 1 ELSE 0 END) AS safe_count,
            SUM(CASE WHEN LOWER(ml_prediction) = 'spam' THEN 1 ELSE 0 END) AS spam_count,
            SUM(CASE WHEN LOWER(threat_level) = 'low' THEN 1 ELSE 0 END) AS low_count,
            SUM(CASE WHEN LOWER(threat_level) = 'medium' OR LOWER(threat_level) = 'suspicious' THEN 1 ELSE 0 END) AS medium_count,
            SUM(CASE WHEN LOWER(threat_level) = 'high' THEN 1 ELSE 0 END) AS high_count,
            SUM(CASE WHEN LOWER(threat_level) = 'critical' THEN 1 ELSE 0 END) AS critical_count,
            AVG(ml_confidence) AS avg_confidence,
            AVG(risk_score) AS avg_risk
        FROM gmail_scans
        WHERE 1=1 {time_filter}
    """, params)
    row = cursor.fetchone()
    conn.close()

    total = row["total"] or 0
    safe_cnt = row["safe_count"] or 0
    spam_cnt = row["spam_count"] or 0
    low_cnt = row["low_count"] or 0
    med_cnt = row["medium_count"] or 0
    high_cnt = row["high_count"] or 0
    crit_cnt = row["critical_count"] or 0
    avg_conf = round(float(row["avg_confidence"] or 0.0), 1)

    return {
        "total": total,
        "safe_count": safe_cnt,
        "spam_count": spam_cnt,
        "low_count": low_cnt,
        "medium_count": med_cnt,
        "high_count": high_cnt,
        "critical_count": crit_cnt,
        "spam_rate": round((spam_cnt / total * 100), 1) if total > 0 else 0.0,
        "safe_rate": round((safe_cnt / total * 100), 1) if total > 0 else 0.0,
        "threat_rate": round(((high_cnt + crit_cnt) / total * 100), 1) if total > 0 else 0.0,
        "avg_confidence": avg_conf
    }

def get_gmail_trends(account_email: Optional[str] = None, date_range: str = "All Time", db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()

    time_filter = ""
    params: List[Any] = []
    if account_email:
        time_filter += " AND LOWER(account_email) = LOWER(?)"
        params.append(account_email)

    if date_range == "Last 7 Days":
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter += " AND received_at >= ?"
        params.append(cutoff)
    elif date_range == "Last 30 Days":
        cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        time_filter += " AND received_at >= ?"
        params.append(cutoff)

    cursor.execute(f"""
        SELECT
            DATE(received_at) AS scan_date,
            COUNT(*) AS total_scans,
            SUM(CASE WHEN LOWER(ml_prediction) = 'spam' THEN 1 ELSE 0 END) AS spam_scans,
            SUM(CASE WHEN LOWER(ml_prediction) = 'safe' OR LOWER(ml_prediction) = 'not spam' THEN 1 ELSE 0 END) AS safe_scans,
            SUM(CASE WHEN LOWER(threat_level) = 'high' OR LOWER(threat_level) = 'critical' THEN 1 ELSE 0 END) AS high_risk_scans
        FROM gmail_scans
        WHERE 1=1 {time_filter}
        GROUP BY DATE(received_at)
        ORDER BY scan_date ASC
    """, params)
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows

def get_gmail_sync_state(account_email: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM gmail_sync_state WHERE LOWER(account_email) = LOWER(?)", (account_email,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def update_gmail_sync_state(
    account_email: str,
    history_id: str = "",
    last_sync_time: Optional[str] = None,
    watch_expiration: Optional[str] = None,
    status: str = "idle",
    db_path: Optional[Path] = None
) -> None:
    conn = get_connection(db_path)
    with conn:
        conn.execute("""
            INSERT INTO gmail_sync_state (account_email, history_id, last_sync_time, watch_expiration, last_scan_status)
            VALUES (?, ?, COALESCE(?, CURRENT_TIMESTAMP), ?, ?)
            ON CONFLICT(account_email) DO UPDATE SET
                history_id = CASE WHEN excluded.history_id != '' THEN excluded.history_id ELSE gmail_sync_state.history_id END,
                last_sync_time = CURRENT_TIMESTAMP,
                watch_expiration = COALESCE(excluded.watch_expiration, gmail_sync_state.watch_expiration),
                last_scan_status = excluded.last_scan_status
        """, (account_email, history_id, last_sync_time, watch_expiration, status))
    conn.close()

