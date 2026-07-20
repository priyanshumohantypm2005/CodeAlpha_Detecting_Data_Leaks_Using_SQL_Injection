import sqlite3
import os
from typing import List, Dict, Any, Optional, Tuple
from config import Config

def get_db_connection() -> sqlite3.Connection:
    """Returns a row-factory enabled SQLite connection object."""
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    """Initializes SQLite database using schema.sql script."""
    schema_path = os.path.join(Config.BASE_DIR, "schema.sql")
    if os.path.exists(schema_path):
        with open(schema_path, "r", encoding="utf-8") as f:
            schema_script = f.read()
        conn = get_db_connection()
        conn.executescript(schema_script)
        conn.commit()
        conn.close()

def execute_query(
    sql: str, 
    params: Tuple[Any, ...] = (), 
    fetchone: bool = False, 
    commit: bool = False
) -> Any:
    """
    Executes a secure parameterized SQL query using prepared statement placeholders (?).
    Guarantees complete protection against SQL Injection at the database level.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(sql, params)
        if commit:
            conn.commit()
            last_id = cursor.lastrowid
            conn.close()
            return last_id
        
        result = cursor.fetchone() if fetchone else cursor.fetchall()
        conn.close()
        return result
    except Exception as err:
        conn.close()
        raise err

def log_security_event(
    attack_type: str,
    ip_address: str,
    browser: str,
    attempted_input: str,
    status: str,
    severity: str
) -> int:
    """Logs a detected SQL Injection attempt or security violation."""
    sql = """
        INSERT INTO security_logs (attack_type, ip_address, browser, attempted_input, status, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """
    return execute_query(
        sql, 
        (attack_type, ip_address, browser, attempted_input, status, severity), 
        commit=True
    )

def log_login_attempt(username_or_email: str, ip_address: str, status: str) -> int:
    """Records authentication outcome for audit logging."""
    sql = """
        INSERT INTO login_history (username_or_email, ip_address, status)
        VALUES (?, ?, ?)
    """
    return execute_query(sql, (username_or_email, ip_address, status), commit=True)

def create_user(
    username: str,
    email_encrypted: str,
    email_hash: str,
    password_hash: str,
    capability_code_encrypted: str,
    capability_tier: str
) -> int:
    """Registers a new user with AES-256 encrypted fields and bcrypt password hash."""
    sql = """
        INSERT INTO users (username, email, email_hash, password_hash, capability_code_encrypted, capability_tier)
        VALUES (?, ?, ?, ?, ?, ?)
    """
    return execute_query(
        sql,
        (username, email_encrypted, email_hash, password_hash, capability_code_encrypted, capability_tier),
        commit=True
    )

def find_user_by_username_or_email_hash(username: str, email_hash: str) -> Optional[sqlite3.Row]:
    """Finds user by exact username OR exact SHA-256 email hash."""
    sql = "SELECT * FROM users WHERE username = ? OR email_hash = ? LIMIT 1"
    return execute_query(sql, (username, email_hash), fetchone=True)

def get_security_stats() -> Dict[str, Any]:
    """Calculates security metrics for dashboard counters and graphs."""
    conn = get_db_connection()
    c = conn.cursor()
    
    c.execute("SELECT COUNT(*) FROM users")
    total_users = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM security_logs WHERE status = 'BLOCKED'")
    total_blocked = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM security_logs WHERE DATE(timestamp) = DATE('now')")
    today_attacks = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM users WHERE capability_tier IS NOT NULL")
    cap_users = c.fetchone()[0]
    
    # Recent logins
    c.execute("SELECT username_or_email, status, timestamp FROM login_history ORDER BY timestamp DESC LIMIT 5")
    recent_logins = [dict(row) for row in c.fetchall()]
    
    # Attack severity distribution
    c.execute("SELECT severity, COUNT(*) as count FROM security_logs GROUP BY severity")
    severity_counts = {row['severity']: row['count'] for row in c.fetchall()}
    
    # Attack type breakdown
    c.execute("SELECT attack_type, COUNT(*) as count FROM security_logs GROUP BY attack_type ORDER BY count DESC LIMIT 5")
    attack_types = [dict(row) for row in c.fetchall()]
    
    # Daily attack timeline (last 7 days)
    c.execute("""
        SELECT DATE(timestamp) as attack_date, COUNT(*) as count 
        FROM security_logs 
        GROUP BY DATE(timestamp) 
        ORDER BY attack_date DESC LIMIT 7
    """)
    timeline_rows = [dict(row) for row in c.fetchall()]
    
    conn.close()
    
    return {
        "total_users": total_users,
        "total_blocked_attacks": total_blocked,
        "today_attacks": today_attacks,
        "capability_users": cap_users,
        "recent_logins": recent_logins,
        "severity_counts": severity_counts,
        "attack_types": attack_types,
        "attack_timeline": list(reversed(timeline_rows))
    }

def get_security_logs(
    search: str = "", 
    severity: str = "ALL", 
    limit: int = 15, 
    offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    """Retrieves paginated security logs with optional search & severity filtering."""
    conn = get_db_connection()
    c = conn.cursor()
    
    where_clauses = []
    params: List[Any] = []
    
    if search:
        where_clauses.append("(attack_type LIKE ? OR ip_address LIKE ? OR attempted_input LIKE ?)")
        search_param = f"%{search}%"
        params.extend([search_param, search_param, search_param])
        
    if severity and severity != "ALL":
        where_clauses.append("severity = ?")
        params.append(severity)
        
    where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    
    # Count query
    count_sql = f"SELECT COUNT(*) FROM security_logs{where_sql}"
    c.execute(count_sql, tuple(params))
    total_count = c.fetchone()[0]
    
    # Data query
    data_sql = f"SELECT * FROM security_logs{where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    data_params = params + [limit, offset]
    c.execute(data_sql, tuple(data_params))
    rows = [dict(row) for row in c.fetchall()]
    
    conn.close()
    return rows, total_count
