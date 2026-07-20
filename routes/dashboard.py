from functools import wraps
from flask import Blueprint, render_template, jsonify, request, session, redirect, url_for
from core.db import get_security_stats, get_security_logs, get_db_connection
from core.crypto import decrypt_data

dashboard_bp = Blueprint("dashboard", __name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated_function

@dashboard_bp.route("/dashboard")
@login_required
def view_dashboard():
    """Renders main Security Operations Dashboard."""
    return render_template("dashboard.html", username=session.get("username"), tier=session.get("capability_tier"))

@dashboard_bp.route("/api/security-stats")
@login_required
def api_security_stats():
    """Returns dynamic security metrics for Chart.js and counters."""
    stats = get_security_stats()
    return jsonify(stats)

@dashboard_bp.route("/api/security-logs")
@login_required
def api_security_logs():
    """Returns paginated, searchable security incident logs."""
    search_q = request.args.get("search", "").strip()
    severity_filter = request.args.get("severity", "ALL").strip()
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 10))
    
    offset = (page - 1) * per_page
    logs, total_count = get_security_logs(
        search=search_q,
        severity=severity_filter,
        limit=per_page,
        offset=offset
    )
    
    total_pages = (total_count + per_page - 1) // per_page if total_count > 0 else 1
    
    return jsonify({
        "logs": logs,
        "total_count": total_count,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages
    })

@dashboard_bp.route("/api/vault")
@login_required
def api_vault_comparison():
    """
    Demonstrates Data Leakage Prevention:
    Shows how database records appear in raw SQLite storage (AES-256 Ciphertext) 
    versus how authorized users view decrypted data.
    """
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, username, email, capability_code_encrypted, capability_tier, created_at FROM users LIMIT 10")
    raw_users = c.fetchall()
    conn.close()
    
    vault_data = []
    for u in raw_users:
        vault_data.append({
            "id": u["id"],
            "username": u["username"],
            "raw_encrypted_email": u["email"],
            "decrypted_email": decrypt_data(u["email"]),
            "raw_encrypted_capability": u["capability_code_encrypted"],
            "decrypted_capability": decrypt_data(u["capability_code_encrypted"]),
            "capability_tier": u["capability_tier"],
            "created_at": u["created_at"]
        })
        
    return jsonify({"vault_records": vault_data})
