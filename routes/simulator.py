from flask import Blueprint, render_template, request, jsonify, session
from core.sqli_detector import inspect_input
from core.db import log_security_event, get_db_connection

simulator_bp = Blueprint("simulator", __name__)

@simulator_bp.route("/simulator")
def view_simulator():
    """Renders interactive SQL Injection Attack Simulator terminal interface."""
    return render_template("simulator.html")

@simulator_bp.route("/api/simulator/test", methods=["POST"])
def test_query_simulator():
    """
    Evaluates incoming SQL query payload against threat detection signatures.
    If malicious: blocks execution, generates security log entry, returns alert report.
    If safe: executes simulated query safely with parameterized prepared statement.
    """
    data = request.get_json() or {}
    raw_query = data.get("query", "").strip()
    client_ip = request.remote_addr or "127.0.0.1"
    user_agent = request.headers.get("User-Agent", "Unknown Browser Simulator")
    
    if not raw_query:
        return jsonify({
            "status": "REJECTED",
            "is_malicious": False,
            "message": "Please enter a non-empty SQL query string to evaluate."
        }), 400

    # Execute Signature Inspection
    detection = inspect_input(raw_query)
    
    if detection["is_malicious"]:
        # Log incident to security_logs table
        log_id = log_security_event(
            attack_type=detection["attack_type"],
            ip_address=client_ip,
            browser=user_agent,
            attempted_input=raw_query,
            status="BLOCKED",
            severity=detection["severity"]
        )
        
        return jsonify({
            "status": "BLOCKED",
            "is_malicious": True,
            "attack_type": detection["attack_type"],
            "matched_pattern": detection["matched_pattern"],
            "severity": detection["severity"],
            "reason": detection["reason"],
            "log_id": log_id,
            "message": f"ATTACK BLOCKED: Detected {detection['attack_type']} payload."
        }), 200

    # Safe Query Execution Simulation (Using Parameterized Query Protection)
    conn = get_db_connection()
    c = conn.cursor()
    simulated_result = []
    
    try:
        # For demonstration, allow safe SELECT queries on users table schema
        if raw_query.lower().startswith("select"):
            c.execute("SELECT id, username, capability_tier, created_at FROM users LIMIT 5")
            rows = c.fetchall()
            simulated_result = [dict(r) for r in rows]
        else:
            simulated_result = [{"message": "Simulated parameterized execution successful.", "affected_rows": 1}]
            
        conn.close()
        return jsonify({
            "status": "PERMITTED",
            "is_malicious": False,
            "attack_type": "Clean",
            "severity": "SAFE",
            "reason": "Query passed all SQLi pattern checks and executed via parameterized prepared statements.",
            "results": simulated_result,
            "message": "QUERY ALLOWED: Parameterized execution executed safely."
        }), 200
    except Exception as e:
        conn.close()
        return jsonify({
            "status": "ERROR",
            "is_malicious": False,
            "severity": "LOW",
            "reason": f"Execution error: {str(e)}",
            "message": "Database error encountered during query processing."
        }), 400
