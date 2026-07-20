from flask import Flask, request, jsonify, render_template, session
from config import Config
from core.db import init_db, log_security_event
from core.sqli_detector import inspect_request_payload
from routes.main import main_bp
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.simulator import simulator_bp

def create_app() -> Flask:
    """Flask application factory."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Initialize Database Schema
    with app.app_context():
        init_db()

    # Register Blueprints
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(simulator_bp)

    @app.before_request
    def global_security_firewall():
        """
        Web Application Firewall (WAF) Middleware:
        Intercepts all incoming HTTP requests (GET/POST/JSON) and scans parameters 
        for SQL Injection payloads before route handlers execute.
        Excludes simulator endpoint which handles its own payload analysis.
        """
        if request.endpoint and "simulator.test_query_simulator" in request.endpoint:
            return None

        payload = {}
        if request.args:
            payload.update(request.args.to_dict())
        if request.form:
            payload.update(request.form.to_dict())

        is_blocked, detection = inspect_request_payload(payload)
        if is_blocked:
            client_ip = request.remote_addr or "127.0.0.1"
            user_agent = request.headers.get("User-Agent", "Unknown Browser")
            
            # Log threat incident
            log_security_event(
                attack_type=detection["attack_type"],
                ip_address=client_ip,
                browser=user_agent,
                attempted_input=detection.get("attempted_input", "Unknown Input"),
                status="BLOCKED",
                severity=detection["severity"]
            )

            # API response if JSON request, otherwise standard security block template
            if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({
                    "status": "BLOCKED",
                    "attack_type": detection["attack_type"],
                    "reason": detection["reason"],
                    "message": "Security Violation: SQL Injection attack blocked by WAF firewall."
                }), 403

            return render_template(
                "404.html",
                error_title="403 - Malicious Request Blocked",
                error_message=f"Threat Intercepted: {detection['attack_type']}. Your IP and payload have been logged for security review.",
                attack_type=detection["attack_type"]
            ), 403

    @app.errorhandler(404)
    def page_not_found(e):
        return render_template("404.html", error_title="404 - Resource Not Found", error_message="The requested endpoint or resource does not exist."), 404

    @app.errorhandler(500)
    def internal_server_error(e):
        return render_template("404.html", error_title="500 - Internal Security Exception", error_message="An internal error occurred while processing the request."), 500

    return app

if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5000, debug=True)
