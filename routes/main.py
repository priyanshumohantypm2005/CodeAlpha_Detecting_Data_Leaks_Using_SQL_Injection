from flask import Blueprint, render_template, jsonify, session
from core.db import get_security_stats

main_bp = Blueprint("main", __name__)

@main_bp.route("/")
def index():
    """Renders main landing page with hero animation and dynamic stats."""
    stats = get_security_stats()
    user_logged_in = "user_id" in session
    return render_template("index.html", stats=stats, user_logged_in=user_logged_in)

@main_bp.route("/about")
def about():
    """Renders system architecture details and security layers information."""
    return render_template("about.html")

@main_bp.route("/health")
def health_check():
    """Cloud deployment health check endpoint for Render, AWS, Azure, Railway."""
    return jsonify({
        "status": "HEALTHY",
        "system": "SQL Injection & Data Leakage Prevention Engine",
        "version": "1.0.0",
        "encryption": "AES-256-CBC Active",
        "authentication_layer": "Bcrypt + Capability Code Active"
    }), 200
