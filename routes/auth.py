from flask import Blueprint, render_template, request, redirect, url_for, flash, session, request
from core.security import (
    hash_password, verify_password, validate_capability_code, 
    validate_email, validate_password_strength, sanitize_input
)
from core.crypto import encrypt_data, decrypt_data, hash_sha256
from core.sqli_detector import inspect_input
from core.db import (
    create_user, find_user_by_username_or_email_hash, 
    log_security_event, log_login_attempt
)

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Handles secure user registration with double-layer validation and AES-256 encryption."""
    if request.method == "GET":
        return render_template("register.html")
    
    username = sanitize_input(request.form.get("username", ""))
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    capability_code = request.form.get("capability_code", "").strip().upper()
    client_ip = request.remote_addr or "127.0.0.1"
    user_agent = request.headers.get("User-Agent", "Unknown Browser")
    
    # Check SQL Injection in registration fields
    for field_name, val in [("Username", username), ("Email", email), ("Capability Code", capability_code)]:
        sqli_result = inspect_input(val)
        if sqli_result["is_malicious"]:
            log_security_event(
                attack_type=sqli_result["attack_type"],
                ip_address=client_ip,
                browser=user_agent,
                attempted_input=f"{field_name}: {val}",
                status="BLOCKED",
                severity=sqli_result["severity"]
            )
            flash(f"Security Alert: Malicious input pattern detected in {field_name}. Request blocked.", "danger")
            return render_template("register.html", username=username, email=email), 400

    # Validation Checks
    if not username or not email or not password or not capability_code:
        flash("All fields are required.", "warning")
        return render_template("register.html", username=username, email=email), 400
        
    if not validate_email(email):
        flash("Please enter a valid email address.", "warning")
        return render_template("register.html", username=username, email=email), 400
        
    is_strong, msg = validate_password_strength(password)
    if not is_strong:
        flash(msg, "warning")
        return render_template("register.html", username=username, email=email), 400

    # Layer 2: Capability Code Check
    cap_valid, cap_tier = validate_capability_code(capability_code)
    if not cap_valid:
        log_security_event(
            attack_type="Invalid Capability Code Attempt",
            ip_address=client_ip,
            browser=user_agent,
            attempted_input=capability_code,
            status="BLOCKED",
            severity="MEDIUM"
        )
        flash("Invalid Capability Code. Access key rejected.", "danger")
        return render_template("register.html", username=username, email=email), 400

    # Check Duplicate Account
    email_hash_val = hash_sha256(email)
    existing_user = find_user_by_username_or_email_hash(username, email_hash_val)
    if existing_user:
        flash("Username or Email is already registered in the system.", "danger")
        return render_template("register.html", username=username, email=email), 400

    # Cryptographic Operations
    pwd_hash = hash_password(password)
    email_encrypted = encrypt_data(email)
    capability_encrypted = encrypt_data(capability_code)

    try:
        user_id = create_user(
            username=username,
            email_encrypted=email_encrypted,
            email_hash=email_hash_val,
            password_hash=pwd_hash,
            capability_code_encrypted=capability_encrypted,
            capability_tier=cap_tier
        )
        flash("Registration successful! Double-layer account initialized. Please login.", "success")
        return redirect(url_for("auth.login"))
    except Exception as e:
        flash(f"Registration error: {str(e)}", "danger")
        return render_template("register.html"), 500


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Handles secure dual-layer login verification (Password + Capability Code)."""
    if request.method == "GET":
        return render_template("login.html")

    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "")
    capability_code = request.form.get("capability_code", "").strip().upper()
    client_ip = request.remote_addr or "127.0.0.1"
    user_agent = request.headers.get("User-Agent", "Unknown Browser")

    # SQL Injection Inspection
    for field_name, val in [("Identifier", identifier), ("Capability Code", capability_code)]:
        sqli_result = inspect_input(val)
        if sqli_result["is_malicious"]:
            log_security_event(
                attack_type=sqli_result["attack_type"],
                ip_address=client_ip,
                browser=user_agent,
                attempted_input=f"{field_name}: {val}",
                status="BLOCKED",
                severity=sqli_result["severity"]
            )
            log_login_attempt(identifier, client_ip, "SQLI_BLOCKED")
            flash("Security Alert: Malicious SQL payload detected during login. Incident logged.", "danger")
            return render_template("login.html", identifier=identifier), 400

    if not identifier or not password or not capability_code:
        flash("Username/Email, Password, and Capability Code are required.", "warning")
        return render_template("login.html", identifier=identifier), 400

    # Lookup user by Username or SHA-256 Email Hash
    email_hash_val = hash_sha256(identifier)
    user = find_user_by_username_or_email_hash(identifier, email_hash_val)

    if not user:
        log_login_attempt(identifier, client_ip, "FAILED_INVALID_CREDENTIALS")
        flash("Invalid credentials or capability code.", "danger")
        return render_template("login.html", identifier=identifier), 401

    # Layer 1: Bcrypt Password Verification
    if not verify_password(password, user["password_hash"]):
        log_login_attempt(identifier, client_ip, "FAILED_INVALID_CREDENTIALS")
        flash("Invalid credentials or capability code.", "danger")
        return render_template("login.html", identifier=identifier), 401

    # Layer 2: Capability Code Authorization
    cap_valid, cap_tier = validate_capability_code(capability_code)
    decrypted_user_cap = decrypt_data(user["capability_code_encrypted"])
    
    if not cap_valid or decrypted_user_cap != capability_code:
        log_security_event(
            attack_type="Layer-2 Capability Code Mismatch",
            ip_address=client_ip,
            browser=user_agent,
            attempted_input=f"Attempted: {capability_code}",
            status="BLOCKED",
            severity="HIGH"
        )
        log_login_attempt(identifier, client_ip, "FAILED_INVALID_CAPABILITY_CODE")
        flash("Capability Code authentication failed for this account tier.", "danger")
        return render_template("login.html", identifier=identifier), 401

    # Successful Double-Layer Authentication
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["capability_tier"] = user["capability_tier"]
    session["decrypted_email"] = decrypt_data(user["email"])

    log_login_attempt(identifier, client_ip, "SUCCESS")
    flash(f"Welcome back, {user['username']}! Double-layer authentication passed.", "success")
    return redirect(url_for("dashboard.view_dashboard"))


@auth_bp.route("/logout")
def logout():
    """Securely terminates user session."""
    session.clear()
    flash("Session securely terminated. You have logged out.", "info")
    return redirect(url_for("auth.login"))
