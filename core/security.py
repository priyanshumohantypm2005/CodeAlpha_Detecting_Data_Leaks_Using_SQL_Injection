import re
import html
import bcrypt
from typing import Tuple, Optional
from config import Config

def hash_password(password: str) -> str:
    """Hashes a plaintext password using bcrypt with a random salt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verifies a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), password_hash.encode('utf-8'))
    except Exception:
        return False

def validate_capability_code(code: str) -> Tuple[bool, Optional[str]]:
    """
    Validates Layer-2 Capability Code against system whitelist.
    Returns (is_valid, tier_description).
    """
    clean_code = code.strip().upper()
    if clean_code in Config.VALID_CAPABILITY_CODES:
        return True, Config.VALID_CAPABILITY_CODES[clean_code]
    return False, None

def validate_email(email: str) -> bool:
    """Validates email format using standard RFC-5322 regex pattern."""
    pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    return bool(re.match(pattern, email.strip()))

def validate_password_strength(password: str) -> Tuple[bool, str]:
    """
    Validates password strength rules:
    - Min 8 characters
    - At least 1 uppercase letter
    - At least 1 lowercase letter
    - At least 1 digit
    - At least 1 special character (@$!%*?&#)
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one numeric digit."
    if not re.search(r"[@$!%*?&#^()_\-+=]", password):
        return False, "Password must contain at least one special character (@$!%*?&#)."
    return True, "Strong Password"

def sanitize_input(text: str) -> str:
    """Escapes HTML entities to prevent Cross-Site Scripting (XSS)."""
    if not text:
        return ""
    return html.escape(text.strip())
