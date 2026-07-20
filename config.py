import os
import base64
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    """Application configuration settings for production and local development."""
    
    BASE_DIR = BASE_DIR
    SECRET_KEY = os.getenv("SECRET_KEY", "cyber_sqli_detection_sec_key_2026_x98z")
    
    # 32-byte key for AES-256 encryption (Base64 encoded or default fallback)
    _default_aes_key = base64.b64encode(b"SQLi_DataLeak_Prevention_Key_32!").decode("utf-8")
    AES_SECRET_KEY = os.getenv("AES_SECRET_KEY", _default_aes_key)
    
    # Database path
    DATABASE_PATH = os.getenv("DATABASE_PATH", os.path.join(BASE_DIR, "security_system.db"))
    
    # Capability Codes for Layer-2 Authentication
    VALID_CAPABILITY_CODES = {
        "SECURE2026": "Security Analyst Tier 1",
        "ADMIN2026": "Security Administrator Tier 2",
        "CYBERGUARD2026": "SOC Defense Lead Tier 3"
    }
    
    # Session Security Config
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB limit for requests
