-- Database Schema for SQL Injection Detection & Data Leak Prevention System

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL, -- Stored as AES-256 Ciphertext
    email_hash TEXT NOT NULL,   -- SHA-256 for fast indexed lookups without decrypting all rows
    password_hash TEXT NOT NULL, -- bcrypt hashed password
    capability_code_encrypted TEXT NOT NULL, -- AES-256 Ciphertext
    capability_tier TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    browser TEXT NOT NULL,
    attempted_input TEXT NOT NULL,
    status TEXT NOT NULL,   -- 'BLOCKED', 'FLAGGED', 'ALLOWED'
    severity TEXT NOT NULL -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_token TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username_or_email TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    status TEXT NOT NULL, -- 'SUCCESS', 'FAILED_INVALID_CREDENTIALS', 'FAILED_INVALID_CAPABILITY_CODE', 'SQLI_BLOCKED'
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexing for high-performance security queries
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON security_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_severity ON security_logs(severity);
CREATE INDEX IF NOT EXISTS idx_users_email_hash ON users(email_hash);
