# SQL Injection Detection & Data Leak Prevention System

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0+-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Prepared_Statements-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![AES-256](https://img.shields.io/badge/AES--256-Encrypted_Vault-00F2FE?style=for-the-badge&logo=security&logoColor=black)](#)
[![CodeAlpha](https://img.shields.io/badge/CodeAlpha-Cyber_Security_Internship-00C853?style=for-the-badge)](#)

Enterprise-grade Cloud Security Web Application built for the **CodeAlpha Cyber Security Internship**. The platform detects SQL Injection attack vectors in real time, prevents data leaks using AES-256 field-level encryption and parameterized queries, enforces double-layer Capability Code authentication, logs security incidents, and provides a dark cyber SaaS security dashboard and interactive attack simulator.

---

## 🛡️ Key Features

- **Real-Time WAF Firewall**: Signature inspection engine scanning inputs for 12+ SQL Injection attack vectors (`' OR 1=1`, `UNION SELECT`, `DROP TABLE`, `xp_cmdshell`, `WAITFOR DELAY`, `information_schema`, comments, etc.).
- **100% Parameterized Query Execution**: All internal database interactions utilize prepared statements with `?` placeholders. Zero raw SQL string concatenation.
- **Double-Layer Authentication**:
  - *Layer 1*: Salted `bcrypt` password hashing (12 rounds).
  - *Layer 2*: Whitelisted Capability Code verification (`SECURE2026`, `ADMIN2026`, `CYBERGUARD2026`).
- **AES-256 Field Level Encryption**: Encrypts sensitive fields (emails, capability keys) inside SQLite. Blind SHA-256 indexing enables rapid search without compromising ciphertext.
- **Security Operations Center (SOC) Dashboard**:
  - Live summary metrics & Chart.js visualizations (7-day incident timeline & threat severity distribution).
  - Searchable, paginated security incident audit logs with severity filtering (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
  - **Data Leak Prevention Vault**: Displays raw SQLite ciphertext storage versus authorized decrypted session views.
- **Interactive SQL Attack Simulator**: Penetration testing sandbox with preset attack buttons and real-time WAF diagnostic feedback.

---

## 🏗️ System Architecture & Tech Stack

- **Backend**: Python 3, Flask (Blueprints architecture), `cryptography`, `bcrypt`
- **Database**: SQLite3 with Prepared Statements
- **Frontend**: Vanilla HTML5, CSS3 (Dark Cyber SaaS Theme inspired by Cloudflare & CrowdStrike), JavaScript, Chart.js
- **Cloud Ready**: Configured with `gunicorn`, `Procfile`, and `python-dotenv` for 1-click deployment on Render, Railway, or AWS EC2.

---

## ⚡ Quick Start (Local Setup)

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/CodeAlpha_Detecting_Data_Leaks_Using_SQL_Injection.git
cd CodeAlpha_Detecting_Data_Leaks_Using_SQL_Injection

# 2. Install dependencies
pip install -r requirements.txt

# 3. Launch Application Server
python app.py
```

Open your browser and visit `http://127.0.0.1:5000/`.

---

## 🔑 Valid Test Credentials

- **Valid Capability Codes**: `SECURE2026`, `ADMIN2026`, `CYBERGUARD2026`
- **Sample User**: `sec_analyst_2026` / `SecurityPass@2026!`
