import re
from typing import Dict, Any, List, Tuple

# Comprehensive SQL Injection Rules & Signatures
SQLI_PATTERNS: List[Tuple[str, str, str, str]] = [
    # (Regex Pattern, Attack Type Name, Severity, Reason Description)
    (
        r"(?i)(\bOR\b|\bAND\b)\s+['\"]?\s*(\d+|\w+)\s*=\s*['\"]?\2",
        "Tautology SQL Injection",
        "CRITICAL",
        "Boolean tautology condition detected (e.g. OR 1=1 or OR 'a'='a')."
    ),
    (
        r"(?i)\bUNION\b\s+(\bALL\b\s+)?\bSELECT\b",
        "UNION-Based SQL Injection",
        "CRITICAL",
        "Attempt to dump un-authorized database tables via UNION SELECT clause."
    ),
    (
        r"(?i)\b(DROP|ALTER|TRUNCATE)\s+(TABLE|DATABASE|INDEX)\b",
        "DDL Destructive SQL Injection",
        "CRITICAL",
        "Destructive Data Definition Language command detected."
    ),
    (
        r"(?i)\b(DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b",
        "DML Tampering SQL Injection",
        "HIGH",
        "Data Manipulation Language query modification attempt."
    ),
    (
        r"(?i)\b(WAITFOR\s+DELAY|SLEEP\s*\(|BENCHMARK\s*\(|PG_SLEEP\s*\()",
        "Time-Based Blind SQL Injection",
        "HIGH",
        "Time delay function invoked for out-of-band side-channel analysis."
    ),
    (
        r"(?i)\b(XP_CMDSHELL|EXEC|EXECUTE)\b",
        "Command Execution SQL Injection",
        "CRITICAL",
        "System command execution or stored procedure call attempt."
    ),
    (
        r"(?i)\b(INFORMATION_SCHEMA|SQLITE_MASTER|SYS\.TABLES|SYS\.OBJECTS)\b",
        "Schema Reconnaissance SQL Injection",
        "HIGH",
        "Database catalog or metadata table enumeration attempt."
    ),
    (
        r"(--|#|/\*|\*/)",
        "SQL Comment Injection",
        "MEDIUM",
        "SQL comment syntax introduced to truncate residual query logic."
    ),
    (
        r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC)\b",
        "Stacked Queries Injection",
        "HIGH",
        "Multiple semicolon-separated query execution attempted."
    ),
    (
        r"(?i)['\"]?\s*\bOR\b\s*['\"]?[^'\"]+['\"]?\s*=\s*['\"]?[^'\"]+['\"]?",
        "Tautology Expression Injection",
        "HIGH",
        "Generic OR logic evaluation designed to bypass authentication."
    ),
    (
        r"(?i)\bLOAD_FILE\s*\(|\bINTO\s+(OUT|DUMP)FILE\b",
        "File System Access SQL Injection",
        "CRITICAL",
        "Attempt to read or write local server files via database engine."
    ),
    (
        r"(?i)\b(CAST|CONVERT|HAVING|GROUP\s+BY)\b\s*\(.*SELECT",
        "Error-Based SQL Injection",
        "HIGH",
        "Type conversion or aggregation function exploited for error leaks."
    )
]

def inspect_input(value: Any) -> Dict[str, Any]:
    """
    Scans a single string or input payload against SQL Injection signatures.
    Returns structured security evaluation result.
    """
    if not isinstance(value, str):
        value = str(value)
    
    clean_val = value.strip()
    if not clean_val:
        return {
            "is_malicious": False,
            "attack_type": "None",
            "matched_pattern": "",
            "severity": "SAFE",
            "reason": "Input payload is empty or non-evaluable."
        }
    
    for pattern, attack_type, severity, reason in SQLI_PATTERNS:
        match = re.search(pattern, clean_val)
        if match:
            return {
                "is_malicious": True,
                "attack_type": attack_type,
                "matched_pattern": match.group(0),
                "severity": severity,
                "reason": reason
            }
            
    return {
        "is_malicious": False,
        "attack_type": "Clean",
        "matched_pattern": "",
        "severity": "SAFE",
        "reason": "Payload passed all signature detection filters."
    }

def inspect_request_payload(payload_dict: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """
    Scans an entire dictionary of request parameters (GET/POST/JSON).
    Returns (is_blocked, detection_details).
    """
    for param_name, value in payload_dict.items():
        if isinstance(value, str):
            result = inspect_input(value)
            if result["is_malicious"]:
                result["parameter"] = param_name
                result["attempted_input"] = value
                return True, result
        elif isinstance(value, list):
            for item in value:
                result = inspect_input(str(item))
                if result["is_malicious"]:
                    result["parameter"] = param_name
                    result["attempted_input"] = str(item)
                    return True, result
                    
    return False, {"is_malicious": False, "severity": "SAFE"}
