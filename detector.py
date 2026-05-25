import urllib.parse

def detect_threat(log):

    # STEP 1: decode URL encoding
    log = urllib.parse.unquote(log).lower()

    # ---------------- SQL Injection ----------------
    if " or 1=1" in log or "union select" in log or "'--" in log:
        return "SQL Injection"

    # ---------------- XSS ----------------
    if "<script" in log or "javascript:" in log or "onerror=" in log:
        return "XSS Attack"

    # ---------------- Brute Force ----------------
    if "login" in log and ("failed" in log or "401" in log or "403" in log):
        return "Brute Force Login Attempt"

    # ---------------- Scanning ----------------
    if "phpmyadmin" in log or "wp-admin" in log:
        return "Reconnaissance / Scanning"

    # ---------------- Directory Traversal ----------------
    if "../" in log or "..%2f" in log:
        return "Path Traversal Attempt"

    return "Normal"