DANGEROUS_PORTS = {
    21:   {"service": "FTP",        "risk": "HIGH",   "reason": "Unencrypted file transfer"},
    22:   {"service": "SSH",        "risk": "MEDIUM", "reason": "Brute-force target if publicly exposed"},
    23:   {"service": "Telnet",     "risk": "HIGH",   "reason": "Transmits credentials in plaintext"},
    25:   {"service": "SMTP",       "risk": "MEDIUM", "reason": "Can be abused for spam relay"},
    53:   {"service": "DNS",        "risk": "MEDIUM", "reason": "Vulnerable to amplification attacks"},
    80:   {"service": "HTTP",       "risk": "LOW",    "reason": "Unencrypted web traffic"},
    110:  {"service": "POP3",       "risk": "HIGH",   "reason": "Unencrypted email retrieval"},
    135:  {"service": "RPC",        "risk": "HIGH",   "reason": "Common Windows attack vector"},
    139:  {"service": "NetBIOS",    "risk": "HIGH",   "reason": "Legacy protocol, frequently exploited"},
    143:  {"service": "IMAP",       "risk": "MEDIUM", "reason": "Unencrypted email access"},
    443:  {"service": "HTTPS",      "risk": "LOW",    "reason": "Encrypted web traffic"},
    445:  {"service": "SMB",        "risk": "HIGH",   "reason": "EternalBlue/WannaCry target"},
    1433: {"service": "MSSQL",      "risk": "HIGH",   "reason": "Database should not be publicly exposed"},
    1521: {"service": "Oracle DB",  "risk": "HIGH",   "reason": "Database should not be publicly exposed"},
    3306: {"service": "MySQL",      "risk": "HIGH",   "reason": "Database should not be publicly exposed"},
    3389: {"service": "RDP",        "risk": "HIGH",   "reason": "Top target for ransomware attacks"},
    5432: {"service": "PostgreSQL", "risk": "HIGH",   "reason": "Database should not be publicly exposed"},
    5900: {"service": "VNC",        "risk": "HIGH",   "reason": "Unencrypted remote desktop"},
    6379: {"service": "Redis",      "risk": "HIGH",   "reason": "Often runs without authentication"},
    8080: {"service": "HTTP-Alt",   "risk": "LOW",    "reason": "Check if intentional"},
    8443: {"service": "HTTPS-Alt",  "risk": "LOW",    "reason": "Alternative HTTPS port"},
    27017: {"service": "MongoDB",   "risk": "HIGH",   "reason": "Often left open without authentication"},
}

RISK_COLORS = {
    "HIGH":   "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW":    "\033[92m",
}

RESET  = "\033[0m"
BOLD   = "\033[1m"
CYAN   = "\033[96m"

def colorize(text, color):
    return f"{color}{text}{RESET}"

def get_risk_info(port):
    return DANGEROUS_PORTS.get(port, {"service": "Unknown", "risk": "LOW", "reason": "No known risk"})
