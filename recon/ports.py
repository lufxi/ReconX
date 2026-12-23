"""Light TCP connect check of well-known ports using Python sockets.

Only runs when the user explicitly requests it AND confirms authorization.
Scans a single validated public IP, a fixed list of common ports, connect() only.
"""
import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "SMTP Submission", 993: "IMAPS",
    995: "POP3S", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}
# Services that should rarely be exposed to the whole internet
RISKY = {21, 23, 1433, 3306, 3389, 5432, 5900, 6379, 27017}


def _check(args):
    ip, port, timeout = args
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return port, s.connect_ex((ip, port)) == 0
    except OSError:
        return port, False
    finally:
        s.close()


def scan(ip: str, timeout: float = 1.5) -> dict:
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(_check, [(ip, p, timeout) for p in COMMON_PORTS]))
    open_ports = [
        {"port": p, "service": COMMON_PORTS[p], "risky": p in RISKY}
        for p, is_open in sorted(results) if is_open
    ]
    return {"skipped": False, "ip": ip, "checked": len(COMMON_PORTS), "open": open_ports}
