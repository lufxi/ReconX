"""Input validation and SSRF protection.

Every network module resolves targets through ``assert_public`` so ReconX can
never be tricked into probing private / loopback / link-local addresses.
"""
import ipaddress
import re
import socket

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(
    rf"^(?=.{{1,253}}$)({_LABEL}\.)+(xn--[a-z0-9-]{{1,59}}|[a-z]{{2,63}})$"
)
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa", ".corp", ".intranet")


class TargetError(ValueError):
    """Raised when the user supplies an invalid or disallowed target."""


def normalize_domain(raw: str) -> str:
    if not raw or not raw.strip():
        raise TargetError("Please enter a domain name.")
    d = raw.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)   # strip scheme
    d = re.split(r"[/?#]", d, maxsplit=1)[0]       # strip path/query
    d = d.rsplit("@", 1)[-1]                       # strip user-info
    d = d.split(":", 1)[0].rstrip(".")             # strip port / trailing dot
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("That domain name contains invalid characters.")
    if not DOMAIN_RE.match(d):
        raise TargetError("Enter a valid domain name such as example.com (IP addresses are not supported).")
    if d.endswith(BLOCKED_SUFFIXES) or d == "localhost":
        raise TargetError("Internal or reserved domain names cannot be scanned.")
    return d


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def resolve_all(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


def assert_public(host: str) -> list[str]:
    """Return the public IPs of ``host`` or raise TargetError.

    Raises if the name does not resolve or if ANY resolved address is non-public.
    """
    ips = resolve_all(host)
    if not ips:
        raise TargetError(f"{host} does not resolve to an IP address.")
    if not all(is_public_ip(ip) for ip in ips):
        raise TargetError(f"{host} resolves to a private or reserved address and cannot be scanned.")
    return ips
