"""SSL/TLS certificate information.

Connects directly to a *validated public IP* (with SNI set to the domain) so DNS
rebinding cannot redirect the probe to an internal host.
"""
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID


def _host_matches(host: str, names: list[str]) -> bool:
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True
    return False


def _attr(name: x509.Name, oid):
    attrs = name.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else None


def _connect(ip: str, domain: str, port: int, verify: bool, timeout: float):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as tls:
            return tls.getpeercert(binary_form=True), tls.version(), tls.cipher()


def analyze(domain: str, ip: str, port: int = 443, timeout: float = 8) -> dict:
    # 1) unverified handshake to always be able to read the certificate
    try:
        der, tls_version, cipher = _connect(ip, domain, port, verify=False, timeout=timeout)
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"No TLS service reachable on port {port} ({exc})")

    # 2) verified handshake to learn whether browsers would trust it
    trusted, verify_error = True, None
    try:
        _connect(ip, domain, port, verify=True, timeout=timeout)
    except ssl.SSLCertVerificationError as exc:
        trusted, verify_error = False, exc.verify_message
    except (OSError, ssl.SSLError) as exc:
        trusted, verify_error = False, str(exc)

    cert = x509.load_der_x509_certificate(der)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = datetime.now(timezone.utc)

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    cn = _attr(cert.subject, NameOID.COMMON_NAME)
    names = sans or ([cn] if cn else [])

    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_type, key_size = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type, key_size = f"EC ({pub.curve.name})", pub.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type, key_size = "Ed25519", 256
    else:
        key_type, key_size = type(pub).__name__, None

    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "n/a"

    return {
        "subject_cn": cn,
        "subject_org": _attr(cert.subject, NameOID.ORGANIZATION_NAME),
        "issuer_cn": _attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "serial": format(cert.serial_number, "x"),
        "not_before": not_before.date().isoformat(),
        "not_after": not_after.date().isoformat(),
        "days_remaining": (not_after - now).days,
        "expired": not_after < now,
        "validity_days": (not_after - not_before).days,
        "san": sorted(sans),
        "hostname_match": _host_matches(domain, names),
        "key_type": key_type,
        "key_size": key_size,
        "signature_hash": sig_hash,
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "trusted": trusted,
        "verify_error": verify_error,
        "self_signed": cert.issuer == cert.subject,
        "tested_ip": ip,
    }
