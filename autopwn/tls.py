"""The server's TLS certificate.

The API speaks HTTPS so the refresh cookie (Secure) and the WebSocket survive. In a graduation
deployment there is no public CA, so a self-signed certificate is made once into the data dir on
first start and reused after that. An admin may instead supply a real certificate and key through
AUTOPWN_TLS_CERT / AUTOPWN_TLS_KEY, in which case those are used untouched.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import socket
from pathlib import Path

from .settings import Settings

VALID_DAYS = 397


def ensure_cert(settings: Settings) -> tuple[str, str]:
    """Return (cert_path, key_path): the admin-supplied pair, or a self-signed one made once."""
    if settings.tls_cert and settings.tls_key:
        return settings.tls_cert, settings.tls_key
    tls_dir = settings.tls_dir_path
    cert = tls_dir / "tls.crt"
    key = tls_dir / "tls.key"
    if not (cert.exists() and key.exists()):
        _make_self_signed(cert, key, extra_sans=settings.tls_sans)
    return str(cert), str(key)


def _san_entries(host: str, extra_sans: str) -> list:
    from cryptography import x509

    entries: list = []
    seen_dns: set[str] = set()
    seen_ip: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    def add_dns(value: str) -> None:
        clean = value.strip().lower()
        if clean and clean not in seen_dns:
            seen_dns.add(clean)
            entries.append(x509.DNSName(clean))

    def add_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if addr not in seen_ip:
            seen_ip.add(addr)
            entries.append(x509.IPAddress(addr))

    add_dns(host)
    add_dns("localhost")
    add_ip(ipaddress.ip_address("127.0.0.1"))
    add_ip(ipaddress.ip_address("::1"))
    for raw in (extra_sans or "").split(","):
        token = raw.strip()
        if not token:
            continue
        try:
            add_ip(ipaddress.ip_address(token))
        except ValueError:
            add_dns(token)
    return entries


def _make_self_signed(cert_path: Path, key_path: Path, *, extra_sans: str = "") -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    host = socket.gethostname() or "autopwn"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    alt = x509.SubjectAlternativeName(_san_entries(host, extra_sans))
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=VALID_DAYS))
        .add_extension(alt, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    # Write the private key read-only to the owner, before the certificate, each atomically.
    _write(key_path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()), 0o600)
    _write(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)


def _write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)
