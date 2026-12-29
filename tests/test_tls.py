"""The self-signed certificate made on first start (autopwn.tls)."""
from __future__ import annotations

import os
from pathlib import Path

from autopwn import tls
from autopwn.settings import Settings


def test_admin_supplied_pair_is_used_untouched():
    s = Settings(data_dir=Path("/does/not/matter"), tls_cert="/etc/my.crt", tls_key="/etc/my.key")
    assert tls.ensure_cert(s) == ("/etc/my.crt", "/etc/my.key")


def test_self_signed_is_made_once_and_reused(tmp_path):
    s = Settings(data_dir=tmp_path)
    cert, key = tls.ensure_cert(s)
    assert Path(cert) == tmp_path / "tls.crt" and Path(key) == tmp_path / "tls.key"
    assert Path(cert).is_file() and Path(key).is_file()
    assert b"BEGIN CERTIFICATE" in Path(cert).read_bytes()
    assert b"PRIVATE KEY" in Path(key).read_bytes()
    if os.name == "posix":
        assert (Path(key).stat().st_mode & 0o777) == 0o600

    before = Path(cert).read_bytes()
    assert tls.ensure_cert(s) == (cert, key)
    assert Path(cert).read_bytes() == before            # not regenerated on the second start


def test_self_signed_certificate_is_valid_and_covers_localhost(tmp_path):
    from cryptography import x509

    cert, _ = tls.ensure_cert(Settings(data_dir=tmp_path))
    loaded = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    names = loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in names.get_values_for_type(x509.DNSName)


def test_self_signed_respects_tls_dir_sans_and_397_day_validity(tmp_path):
    import ipaddress

    from cryptography import x509

    assert tls.VALID_DAYS == 397
    tls_dir = tmp_path / "custom-tls"
    s = Settings(data_dir=tmp_path, tls_dir=str(tls_dir), tls_sans="10.20.30.40,autopwn.lab,::1,autopwn.lab")
    cert, key = tls.ensure_cert(s)
    assert Path(cert) == tls_dir / "tls.crt"
    assert Path(key) == tls_dir / "tls.key"
    loaded = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    delta = loaded.not_valid_after_utc - loaded.not_valid_before_utc
    assert delta.days <= 398
    san = loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = san.get_values_for_type(x509.DNSName)
    ips = san.get_values_for_type(x509.IPAddress)
    assert dns_names.count("autopwn.lab") == 1
    assert ipaddress.ip_address("10.20.30.40") in ips
    assert ipaddress.ip_address("::1") in ips
