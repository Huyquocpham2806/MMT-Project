"""Lab CA / server TLS certificate generator and SHA-256 certificate pinning helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class CertificatePinningError(RuntimeError):
    """Raised when a server TLS certificate does not match the pinned SHA-256 hash."""


def cert_sha256_hex(cert_der: bytes) -> str:
    """Compute lowercase SHA-256 hex digest of a DER-encoded X.509 certificate."""
    return hashlib.sha256(cert_der).hexdigest()


def cert_pem_sha256_hex(cert_pem_path: Path) -> str:
    """Read a PEM certificate file and return its DER SHA-256 hex fingerprint."""
    cert = x509.load_pem_x509_certificate(cert_pem_path.read_bytes())
    return cert_sha256_hex(cert.public_bytes(serialization.Encoding.DER))


def verify_pinned_cert_der(cert_der: bytes, expected_sha256_hex: str) -> None:
    """Verify peer certificate DER bytes against a pinned SHA-256 fingerprint in constant time.

    Pinning defeats rogue/intercepting CAs on local networks so a tampered MITM
    proxy cannot spoof OGK Server even if a root CA is installed on the OS.
    """
    import hmac

    actual = cert_sha256_hex(cert_der).lower()
    expected = expected_sha256_hex.strip().lower()
    if not expected or not hmac.compare_digest(actual.encode("ascii"), expected.encode("ascii")):
        raise CertificatePinningError(
            f"TLS certificate pin mismatch: expected={expected}, got={actual}"
        )


def generate_lab_tls_bundle(out_dir: Path, common_name: str = "localhost") -> dict[str, str]:
    """Generate a self-signed lab CA + server certificate (TLS 1.2+) in `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)

    # 1. Lab Root CA
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK Lab Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Server Leaf Certificate signed by Lab CA
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(common_name),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_cert_path = out_dir / "ca.crt"
    srv_cert_path = out_dir / "server.crt"
    srv_key_path = out_dir / "server.key"

    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    pin_sha256 = cert_sha256_hex(srv_cert.public_bytes(serialization.Encoding.DER))
    return {
        "ca_cert": str(ca_cert_path),
        "server_cert": str(srv_cert_path),
        "server_key": str(srv_key_path),
        "pinned_sha256": pin_sha256,
    }


def build_pinned_ssl_context(ca_cert_path: Path | None = None) -> ssl.SSLContext:
    """Create a TLS 1.2+ SSLContext enforcing strong protocol minimums."""
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(ca_cert_path) if ca_cert_path else None,
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx
