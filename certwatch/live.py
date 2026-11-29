"""Check the certificate a host is actually serving right now.

CT logs show what was issued. This shows what is deployed: whether it's expired
or about to expire, whether browsers trust it, and whether its key and signature
are strong enough. It's a normal TLS handshake, the same as any visitor makes.
"""
from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa


@dataclass
class LiveResult:
    host: str
    port: int = 443
    reachable: bool = False
    trusted: bool = False
    error: str = ""                  # why verification failed, if it did
    not_after: datetime | None = None
    issuer: str = ""
    subject: str = ""
    key: str = ""                    # e.g. "RSA 2048", "EC 256"
    key_bits: int = 0
    signature_hash: str = ""         # e.g. "sha256"
    names: list[str] = field(default_factory=list)
    self_signed: bool = False


def _describe_key(cert: x509.Certificate) -> tuple[str, int]:
    k = cert.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA {k.key_size}", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC {k.curve.key_size} ({k.curve.name})", k.curve.key_size
    if isinstance(k, dsa.DSAPublicKey):
        return f"DSA {k.key_size}", k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(k).__name__, 0


def parse_der(result: LiveResult, der: bytes) -> LiveResult:
    cert = x509.load_der_x509_certificate(der)
    result.not_after = cert.not_valid_after_utc
    result.issuer = cert.issuer.rfc4514_string()
    result.subject = cert.subject.rfc4514_string()
    result.self_signed = cert.issuer == cert.subject
    result.key, result.key_bits = _describe_key(cert)
    algo = cert.signature_hash_algorithm
    result.signature_hash = algo.name if algo else ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        result.names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        result.names = []
    return result


def check_host(host: str, port: int = 443, timeout: float = 5.0, cafile: str | None = None) -> LiveResult:
    result = LiveResult(host=host, port=port)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        result.error = f"unreachable: {exc}"
        return result
    result.reachable = True

    der = None
    try:
        ctx = ssl.create_default_context(cafile=cafile)
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            result.trusted = True
    except ssl.SSLCertVerificationError as exc:
        result.error = exc.verify_message or str(exc)
    except (ssl.SSLError, OSError) as exc:
        result.reachable = False                # port open but not speaking TLS
        result.error = f"TLS handshake failed: {exc}"
        return result
    finally:
        sock.close()

    if der is None:                             # untrusted: reconnect without verification to read it
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as s2, \
                    ctx.wrap_socket(s2, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError) as exc:
            result.error += f"; could not read certificate: {exc}"
            return result
    return parse_der(result, der) if der else result


def parse_target(target: str) -> tuple[str, int]:
    """'host' -> (host, 443); 'host:8443' -> (host, 8443)."""
    target = target.strip()
    if target.count(":") == 1:
        host, port = target.split(":")
        return host.lower(), int(port)
    return target.lower(), 443


def check_many(targets: list[str], workers: int = 20, timeout: float = 5.0,
               cafile: str | None = None) -> list[LiveResult]:
    pairs = [parse_target(t) for t in targets]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda hp: check_host(hp[0], hp[1], timeout, cafile), pairs))
