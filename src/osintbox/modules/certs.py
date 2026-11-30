"""Certificate module: live TLS certificate inspection and CT-log lookups."""
from __future__ import annotations

import argparse
import datetime as dt
import socket
import ssl
from collections import Counter
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from ..core import Module, ModuleError, Result, register
from ..utils import http_session, is_ip, normalize_domain, split_host_port

_OCSP_OID = "1.3.6.1.5.5.7.48.1"
_CA_ISSUERS_OID = "1.3.6.1.5.5.7.48.2"


def _utc(cert: x509.Certificate, attr: str) -> dt.datetime:
    value = getattr(cert, f"{attr}_utc", None)
    if value is None:  # older cryptography releases
        value = getattr(cert, attr).replace(tzinfo=dt.timezone.utc)
    return value


def _attr(name: x509.Name, oid) -> Optional[str]:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def describe_certificate(der: bytes) -> Dict[str, Any]:
    """Return a readable description of a DER-encoded X.509 certificate."""
    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    not_before, not_after = _utc(cert, "not_valid_before"), _utc(cert, "not_valid_after")
    days_left = (not_after - now).days

    info: Dict[str, Any] = {
        "subject": cert.subject.rfc4514_string(),
        "common_name": _attr(cert.subject, NameOID.COMMON_NAME),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_org": _attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "serial_number": format(cert.serial_number, "x"),
        "version": cert.version.name,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_left,
        "expired": days_left < 0,
        "expires_soon": 0 <= days_left < 30,
        "self_signed": cert.subject == cert.issuer,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "sha1_fingerprint": cert.fingerprint(hashes.SHA1()).hex(),  # noqa: S303 (display only)
    }

    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        info["public_key"] = {"type": "RSA", "bits": public_key.key_size}
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        info["public_key"] = {"type": "EC", "curve": public_key.curve.name, "bits": public_key.key_size}
    else:
        info["public_key"] = {"type": type(public_key).__name__.replace("PublicKey", "")}

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        info["alt_names"] = san.get_values_for_type(x509.DNSName) + [
            str(ip) for ip in san.get_values_for_type(x509.IPAddress)
        ]
    except x509.ExtensionNotFound:
        info["alt_names"] = []
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        info["is_ca"] = constraints.ca
    except x509.ExtensionNotFound:
        info["is_ca"] = False
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        for desc in aia:
            key = {_OCSP_OID: "ocsp", _CA_ISSUERS_OID: "ca_issuers"}.get(desc.access_method.dotted_string)
            if key:
                info.setdefault(key, []).append(desc.access_location.value)
    except x509.ExtensionNotFound:
        pass
    return info


def fetch_certificate(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Connect without verification and return (der, protocol, cipher)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=None if is_ip(host) else host) as tls:
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
                return {"der": der, "protocol": tls.version(), "cipher": cipher[0] if cipher else None,
                        "cipher_bits": cipher[2] if cipher else None}
    except (OSError, ssl.SSLError) as exc:
        raise ModuleError(f"TLS connection to {host}:{port} failed: {exc}") from exc


def check_trust(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Run a verifying handshake with the system trust store."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            # An IP address as server_hostname is verified against IP SANs (no SNI sent).
            with context.wrap_socket(sock, server_hostname=host):
                return {"trusted": True}
    except ssl.SSLCertVerificationError as exc:
        return {"trusted": False, "reason": exc.verify_message}
    except (OSError, ssl.SSLError) as exc:
        return {"trusted": False, "reason": str(exc)}


def crtsh_lookup(session, domain: str, timeout: float, wildcard: bool = False) -> List[Dict[str, Any]]:
    """Query crt.sh (Certificate Transparency) and return raw JSON entries."""
    import requests

    query = f"%.{domain}" if wildcard else domain
    try:
        response = session.get("https://crt.sh/", params={"q": query, "output": "json"},
                               timeout=max(timeout, 30))
    except requests.RequestException as exc:
        raise ModuleError(f"crt.sh request failed: {type(exc).__name__}") from exc
    if response.status_code >= 400:
        raise ModuleError(f"crt.sh returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError:
        raise ModuleError("crt.sh returned an invalid response") from None
    return data if isinstance(data, list) else []


@register
class CertsModule(Module):
    name = "certs"
    help = "Inspect a server's TLS certificate and search Certificate Transparency logs."
    category = "domain"
    in_domain_scan = True
    target_arg = {"metavar": "HOST[:PORT]", "help": "Host(s) to inspect (domain, IP or URL)", "nargs": "+"}
    defaults = {"port": 443, "ct": False}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-p", "--port", dest="port", type=int, metavar="PORT",
                            help="TLS port when the target has none (default: 443)")
        parser.add_argument("--ct", dest="ct", action="store_true", default=None,
                            help="also query crt.sh for logged certificates (sends the domain to crt.sh)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        timeout = float(opts["timeout"])
        host, port = split_host_port(target, int(opts["port"]))
        fetched = fetch_certificate(host, port, timeout)
        if not fetched["der"]:
            raise ModuleError("The server did not present a certificate")

        result.data["host"] = host
        result.data["port"] = port
        result.data["connection"] = {k: fetched[k] for k in ("protocol", "cipher", "cipher_bits")}
        result.data["certificate"] = describe_certificate(fetched["der"])
        result.data["validation"] = check_trust(host, port, timeout)

        if opts.get("ct"):
            if is_ip(host):
                result.errors.append("ct: Certificate Transparency lookups need a domain name")
                return
            domain = normalize_domain(host)
            try:
                entries = crtsh_lookup(http_session(opts), domain, timeout)
            except ModuleError as exc:
                result.errors.append(f"ct: {exc}")
                return
            names = set()
            issuers: Counter = Counter()
            for entry in entries:
                names.update(n.strip().lower() for n in str(entry.get("name_value", "")).splitlines() if n.strip())
                issuers[str(entry.get("issuer_name", "unknown"))] += 1
            latest = sorted(entries, key=lambda e: str(e.get("entry_timestamp", "")), reverse=True)[:15]
            result.data["certificate_transparency"] = {
                "source": "crt.sh",
                "entries": len(entries),
                "unique_names": sorted(names)[:500],
                "top_issuers": dict(issuers.most_common(5)),
                "latest": [
                    {"id": e.get("id"), "logged": e.get("entry_timestamp"), "not_after": e.get("not_after"),
                     "common_name": e.get("common_name"), "issuer": e.get("issuer_name")}
                    for e in latest
                ],
            }
