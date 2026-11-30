"""Shared helpers: target parsing, HTTP/DNS plumbing and text utilities."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

from . import DEFAULT_USER_AGENT
from .core import ModuleError

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

DNS_FALLBACK_SERVERS = ["1.1.1.1", "8.8.8.8"]


# ---------------------------------------------------------------- targets
def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
        return True
    except ValueError:
        return False


def split_host_port(target: str, default_port: Optional[int] = None) -> Tuple[str, Optional[int]]:
    """Split ``host``, ``host:port``, ``scheme://host[:port]/path`` or an IP."""
    text = target.strip()
    if not text:
        raise ModuleError("Empty target")
    if is_ip(text):
        return text.strip("[]"), default_port
    has_scheme = "://" in text
    parsed = urlparse(text if has_scheme else "//" + text)
    host = parsed.hostname
    if not host:
        raise ModuleError(f"Invalid target: {target!r}")
    try:
        port = parsed.port
    except ValueError:
        raise ModuleError(f"Invalid port in target: {target!r}") from None
    if port is None:
        scheme_port = {"https": 443, "http": 80}.get(parsed.scheme) if has_scheme else None
        port = scheme_port or default_port
    return host, port


def normalize_domain(target: str, allow_single_label: bool = False) -> str:
    """Return a lowercase ASCII (IDNA) domain name or raise ``ModuleError``."""
    host, _ = split_host_port(target)
    if is_ip(host):
        raise ModuleError(f"Expected a domain name, got an IP address: {target!r}")
    host = host.rstrip(".")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ModuleError(f"Invalid domain name: {target!r}") from None
    labels = ascii_host.split(".")
    minimum = 1 if allow_single_label else 2
    if (
        len(ascii_host) > 253
        or len(labels) < minimum
        or not all(_LABEL_RE.match(label) for label in labels)
    ):
        raise ModuleError(f"Invalid domain name: {target!r}")
    return ascii_host


def csv_list(value: str) -> List[str]:
    """Parse ``a,b, c`` into ``['a', 'b', 'c']`` (argparse ``type=``)."""
    return [part.strip() for part in value.split(",") if part.strip()]


# ------------------------------------------------------------------- text
def clean_text(value: Any) -> str:
    """Replace control characters (incl. ANSI escapes) with spaces."""
    return _CONTROL_RE.sub(" ", str(value))


def defang(text: str) -> str:
    """Make URLs, domains, IPs and e-mails harmless to click."""
    text = re.sub(r"(?i)\bhttp(s?)://", lambda m: f"hxxp{m.group(1)}://", text)
    text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)
    return text.replace("@", "[@]")


def refang(text: str) -> str:
    """Undo common defanging conventions."""
    text = re.sub(r"(?i)hxxp", "http", text)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", text)
    text = re.sub(r"\[:\]", ":", text)
    text = re.sub(r"\[://\]", "://", text)
    return re.sub(r"\[@\]|\[at\]|\(at\)", "@", text, flags=re.IGNORECASE)


# ------------------------------------------------------------------- HTTP
def http_session(opts: Dict[str, Any]) -> requests.Session:
    """Build a ``requests`` session honouring user agent, proxy and TLS settings."""
    session = requests.Session()
    session.headers["User-Agent"] = opts.get("user_agent") or DEFAULT_USER_AGENT
    proxy = opts.get("proxy")
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    verify = bool(opts.get("verify_tls", True))
    session.verify = verify
    if not verify:
        try:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:  # pragma: no cover
            pass
    return session


def _host_of(url: str) -> str:
    return urlparse(url).hostname or url


def get_json(
    session: requests.Session,
    url: str,
    timeout: float,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    allow_status: Tuple[int, ...] = (),
) -> Any:
    """GET ``url`` and decode JSON; ``None`` is returned for ``allow_status``."""
    try:
        response = session.get(url, timeout=timeout, params=params, headers=headers)
    except requests.RequestException as exc:
        raise ModuleError(f"Request to {_host_of(url)} failed: {type(exc).__name__}") from exc
    if response.status_code in allow_status:
        return None
    if response.status_code >= 400:
        raise ModuleError(f"{_host_of(url)} returned HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError:
        raise ModuleError(f"{_host_of(url)} returned invalid JSON") from None


def read_body(response: requests.Response, max_bytes: int = 1_000_000) -> bytes:
    """Read at most ``max_bytes`` of a streamed response and close it."""
    chunks: List[bytes] = []
    size = 0
    try:
        for chunk in response.iter_content(chunk_size=65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
    finally:
        response.close()
    return b"".join(chunks)[:max_bytes]


# -------------------------------------------------------------------- DNS
def make_resolver(nameservers: Optional[List[str]] = None, timeout: float = 5.0):
    """Create a ``dns.resolver.Resolver`` using system or custom nameservers."""
    import dns.resolver

    try:
        resolver = dns.resolver.Resolver(configure=True)
    except dns.resolver.NoResolverConfiguration:
        resolver = dns.resolver.Resolver(configure=False)
    if not resolver.nameservers:
        resolver.nameservers = list(DNS_FALLBACK_SERVERS)
    if nameservers:
        bad = [ns for ns in nameservers if not is_ip(str(ns))]
        if bad:
            raise ModuleError(f"Nameservers must be IP addresses, got: {', '.join(map(str, bad))}")
        resolver.nameservers = [str(ns) for ns in nameservers]
    resolver.timeout = float(timeout)
    resolver.lifetime = float(timeout) * 2
    return resolver


def resolve_host(resolver, name: str) -> List[str]:
    """Return all A and AAAA addresses of ``name`` (empty list on failure)."""
    import dns.exception

    addresses: List[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(name, rtype)
        except dns.exception.DNSException:
            continue
        addresses.extend(rdata.address for rdata in answer)
    return sorted(set(addresses))
