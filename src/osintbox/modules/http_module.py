"""HTTP module: redirect chain, headers audit, technology hints and favicon hash."""
from __future__ import annotations

import argparse
import base64
import hashlib
import html as htmllib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from ..core import Module, ModuleError, Result, register
from ..utils import clean_text, http_session, read_body

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-resource-policy": "CORP",
}

HEADER_TECH = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-vercel-id": "Vercel",
    "x-github-request-id": "GitHub Pages",
    "x-drupal-cache": "Drupal",
    "x-shopify-stage": "Shopify",
    "x-fastly-request-id": "Fastly",
    "x-akamai-transformed": "Akamai",
    "x-wix-request-id": "Wix",
}

BODY_TECH = {
    "WordPress": (r"wp-content/", r"wp-includes/"),
    "Joomla": (r"/media/jui/", r'content="Joomla'),
    "Drupal": (r"Drupal\.settings", r"/sites/default/files"),
    "Shopify": (r"cdn\.shopify\.com",),
    "Wix": (r"static\.wixstatic\.com",),
    "Squarespace": (r"static1\.squarespace\.com",),
    "React": (r"data-reactroot", r"__REACT_DEVTOOLS"),
    "Next.js": (r"/_next/static", r'id="__NEXT_DATA__"'),
    "Nuxt": (r"/_nuxt/", r"__NUXT__"),
    "Vue.js": (r"data-v-[0-9a-f]{6,}", r"vue(\.min)?\.js"),
    "Angular": (r"ng-version=", r"\bng-app\b"),
    "jQuery": (r"jquery[-.\d]*(\.min)?\.js",),
    "Bootstrap": (r"bootstrap(\.min)?\.(css|js)",),
    "Google Analytics": (r"google-analytics\.com/analytics\.js", r"googletagmanager\.com/gtag"),
    "Google Tag Manager": (r"googletagmanager\.com/gtm\.js",),
}

_REDIRECTS = (301, 302, 303, 307, 308)


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 (x86, 32-bit), returned as a signed integer."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h = seed & 0xFFFFFFFF
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = length & 3
    k = 0
    if tail == 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(data: bytes) -> int:
    """Shodan-compatible favicon hash (``http.favicon.hash``)."""
    return murmur3_32(base64.encodebytes(data))


def fetch_chain(session, url: str, timeout: float, max_redirects: int) -> Tuple[requests.Response, List[Dict[str, Any]]]:
    """Follow redirects manually, recording every hop."""
    chain: List[Dict[str, Any]] = []
    current = url
    for _ in range(max_redirects + 1):
        response = session.get(current, timeout=timeout, allow_redirects=False, stream=True)
        chain.append({"url": current, "status": response.status_code, "server": response.headers.get("Server")})
        location = response.headers.get("Location")
        if response.status_code in _REDIRECTS and location:
            response.close()
            current = urljoin(current, location)
            if urlparse(current).scheme not in ("http", "https"):
                raise ModuleError(f"Redirect to unsupported scheme: {clean_text(current)[:80]}")
            continue
        return response, chain
    raise ModuleError(f"More than {max_redirects} redirects")


def detect_technologies(headers: Dict[str, str], body: str) -> List[str]:
    found = set()
    lowered = {k.lower(): v for k, v in headers.items()}
    for header, name in HEADER_TECH.items():
        if header in lowered:
            found.add(name)
    for header in ("server", "x-powered-by", "x-generator", "x-aspnet-version"):
        if lowered.get(header):
            found.add(clean_text(lowered[header])[:80])
    for name, patterns in BODY_TECH.items():
        if any(re.search(p, body, re.IGNORECASE) for p in patterns):
            found.add(name)
    match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.IGNORECASE)
    if match:
        found.add(clean_text(htmllib.unescape(match.group(1)))[:80])
    return sorted(found)


def audit_cookies(response: requests.Response) -> List[Dict[str, Any]]:
    try:
        raw = response.raw.headers.getlist("Set-Cookie")
    except Exception:
        value = response.headers.get("Set-Cookie")
        raw = [value] if value else []
    cookies = []
    for line in raw:
        parts = [p.strip() for p in line.split(";")]
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        cookies.append({
            "name": clean_text(parts[0].split("=", 1)[0])[:80],
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite"),
        })
    return cookies


@register
class HttpModule(Module):
    name = "http"
    help = "Fetch a web page: redirects, security headers, technologies, well-known files, favicon hash."
    category = "web"
    in_domain_scan = True
    target_arg = {"metavar": "URL|DOMAIN", "help": "URL(s) or domain(s)", "nargs": "+"}
    defaults = {"max_redirects": 10, "well_known": True, "favicon": True, "max_body_kb": 1024}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--max-redirects", dest="max_redirects", type=int, metavar="N")
        parser.add_argument("--well-known", dest="well_known", action=argparse.BooleanOptionalAction, default=None,
                            help="fetch robots.txt, sitemap.xml and security.txt")
        parser.add_argument("--favicon", dest="favicon", action=argparse.BooleanOptionalAction, default=None,
                            help="compute the Shodan favicon hash")
        parser.add_argument("-k", "--insecure", dest="verify_tls", action="store_false", default=None,
                            help="do not verify TLS certificates")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        timeout = float(opts["timeout"])
        session = http_session(opts)
        text = target.strip()
        if "://" in text:
            if urlparse(text).scheme not in ("http", "https"):
                raise ModuleError("Only http:// and https:// URLs are supported")
            candidates = [text]
        else:
            candidates = [f"https://{text}", f"http://{text}"]

        response = chain = None
        last_error: Optional[Exception] = None
        for url in candidates:
            try:
                response, chain = fetch_chain(session, url, timeout, int(opts["max_redirects"]))
                break
            except requests.RequestException as exc:
                last_error = exc
        if response is None or chain is None:
            raise ModuleError(f"Could not connect: {type(last_error).__name__ if last_error else 'unknown error'}")

        final_url = chain[-1]["url"]
        cookies = audit_cookies(response)
        headers = {clean_text(k): clean_text(v)[:500] for k, v in response.headers.items()}
        elapsed = response.elapsed.total_seconds()
        status, reason = response.status_code, response.reason
        raw = read_body(response, int(opts["max_body_kb"]) * 1024)
        encoding = requests.utils.get_encoding_from_headers(headers) or "utf-8"
        body = raw.decode(encoding, errors="replace")

        title = None
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if match:
            title = clean_text(re.sub(r"\s+", " ", htmllib.unescape(match.group(1)))).strip()[:200]

        lowered = {k.lower() for k in headers}
        result.data.update({
            "url": final_url,
            "status": status,
            "reason": reason,
            "response_time_ms": round(elapsed * 1000),
            "redirect_chain": chain,
            "title": title,
            "technologies": detect_technologies(headers, body),
            "security_headers": {
                "present": {label: headers[k] for k in headers if k.lower() in SECURITY_HEADERS
                            for label in [SECURITY_HEADERS[k.lower()]]},
                "missing": [label for key, label in SECURITY_HEADERS.items() if key not in lowered],
            },
            "cookies": cookies,
            "headers": headers,
        })
        if urlparse(final_url).scheme == "http":
            result.data["notice"] = "The final URL is served over plain HTTP"

        base = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
        if opts.get("well_known"):
            result.data["well_known"] = self._well_known(session, base, timeout)
        if opts.get("favicon"):
            favicon = self._favicon(session, base, body, timeout)
            if favicon:
                result.data["favicon"] = favicon

    @staticmethod
    def _small_get(session, url: str, timeout: float, limit: int = 200_000) -> Optional[Tuple[int, str]]:
        try:
            response = session.get(url, timeout=timeout, stream=True)
        except requests.RequestException:
            return None
        status = response.status_code
        return status, read_body(response, limit).decode("utf-8", errors="replace")

    def _well_known(self, session, base: str, timeout: float) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        robots = self._small_get(session, f"{base}/robots.txt", timeout)
        if robots and robots[0] == 200 and "<html" not in robots[1][:500].lower():
            lines = [clean_text(line).strip() for line in robots[1].splitlines()]
            out["robots.txt"] = {
                "disallow": [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip()][:50],
                "sitemaps": [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("sitemap:")][:10],
            }
        else:
            out["robots.txt"] = "not found"
        sitemap = self._small_get(session, f"{base}/sitemap.xml", timeout, 100_000)
        if sitemap and sitemap[0] == 200 and ("<urlset" in sitemap[1] or "<sitemapindex" in sitemap[1]):
            out["sitemap.xml"] = {"urls_in_first_100kb": len(re.findall(r"<loc>", sitemap[1]))}
        else:
            out["sitemap.xml"] = "not found"
        sec = self._small_get(session, f"{base}/.well-known/security.txt", timeout, 20_000)
        if sec and sec[0] == 200 and "contact:" in sec[1].lower():
            out["security.txt"] = [clean_text(l).strip() for l in sec[1].splitlines()
                                   if l.lower().startswith(("contact:", "expires:", "policy:"))][:10]
        else:
            out["security.txt"] = "not found"
        return out

    def _favicon(self, session, base: str, body: str, timeout: float) -> Optional[Dict[str, Any]]:
        href = None
        for tag in re.findall(r"<link\b[^>]*>", body, re.IGNORECASE):
            if re.search(r'rel=["\'][^"\']*icon[^"\']*["\']', tag, re.IGNORECASE):
                found = re.search(r'href=["\']([^"\']+)["\']', tag, re.IGNORECASE)
                if found:
                    href = found.group(1)
                    break
        url = urljoin(base + "/", href) if href else f"{base}/favicon.ico"
        if urlparse(url).scheme not in ("http", "https"):
            return None
        try:
            response = session.get(url, timeout=timeout, stream=True)
        except requests.RequestException:
            return None
        if response.status_code != 200:
            response.close()
            return None
        data = read_body(response, 500_000)
        if not data:
            return None
        value = favicon_hash(data)
        return {
            "url": url,
            "size_bytes": len(data),
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "mmh3": value,
            "shodan_query": f"http.favicon.hash:{value}",
        }
