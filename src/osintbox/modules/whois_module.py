"""WHOIS module: a dependency-free WHOIS client with referral following."""
from __future__ import annotations

import argparse
import datetime as dt
import re
import socket
from typing import Any, Dict, List, Optional

from ..core import Module, ModuleError, Result, register
from ..utils import is_ip, normalize_domain

IANA_SERVER = "whois.iana.org"
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SERVER_RE = re.compile(r"^[a-z0-9.-]+$")

DOMAIN_ALIASES = {
    "registrar": ("registrar", "sponsoring registrar"),
    "registrar_url": ("registrar url",),
    "created": ("creation date", "created", "registered", "registration time", "domain registration date", "created on"),
    "updated": ("updated date", "last updated", "last-modified", "changed", "last modified"),
    "expires": ("registry expiry date", "registrar registration expiration date", "expiry date",
                "expires", "expiration date", "paid-till", "renewal date", "expire date"),
    "status": ("domain status", "status", "state"),
    "name_servers": ("name server", "nserver", "nameserver", "name servers"),
    "dnssec": ("dnssec",),
    "registrant": ("registrant organization", "registrant organisation", "registrant name", "registrant", "org"),
    "registrant_country": ("registrant country", "country"),
}
IP_ALIASES = {
    "range": ("netrange", "inetnum", "inet6num"),
    "cidr": ("cidr", "route", "route6"),
    "netname": ("netname",),
    "organization": ("orgname", "org-name", "organization", "owner", "organisation"),
    "country": ("country",),
    "description": ("descr",),
    "abuse_contact": ("orgabuseemail", "abuse-mailbox"),
    "origin_as": ("originas", "origin"),
    "registered": ("regdate", "created"),
    "updated": ("updated", "last-modified", "changed"),
}
_LIST_KEYS = {"status", "name_servers"}

_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
    "%d-%b-%Y", "%d-%b-%Y %H:%M:%S", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y",
    "%b %d %Y", "%Y%m%d",
)


def query_server(server: str, query: str, timeout: float, max_bytes: int = 300_000) -> str:
    """Send one WHOIS query (port 43) and return the response text."""
    chunks: List[bytes] = []
    total = 0
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(query.encode("utf-8") + b"\r\n")
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if total > max_bytes:
                    break
    except OSError as exc:
        raise ModuleError(f"WHOIS query to {server} failed: {exc}") from exc
    return b"".join(chunks).decode("utf-8", errors="replace")


def parse_whois(text: str) -> Dict[str, List[str]]:
    """Parse ``key: value`` lines into a dict of lowercase keys to value lists."""
    fields: Dict[str, List[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "%#>;":
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not sep or not value or len(key) > 60:
            continue
        values = fields.setdefault(key, [])
        if value not in values:
            values.append(value)
    return fields


def parse_date(value: str) -> Optional[dt.datetime]:
    text = re.sub(r"\s*\(.*?\)\s*$", "", value.strip())
    text = re.sub(r"\s+(UTC|GMT)$", "", text)
    candidates = [text]
    if text.endswith("Z"):
        candidates.append(text[:-1] + "+00:00")
    for candidate in candidates:
        try:
            parsed = dt.datetime.fromisoformat(candidate)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    for fmt in _DATE_FORMATS:
        for candidate in candidates:
            try:
                parsed = dt.datetime.strptime(candidate, fmt)
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
            except ValueError:
                continue
    return None


def _clean_server(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = re.sub(r"^[a-z]+://", "", value.strip().lower())
    text = text.split("/")[0].split(":")[0].strip()
    return text if _SERVER_RE.match(text) else None


def _first(fields: Dict[str, List[str]], *keys: str) -> Optional[str]:
    for key in keys:
        if fields.get(key):
            return fields[key][0]
    return None


def _referral(fields: Dict[str, List[str]]) -> Optional[str]:
    return _clean_server(_first(fields, "registrar whois server", "referralserver", "whois server", "refer"))


def _format_query(server: str, query: str, ip_query: bool) -> str:
    host = server.lower()
    if host == "whois.arin.net" and ip_query:
        return f"n + {query}"
    if host == "whois.denic.de" and not ip_query:
        return f"-T dn,ace {query}"
    if host == "whois.jprs.jp" and not ip_query:
        return f"{query}/e"
    return query


def summarize(fields: Dict[str, List[str]], aliases: Dict[str, tuple]) -> Dict[str, Any]:
    summary: Dict[str, Any] = {}
    for out_key, names in aliases.items():
        values: List[str] = []
        for name in names:
            values.extend(fields.get(name, []))
        if not values:
            continue
        if out_key == "name_servers":
            values = [v.split()[0].rstrip(".").lower() for v in values]
        elif out_key == "status":
            values = [v.split()[0] for v in values]
        values = list(dict.fromkeys(values))
        summary[out_key] = values if out_key in _LIST_KEYS else values[0]
    return summary


@register
class WhoisModule(Module):
    name = "whois"
    help = "WHOIS lookup for domains and IP addresses (follows registry/registrar referrals)."
    category = "domain"
    in_domain_scan = True
    target_arg = {"metavar": "DOMAIN|IP", "help": "Domain name(s) or IP address(es)", "nargs": "+"}
    defaults = {"server": None, "include_raw": False}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-s", "--server", dest="server", metavar="HOST",
                            help="query this WHOIS server instead of discovering one")
        parser.add_argument("--raw", dest="include_raw", action="store_true", default=None,
                            help="include the raw WHOIS response in the output")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        timeout = float(opts["timeout"])
        ip_query = is_ip(target.strip())
        query = target.strip().strip("[]") if ip_query else normalize_domain(target)
        server = _clean_server(opts.get("server"))
        chain: List[str] = []

        if not server:
            lookup = query if ip_query else query.rsplit(".", 1)[-1]
            iana = parse_whois(query_server(IANA_SERVER, lookup, timeout))
            chain.append(IANA_SERVER)
            server = _clean_server(_first(iana, "whois", "refer"))
            if not server:
                what = "this IP range" if ip_query else f"TLD .{lookup}"
                raise ModuleError(f"IANA lists no WHOIS server for {what}")

        text = query_server(server, _format_query(server, query, ip_query), timeout)
        chain.append(server)
        for _ in range(2):  # follow thin-registry / RIR referrals
            referral = _referral(parse_whois(text))
            if not referral or referral == server:
                break
            try:
                follow = query_server(referral, _format_query(referral, query, ip_query), timeout)
            except ModuleError:
                break
            if not parse_whois(follow):
                break
            server, text = referral, follow
            chain.append(server)

        fields = parse_whois(text)
        if not fields:
            raise ModuleError(f"{server} returned no parsable WHOIS data for {query}")

        summary = summarize(fields, IP_ALIASES if ip_query else DOMAIN_ALIASES)
        if not ip_query:
            now = dt.datetime.now(dt.timezone.utc)
            created = parse_date(summary["created"]) if "created" in summary else None
            expires = parse_date(summary["expires"]) if "expires" in summary else None
            if created:
                summary["age_days"] = (now - created).days
            if expires:
                summary["days_until_expiry"] = (expires - now).days
            emails = [e for e in dict.fromkeys(_EMAIL_RE.findall(text))]
            if emails:
                summary["emails"] = emails[:20]

        result.data.update({
            "query": query,
            "type": "ip" if ip_query else "domain",
            "server": server,
            "referral_chain": chain,
            "summary": summary,
        })
        if opts.get("include_raw"):
            result.data["raw"] = text.strip()
