"""Subdomain discovery: passive sources (CT logs, HackerTarget) and DNS brute force."""
from __future__ import annotations

import argparse
import random
import re
import string
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import requests

from ..core import Module, ModuleError, Result, register
from ..utils import csv_list, http_session, make_resolver, normalize_domain, resolve_host
from .certs import crtsh_lookup

BUILTIN_WORDLIST = (
    "www mail ftp smtp pop pop3 imap webmail ns1 ns2 ns3 dns mx mx1 mx2 relay vpn remote portal api dev test "
    "staging stage beta demo admin intranet extranet blog shop store support help docs status cdn static "
    "assets img images media m mobile app apps git gitlab github jenkins ci jira confluence wiki forum "
    "community news secure login sso auth id accounts account billing pay payments crm erp db sql mysql "
    "postgres redis mongo elastic kibana grafana prometheus monitor nagios zabbix backup old new web web1 "
    "web2 host server cloud s3 files download downloads uploads video live chat autodiscover owa exchange "
    "cpanel whm panel ssh sftp proxy gateway edge lb origin internal corp office hr data analytics search "
    "mail2 smtp2 vpn2 dev2 qa uat preprod sandbox lab labs ldap radius ntp time"
).split()

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _crtsh_source(session, domain: str, timeout: float) -> Set[str]:
    names: Set[str] = set()
    for entry in crtsh_lookup(session, domain, timeout, wildcard=True):
        for line in str(entry.get("name_value", "")).splitlines():
            names.add(line.strip())
    return names


def _hackertarget_source(session, domain: str, timeout: float) -> Set[str]:
    try:
        response = session.get("https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=timeout)
    except requests.RequestException as exc:
        raise ModuleError(f"request failed: {type(exc).__name__}") from exc
    if response.status_code >= 400:
        raise ModuleError(f"HTTP {response.status_code}")
    text = response.text.strip()
    if text.lower().startswith(("error", "api count exceeded")):
        raise ModuleError(text[:80])
    return {line.split(",")[0].strip() for line in text.splitlines() if "," in line}


SOURCES = {"crtsh": _crtsh_source, "hackertarget": _hackertarget_source}


def load_wordlist(path: Optional[str]) -> List[str]:
    if not path:
        return list(BUILTIN_WORDLIST)
    try:
        lines = Path(path).expanduser().read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        raise ModuleError(f"Cannot read wordlist: {exc}") from exc
    words = [w.strip().lower() for w in lines if w.strip() and not w.startswith("#")]
    return list(dict.fromkeys(w for w in words if _LABEL_RE.match(w)))[:100_000]


@register
class SubdomainsModule(Module):
    name = "subdomains"
    help = "Discover subdomains from CT logs, HackerTarget and (optionally) DNS brute force."
    category = "domain"
    in_domain_scan = True
    target_arg = {"metavar": "DOMAIN", "help": "Domain(s) to enumerate", "nargs": "+"}
    defaults = {
        "sources": ["crtsh", "hackertarget"],
        "brute": False,
        "wordlist": None,
        "resolve": True,
        "max_results": 1000,
    }
    epilog = ("Passive sources send the domain name to third parties (crt.sh, HackerTarget). "
              "--brute sends many DNS queries to your resolver.")

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-s", "--sources", dest="sources", type=csv_list, metavar="crtsh,hackertarget",
                            help="passive sources to use (use 'none' to disable passive discovery)")
        parser.add_argument("--brute", dest="brute", action=argparse.BooleanOptionalAction, default=None,
                            help="DNS brute force with the wordlist")
        parser.add_argument("-w", "--wordlist", dest="wordlist", metavar="FILE",
                            help="wordlist for --brute (default: built-in list)")
        parser.add_argument("--resolve", dest="resolve", action=argparse.BooleanOptionalAction, default=None,
                            help="resolve every discovered name to IP addresses")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        domain = normalize_domain(target)
        timeout = float(opts["timeout"])
        threads = max(1, int(opts["threads"]))
        session = http_session(opts)
        found: Dict[str, Set[str]] = {}

        sources = [s.lower() for s in (opts.get("sources") or []) if s.lower() != "none"]
        for source in sources:
            if source not in SOURCES:
                raise ModuleError(f"Unknown source {source!r}. Available: {', '.join(SOURCES)}")
            try:
                names = SOURCES[source](session, domain, timeout)
            except ModuleError as exc:
                result.errors.append(f"{source}: {exc}")
                continue
            for raw in names:
                name = raw.lower().lstrip("*.").rstrip(".")
                if " " in name or "@" in name or "*" in name:
                    continue
                if name == domain or name.endswith("." + domain):
                    found.setdefault(name, set()).add(source)

        resolver = make_resolver(None, min(timeout, 5.0))
        ips: Dict[str, List[str]] = {}
        wildcard_ips: List[str] = []

        if opts.get("brute"):
            probe = "".join(random.choice(string.ascii_lowercase) for _ in range(16))
            wildcard_ips = resolve_host(resolver, f"{probe}.{domain}")
            wildcard = set(wildcard_ips)
            words = load_wordlist(opts.get("wordlist"))

            def attempt(word: str):
                name = f"{word}.{domain}"
                return name, resolve_host(resolver, name)

            with ThreadPoolExecutor(max_workers=threads) as pool:
                for name, addresses in pool.map(attempt, words):
                    if addresses and not (wildcard and set(addresses) <= wildcard):
                        found.setdefault(name, set()).add("bruteforce")
                        ips[name] = addresses

        if opts.get("resolve"):
            pending = [n for n in found if n not in ips]
            with ThreadPoolExecutor(max_workers=threads) as pool:
                for name, addresses in zip(pending, pool.map(lambda n: resolve_host(resolver, n), pending)):
                    ips[name] = addresses

        limit = int(opts["max_results"])
        names_sorted = sorted(found)
        entries = [{"name": n, "ips": ips.get(n, []), "sources": sorted(found[n])} for n in names_sorted[:limit]]
        by_source: Dict[str, int] = {}
        for sources_set in found.values():
            for source in sources_set:
                by_source[source] = by_source.get(source, 0) + 1
        result.data.update({
            "domain": domain,
            "total": len(found),
            "resolving": sum(1 for n in found if ips.get(n)),
            "by_source": by_source,
            "wildcard_dns": bool(wildcard_ips),
            "wildcard_ips": wildcard_ips,
            "subdomains": entries,
        })
        if len(found) > limit:
            result.errors.append(f"Output truncated to {limit} of {len(found)} names (max_results)")
