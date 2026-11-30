"""E-mail module: syntax, MX, SPF, DKIM, DMARC, MTA-STS and optional Gravatar check."""
from __future__ import annotations

import argparse
import hashlib
import re
from typing import Any, Dict, List, Optional

import dns.exception
import requests

from ..core import Module, ModuleError, Result, register
from ..utils import csv_list, http_session, make_resolver, normalize_domain

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
DEFAULT_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "mandrill"]
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org", "yopmail.com",
    "trashmail.com", "throwawaymail.com", "getnada.com", "sharklasers.com", "maildrop.cc", "dispostable.com",
    "fakeinbox.com", "mailnesia.com", "mintemail.com", "spamgourmet.com", "tempmailo.com", "moakt.com",
}


def _txt(resolver, name: str) -> List[str]:
    try:
        answer = resolver.resolve(name, "TXT")
    except dns.exception.DNSException:
        return []
    return ["".join(s.decode("utf-8", "replace") for s in r.strings) for r in answer]


def analyse_spf(records: List[str]) -> Dict[str, Any]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return {"present": False, "assessment": "No SPF record: anyone can spoof this domain more easily"}
    record = spf[0]
    terms = record.split()[1:]
    final = next((t for t in reversed(terms) if t.lstrip("+-~?") == "all"), None)
    lookups = sum(1 for t in terms if re.match(r"^[+\-~?]?(include|a|mx|ptr|exists)\b|^redirect=", t))
    verdicts = {
        "-all": "strict (hard fail)", "~all": "soft fail (monitoring-grade protection)",
        "?all": "neutral (no protection)", "+all": "allows everyone (misconfigured)", "all": "allows everyone (misconfigured)",
    }
    out: Dict[str, Any] = {
        "present": True,
        "record": record,
        "mechanisms": terms,
        "all_policy": verdicts.get(final, "no 'all' mechanism") if final else "no 'all' mechanism",
        "top_level_lookups": lookups,
    }
    if len(spf) > 1:
        out["warning"] = "multiple SPF records (invalid, receivers return permerror)"
    if lookups > 10:
        out.setdefault("warning", "more than 10 DNS-lookup mechanisms (SPF limit)")
    return out


def analyse_dmarc(records: List[str]) -> Dict[str, Any]:
    found = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not found:
        return {"present": False, "assessment": "No DMARC record"}
    tags = {}
    for part in found[0].split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "").lower()
    meaning = {"none": "monitoring only (no enforcement)", "quarantine": "suspicious mail is quarantined", "reject": "unauthenticated mail is rejected"}
    return {
        "present": True,
        "record": found[0],
        "policy": policy or None,
        "policy_meaning": meaning.get(policy, "unknown"),
        "subdomain_policy": tags.get("sp"),
        "percentage": tags.get("pct"),
        "aggregate_reports": tags.get("rua"),
        "forensic_reports": tags.get("ruf"),
    }


@register
class EmailModule(Module):
    name = "email"
    help = "E-mail address / domain intelligence: MX, SPF, DKIM, DMARC, MTA-STS, Gravatar."
    category = "identity"
    in_domain_scan = True
    target_arg = {"metavar": "EMAIL|DOMAIN", "help": "E-mail address(es) or domain(s)", "nargs": "+"}
    defaults = {"dkim_selectors": DEFAULT_SELECTORS, "gravatar": False}
    epilog = "--gravatar sends an MD5 hash of the address to gravatar.com."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--dkim-selectors", dest="dkim_selectors", type=csv_list, metavar="a,b,c",
                            help="DKIM selectors to probe")
        parser.add_argument("--gravatar", dest="gravatar", action="store_true", default=None,
                            help="check whether the address has a Gravatar")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        text = target.strip()
        address: Optional[str] = None
        if "@" in text:
            if not _EMAIL_RE.match(text):
                raise ModuleError(f"Invalid e-mail address: {target!r}")
            address = text
            domain = normalize_domain(text.rpartition("@")[2])
        else:
            domain = normalize_domain(text)

        timeout = float(opts["timeout"])
        resolver = make_resolver(None, timeout)
        if address:
            result.data["address"] = address
            result.data["disposable_domain"] = domain in DISPOSABLE
        result.data["domain"] = domain

        try:
            mx = resolver.resolve(domain, "MX")
            exchanges = sorted((r.preference, r.exchange.to_text().rstrip(".") or ".") for r in mx)
            result.data["mx"] = [{"preference": p, "exchange": e} for p, e in exchanges]
            result.data["accepts_mail"] = not (len(exchanges) == 1 and exchanges[0][1] == ".")
        except dns.exception.DNSException:
            result.data["mx"] = []
            result.data["accepts_mail"] = False

        result.data["spf"] = analyse_spf(_txt(resolver, domain))
        result.data["dmarc"] = analyse_dmarc(_txt(resolver, f"_dmarc.{domain}"))

        selectors = {}
        for selector in opts.get("dkim_selectors") or []:
            records = [r for r in _txt(resolver, f"{selector}._domainkey.{domain}") if "p=" in r or "v=dkim1" in r.lower()]
            if records:
                selectors[selector] = records[0][:200]
        result.data["dkim_selectors_found"] = selectors

        mta_sts = [r for r in _txt(resolver, f"_mta-sts.{domain}") if r.lower().startswith("v=stsv1")]
        tls_rpt = [r for r in _txt(resolver, f"_smtp._tls.{domain}") if r.lower().startswith("v=tlsrptv1")]
        bimi = [r for r in _txt(resolver, f"default._bimi.{domain}") if r.lower().startswith("v=bimi1")]
        result.data["extras"] = {"mta_sts": bool(mta_sts), "tls_rpt": bool(tls_rpt), "bimi": bool(bimi)}

        findings: List[str] = []
        if not result.data["mx"]:
            findings.append("Domain has no MX records")
        if not result.data["spf"]["present"]:
            findings.append("Missing SPF")
        if not result.data["dmarc"]["present"]:
            findings.append("Missing DMARC")
        elif result.data["dmarc"].get("policy") == "none":
            findings.append("DMARC policy is 'none' (monitoring only)")
        if findings:
            result.data["findings"] = findings

        if address and opts.get("gravatar"):
            digest = hashlib.md5(address.lower().encode(), usedforsecurity=False).hexdigest()
            try:
                resp = http_session(opts).head(f"https://www.gravatar.com/avatar/{digest}", params={"d": "404"}, timeout=timeout)
                result.data["gravatar"] = {"exists": resp.status_code == 200,
                                           "profile": f"https://gravatar.com/{digest}" if resp.status_code == 200 else None}
            except requests.RequestException as exc:
                result.errors.append(f"gravatar: {type(exc).__name__}")
