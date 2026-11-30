"""DNS module: record lookups, DNSSEC presence and an optional AXFR test."""
from __future__ import annotations

import argparse
from typing import Any, Dict, List

import dns.exception
import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone

from ..core import Module, ModuleError, Result, register
from ..utils import csv_list, make_resolver, normalize_domain

DEFAULT_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
EXTENDED_TYPES = DEFAULT_TYPES + ["SRV", "NAPTR", "DNSKEY", "DS", "TLSA", "HINFO", "RP", "LOC"]


def _name(value) -> str:
    text = value.to_text()
    return text.rstrip(".") or "."


def _decode(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def rdata_to_python(rdata) -> Any:
    """Convert a dnspython rdata object to JSON-friendly Python data."""
    rtype = dns.rdatatype.to_text(rdata.rdtype)
    if rtype in ("A", "AAAA"):
        return rdata.address
    if rtype == "MX":
        return {"preference": rdata.preference, "exchange": _name(rdata.exchange)}
    if rtype in ("NS", "CNAME", "PTR", "DNAME"):
        return _name(rdata.target)
    if rtype in ("TXT", "SPF"):
        return "".join(_decode(part) for part in rdata.strings)
    if rtype == "SOA":
        return {
            "mname": _name(rdata.mname),
            "rname": _name(rdata.rname),
            "serial": rdata.serial,
            "refresh": rdata.refresh,
            "retry": rdata.retry,
            "expire": rdata.expire,
            "minimum": rdata.minimum,
        }
    if rtype == "SRV":
        return {
            "priority": rdata.priority,
            "weight": rdata.weight,
            "port": rdata.port,
            "target": _name(rdata.target),
        }
    if rtype == "CAA":
        return {"flags": rdata.flags, "tag": _decode(rdata.tag), "value": _decode(rdata.value)}
    return rdata.to_text()


def _exists(resolver, domain: str, rtype: str) -> bool:
    try:
        resolver.resolve(domain, rtype)
        return True
    except dns.exception.DNSException:
        return False


def try_axfr(resolver, domain: str, nameservers: List[str], timeout: float) -> Dict[str, Any]:
    """Attempt a zone transfer against each nameserver (authorised testing only)."""
    findings: Dict[str, Any] = {}
    for ns in nameservers:
        try:
            ip = resolver.resolve(ns, "A")[0].address
        except dns.exception.DNSException:
            findings[ns] = {"vulnerable": False, "reason": "nameserver did not resolve"}
            continue
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=timeout, lifetime=timeout * 3))
            names = sorted(str(n) for n in zone.nodes.keys())
            findings[ns] = {"vulnerable": True, "names": len(names), "sample": names[:100]}
        except Exception as exc:  # refused, timeout, EOF... all mean "not vulnerable"
            findings[ns] = {"vulnerable": False, "reason": type(exc).__name__}
    return findings


@register
class DnsModule(Module):
    name = "dns"
    help = "Query DNS records, check DNSSEC and optionally test zone transfers."
    category = "domain"
    in_domain_scan = True
    target_arg = {"metavar": "DOMAIN", "help": "Domain name(s) to query", "nargs": "+"}
    defaults = {
        "record_types": DEFAULT_TYPES,
        "nameservers": [],
        "dnssec": True,
        "axfr": False,
    }
    epilog = "Record type 'ALL' queries an extended set (SRV, DNSKEY, DS, TLSA, ...)."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-t", "--types", dest="record_types", type=csv_list, metavar="A,MX,...",
                            help="comma-separated record types (default: %s)" % ",".join(DEFAULT_TYPES))
        parser.add_argument("-n", "--nameserver", dest="nameservers", action="append", metavar="IP",
                            help="resolver to use (repeatable); default: system resolver")
        parser.add_argument("--dnssec", dest="dnssec", action=argparse.BooleanOptionalAction, default=None,
                            help="check for DNSKEY/DS records")
        parser.add_argument("--axfr", dest="axfr", action="store_true", default=None,
                            help="attempt a zone transfer (only against domains you are authorised to test)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        domain = normalize_domain(target)
        raw_types = opts.get("record_types") or DEFAULT_TYPES
        types: List[str] = []
        for item in raw_types:
            rtype = str(item).upper()
            if rtype == "ALL":
                types.extend(EXTENDED_TYPES)
                continue
            try:
                dns.rdatatype.from_text(rtype)
            except Exception:
                raise ModuleError(f"Unknown DNS record type: {rtype}") from None
            types.append(rtype)
        types = list(dict.fromkeys(types))

        resolver = make_resolver(opts.get("nameservers") or None, opts["timeout"])
        records: Dict[str, Any] = {}
        ttls: Dict[str, int] = {}
        for rtype in types:
            try:
                answer = resolver.resolve(domain, rtype)
            except dns.resolver.NXDOMAIN:
                raise ModuleError(f"{domain} does not exist (NXDOMAIN)") from None
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NoNameservers:
                result.errors.append(f"{rtype}: all nameservers failed (SERVFAIL or refused)")
                continue
            except dns.exception.Timeout:
                result.errors.append(f"{rtype}: query timed out")
                continue
            except dns.exception.DNSException as exc:
                result.errors.append(f"{rtype}: {type(exc).__name__}")
                continue
            records[rtype] = [rdata_to_python(r) for r in answer]
            ttls[rtype] = answer.rrset.ttl

        result.data["domain"] = domain
        result.data["resolver"] = list(resolver.nameservers)
        result.data["records"] = records
        result.data["ttl"] = ttls
        if opts.get("dnssec"):
            dnskey = _exists(resolver, domain, "DNSKEY")
            ds = _exists(resolver, domain, "DS")
            result.data["dnssec"] = {"dnskey": dnskey, "ds": ds, "signed": dnskey and ds}
        if opts.get("axfr"):
            result.data["axfr"] = try_axfr(resolver, domain, records.get("NS", []), float(opts["timeout"]))
