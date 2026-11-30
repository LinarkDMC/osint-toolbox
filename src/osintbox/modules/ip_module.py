"""IP information module: reverse DNS, geolocation/ASN and exposed-services data."""
from __future__ import annotations

import argparse
import ipaddress
from typing import Any, Dict, List

import dns.exception

from ..core import Module, ModuleError, Result, register
from ..utils import get_json, http_session, is_ip, make_resolver, normalize_domain, resolve_host


def _pivots(ip: str) -> Dict[str, str]:
    return {
        "shodan": f"https://www.shodan.io/host/{ip}",
        "censys": f"https://search.censys.io/hosts/{ip}",
        "virustotal": f"https://www.virustotal.com/gui/ip-address/{ip}",
        "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
        "alienvault_otx": f"https://otx.alienvault.com/indicator/ip/{ip}",
        "greynoise": f"https://www.greynoise.io/viz/ip/{ip}",
    }


@register
class IpModule(Module):
    name = "ip"
    help = "Information about an IP address (or the IPs behind a domain)."
    category = "network"
    in_domain_scan = True
    target_arg = {"metavar": "IP|DOMAIN", "help": "IP address(es) or domain(s)", "nargs": "+"}
    defaults = {"geo": True, "internetdb": True, "reverse": True, "max_ips": 3}
    epilog = ("Online lookups: ipwho.is (geo/ASN) and internetdb.shodan.io (open ports, CPEs, CVEs). "
              "Disable them with --no-geo / --no-internetdb.")

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--geo", dest="geo", action=argparse.BooleanOptionalAction, default=None,
                            help="geolocation and ASN lookup via ipwho.is")
        parser.add_argument("--internetdb", dest="internetdb", action=argparse.BooleanOptionalAction, default=None,
                            help="Shodan InternetDB lookup (no API key needed)")
        parser.add_argument("--reverse", dest="reverse", action=argparse.BooleanOptionalAction, default=None,
                            help="reverse DNS (PTR) lookup")
        parser.add_argument("--max-ips", dest="max_ips", type=int, metavar="N",
                            help="maximum IPs to analyse when the target is a domain")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        timeout = float(opts["timeout"])
        resolver = make_resolver(None, timeout)
        text = target.strip()
        if is_ip(text):
            ips = [str(ipaddress.ip_address(text.strip("[]")))]
        else:
            domain = normalize_domain(text)
            ips = resolve_host(resolver, domain)
            if not ips:
                raise ModuleError(f"{domain} does not resolve to any IP address")
            result.data["resolved_from"] = domain
            ips = ips[: max(1, int(opts["max_ips"]))]

        session = http_session(opts)
        reports: List[Dict[str, Any]] = []
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            report: Dict[str, Any] = {
                "ip": ip,
                "version": addr.version,
                "is_global": addr.is_global,
                "is_private": addr.is_private,
                "is_loopback": addr.is_loopback,
                "is_multicast": addr.is_multicast,
                "is_reserved": addr.is_reserved,
            }
            if opts.get("reverse"):
                try:
                    answer = resolver.resolve(addr.reverse_pointer, "PTR")
                    report["reverse_dns"] = sorted(r.target.to_text().rstrip(".") for r in answer)
                except dns.exception.DNSException:
                    report["reverse_dns"] = []
            if addr.is_global:
                if opts.get("geo"):
                    self._geo(session, ip, timeout, report, result)
                if opts.get("internetdb"):
                    self._internetdb(session, ip, timeout, report, result)
                report["pivot_links"] = _pivots(ip)
            reports.append(report)
        result.data["ips"] = reports

    @staticmethod
    def _geo(session, ip: str, timeout: float, report: Dict[str, Any], result: Result) -> None:
        try:
            data = get_json(session, f"https://ipwho.is/{ip}", timeout)
        except ModuleError as exc:
            result.errors.append(f"{ip}: geolocation: {exc}")
            return
        if not isinstance(data, dict) or not data.get("success", False):
            message = data.get("message", "lookup failed") if isinstance(data, dict) else "lookup failed"
            result.errors.append(f"{ip}: geolocation: {message}")
            return
        lat, lon = data.get("latitude"), data.get("longitude")
        report["geolocation"] = {
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": lat,
            "longitude": lon,
            "timezone": (data.get("timezone") or {}).get("id"),
        }
        if lat is not None and lon is not None:
            report["geolocation"]["map"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=10/{lat}/{lon}"
        conn = data.get("connection") or {}
        report["network"] = {
            "asn": conn.get("asn"),
            "organization": conn.get("org"),
            "isp": conn.get("isp"),
            "domain": conn.get("domain"),
        }

    @staticmethod
    def _internetdb(session, ip: str, timeout: float, report: Dict[str, Any], result: Result) -> None:
        try:
            data = get_json(session, f"https://internetdb.shodan.io/{ip}", timeout, allow_status=(404,))
        except ModuleError as exc:
            result.errors.append(f"{ip}: internetdb: {exc}")
            return
        if data is None:
            report["internetdb"] = {"note": "no information indexed for this IP"}
            return
        report["internetdb"] = {
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "tags": data.get("tags", []),
            "cpes": data.get("cpes", []),
            "vulns": data.get("vulns", []),
        }
