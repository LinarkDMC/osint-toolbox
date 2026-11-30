"""Port scanner module: threaded TCP connect scan with optional banner grabbing."""
from __future__ import annotations

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

from ..core import Module, ModuleError, Result, register
from ..utils import clean_text, split_host_port

TOP_PORTS = [
    20, 21, 22, 23, 25, 26, 53, 67, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 162,
    179, 389, 443, 445, 465, 500, 514, 515, 520, 523, 548, 554, 587, 593, 631, 636, 873, 902, 989, 990, 993,
    995, 1080, 1194, 1433, 1434, 1521, 1701, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128,
    3268, 3306, 3389, 3478, 3690, 4333, 4443, 4444, 4567, 4848, 5000, 5060, 5222, 5432, 5555, 5601, 5672,
    5900, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7001, 7077, 7474, 8000, 8008, 8080, 8081, 8086, 8088,
    8089, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9418, 9999, 10000, 11211, 15672,
    27017, 27018, 50000,
]
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8086, 8088, 8089, 8888, 9000}


def parse_ports(spec: str) -> List[int]:
    """Parse ``top``, ``all`` or specs like ``22,80,8000-8100``."""
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            if "-" in token:
                low, high = (int(x) for x in token.split("-", 1))
                if low > high:
                    low, high = high, low
                ports.update(range(low, high + 1))
            else:
                ports.add(int(token))
        except ValueError:
            raise ModuleError(f"Invalid port specification: {token!r}") from None
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ModuleError("Ports must be between 1 and 65535")
    return sorted(ports)


def _service(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def probe(family: int, ip: str, host: str, port: int, timeout: float, banner: bool) -> Optional[Dict[str, Any]]:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                return None
        except OSError:
            return None
        entry: Dict[str, Any] = {"port": port, "service": _service(port)}
        if banner:
            try:
                if port in HTTP_PORTS:
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", "ignore"))
                data = sock.recv(512)
                if data:
                    first = data.decode("latin-1", "replace").strip().splitlines()
                    entry["banner"] = clean_text(" | ".join(first[:3]))[:200]
            except OSError:
                pass
        return entry


@register
class PortsModule(Module):
    name = "ports"
    help = "TCP connect port scan with optional banner grabbing."
    category = "network"
    target_arg = {"metavar": "HOST", "help": "Host(s) or IP(s) to scan", "nargs": "+"}
    defaults = {"ports": "top", "banner": True, "threads": 100, "timeout": 1.5}
    epilog = "Only scan systems you own or are explicitly authorised to test."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-p", "--ports", dest="ports", metavar="SPEC",
                            help="'top' (default), 'all' or a list such as 22,80,8000-8100")
        parser.add_argument("--banner", dest="banner", action=argparse.BooleanOptionalAction, default=None,
                            help="grab service banners from open ports")
        parser.add_argument("--threads", dest="threads", type=int, metavar="N",
                            help="concurrent connections (default: 100)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        host, _ = split_host_port(target)
        ports = parse_ports(str(opts["ports"]))
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ModuleError(f"Cannot resolve {host}: {exc}") from exc
        infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
        family, ip = infos[0][0], infos[0][4][0]
        timeout = float(opts["timeout"])
        banner = bool(opts.get("banner"))

        with ThreadPoolExecutor(max_workers=max(1, int(opts["threads"]))) as pool:
            outcomes = list(pool.map(lambda p: probe(family, ip, host, p, timeout, banner), ports))
        open_ports = [o for o in outcomes if o]
        result.data.update({
            "host": host,
            "ip": ip,
            "scanned": len(ports),
            "open_count": len(open_ports),
            "open": open_ports,
        })
