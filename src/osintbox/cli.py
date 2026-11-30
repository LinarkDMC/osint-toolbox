"""Command-line interface for OSINT Toolbox."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .config import Config, GLOBAL_DEFAULTS, mask_secrets
from .core import ConfigError, ExportError, Module, ModuleError, OsintError, Result, get_modules
from .export import FORMATS, export_results, render
from .output import render_results, supports_color

SCAN_ORDER = ["dns", "whois", "certs", "ip", "subdomains", "http", "email"]
_COMMON_KEYS = {"command", "targets", "output", "format", "json", "quiet", "no_color", "config",
                "verbose", "config_action", "key", "value", "section", "name", "force", "only", "skip"}

log = logging.getLogger("osintbox")


def eprint(message: str) -> None:
    print(message, file=sys.stderr)


def _csv(value: Optional[str]) -> List[str]:
    return [p.strip().lower() for p in (value or "").split(",") if p.strip()]


def build_defaults(modules: Dict[str, Module]) -> Dict[str, Dict[str, Any]]:
    defaults: Dict[str, Dict[str, Any]] = {"global": dict(GLOBAL_DEFAULTS)}
    for name, module in modules.items():
        defaults[name] = module.all_defaults()
    return defaults


def add_common_arguments(parser: argparse.ArgumentParser, sub: bool) -> None:
    """Options accepted both before and after the sub-command."""
    hide = argparse.SUPPRESS if sub else None
    flag = argparse.SUPPRESS if sub else False
    group = parser.add_argument_group("common options")
    group.add_argument("-o", "--output", metavar="FILE", default=hide,
                       help="export results to FILE ('-' = stdout); format from extension or --format")
    group.add_argument("-f", "--format", choices=FORMATS, default=hide, help="export format")
    group.add_argument("--json", action="store_true", default=flag, help="print results as JSON on stdout")
    group.add_argument("-q", "--quiet", action="store_true", default=flag, help="no terminal output besides errors")
    group.add_argument("-v", "--verbose", action="store_true", default=flag, help="debug logging")
    group.add_argument("--no-color", action="store_true", default=flag, help="disable colored output")
    group.add_argument("--timeout", type=float, metavar="SEC", default=hide, help="network timeout in seconds")
    group.add_argument("--config", metavar="PATH", default=hide, help="use this configuration file")


def build_parser(modules: Dict[str, Module]) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osintbox",
        description="OSINT Toolbox: a modular command-line toolkit for open-source intelligence.",
        epilog="Run 'osintbox <command> --help' for details. Use only on targets you are allowed to investigate.",
    )
    parser.add_argument("--version", action="version", version=f"osintbox {__version__}")
    add_common_arguments(parser, sub=False)
    sub = parser.add_subparsers(dest="command", metavar="<command>", title="commands")

    for name, module in modules.items():
        sp = sub.add_parser(name, help=module.help, description=module.help, epilog=module.epilog)
        add_common_arguments(sp, sub=True)
        if module.target_arg:
            sp.add_argument("targets", **module.target_arg)
        module.add_arguments(sp)

    scan = sub.add_parser("scan", help="run all domain modules against a domain and build one report",
                          description="Runs: " + ", ".join(SCAN_ORDER) + ". Module settings come from the config file.")
    add_common_arguments(scan, sub=True)
    scan.add_argument("targets", metavar="DOMAIN", nargs="+", help="domain(s) to investigate")
    scan.add_argument("--only", metavar="a,b", help="run only these modules")
    scan.add_argument("--skip", metavar="a,b", help="skip these modules")

    sub.add_parser("modules", help="list available modules and their status")

    cfg = sub.add_parser("config", help="inspect and change module configuration")
    add_common_arguments(cfg, sub=True)
    actions = cfg.add_subparsers(dest="config_action", metavar="<action>", required=True)
    actions.add_parser("path", help="print the configuration file path")
    show = actions.add_parser("show", help="show effective settings (secrets masked)")
    show.add_argument("section", nargs="?", help="only this section (global or a module name)")
    get = actions.add_parser("get", help="print one value")
    get.add_argument("key", help="SECTION.KEY, e.g. dns.timeout")
    setp = actions.add_parser("set", help="set one value")
    setp.add_argument("key", help="SECTION.KEY, e.g. http.well_known")
    setp.add_argument("value")
    unset = actions.add_parser("unset", help="remove an override (back to default)")
    unset.add_argument("key")
    enable = actions.add_parser("enable", help="enable a module")
    enable.add_argument("name")
    disable = actions.add_parser("disable", help="disable a module")
    disable.add_argument("name")
    init = actions.add_parser("init", help="write a complete configuration file with all defaults")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    actions.add_parser("reset", help="delete all overrides")
    return parser


def configure_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING,
                        format="%(levelname).1s %(message)s", stream=sys.stderr)


def cmd_modules(modules: Dict[str, Module], config: Config) -> int:
    width = max(len(n) for n in modules)
    print(f"{'MODULE'.ljust(width)}  {'STATE':8} {'CATEGORY':9} DESCRIPTION")
    for name, module in modules.items():
        state = "enabled" if config.is_enabled(name) else "disabled"
        print(f"{name.ljust(width)}  {state:8} {module.category:9} {module.help}")
    print("\nAlso: scan (all domain modules), config (settings). Config file:", config.path)
    return 0


def cmd_config(args: argparse.Namespace, config: Config, modules: Dict[str, Module]) -> int:
    action = args.config_action
    if action == "path":
        print(config.path)
    elif action == "show":
        print(json.dumps(config.dump(args.section), indent=2, ensure_ascii=False))
    elif action == "get":
        value = config.get(args.key)
        shown = mask_secrets({args.key.partition(".")[2]: value})[args.key.partition(".")[2]]
        print(json.dumps(shown) if not isinstance(shown, str) else shown)
    elif action == "set":
        value = config.set(args.key, args.value)
        config.save()
        shown = mask_secrets({args.key.partition(".")[2]: value})[args.key.partition(".")[2]]
        print(f"{args.key} = {json.dumps(shown)}")
    elif action == "unset":
        config.unset(args.key)
        config.save()
        print(f"{args.key} reset to default")
    elif action in ("enable", "disable"):
        if args.name not in modules:
            raise ConfigError(f"Unknown module {args.name!r}. Available: {', '.join(modules)}")
        config.set(f"{args.name}.enabled", "true" if action == "enable" else "false")
        config.save()
        print(f"Module '{args.name}' {action}d")
    elif action == "init":
        if config.path.exists() and not args.force:
            raise ConfigError(f"{config.path} already exists (use --force to overwrite)")
        config.fill_with_defaults()
        config.save()
        print(f"Wrote {config.path}")
    elif action == "reset":
        config.reset()
        config.save()
        print("All overrides removed")
    return 0


def _cli_overrides(args: argparse.Namespace) -> Dict[str, Any]:
    return {k: v for k, v in vars(args).items() if k not in _COMMON_KEYS or k == "timeout"}


def _summarize(results: List[Result]) -> Dict[str, Any]:
    by = {r.module: r.data for r in results}
    summary: Dict[str, Any] = {}
    records = by.get("dns", {}).get("records", {})
    whois = by.get("whois", {}).get("summary", {})
    cert = by.get("certs", {}).get("certificate", {})
    http = by.get("http", {})
    email = by.get("email", {})
    candidates = {
        "a_records": records.get("A"),
        "mail_servers": [m["exchange"] for m in records.get("MX", []) if isinstance(m, dict)],
        "nameservers": records.get("NS"),
        "dnssec_signed": by.get("dns", {}).get("dnssec", {}).get("signed"),
        "registrar": whois.get("registrar"),
        "domain_expires": whois.get("expires"),
        "domain_age_days": whois.get("age_days"),
        "tls_issuer": cert.get("issuer_org"),
        "tls_days_remaining": cert.get("days_remaining"),
        "tls_trusted": by.get("certs", {}).get("validation", {}).get("trusted"),
        "subdomains_found": by.get("subdomains", {}).get("total"),
        "http_status": http.get("status"),
        "technologies": http.get("technologies"),
        "missing_security_headers": http.get("security_headers", {}).get("missing"),
        "spf": email.get("spf", {}).get("present"),
        "dmarc": email.get("dmarc", {}).get("present"),
        "mail_findings": email.get("findings"),
    }
    for key, value in candidates.items():
        if value not in (None, [], {}):
            summary[key] = value
    return summary


def run_scan(domain: str, args: argparse.Namespace, config: Config, modules: Dict[str, Module]) -> List[Result]:
    only, skip = _csv(getattr(args, "only", None)), _csv(getattr(args, "skip", None))
    for name in only + skip:
        if name not in SCAN_ORDER:
            raise ConfigError(f"Unknown scan module {name!r}. Available: {', '.join(SCAN_ORDER)}")
    results: List[Result] = []
    overrides = {"timeout": getattr(args, "timeout", None)}
    for name in SCAN_ORDER:
        if (only and name not in only) or name in skip or name not in modules:
            continue
        settings = config.module_settings(name, overrides)
        if not settings.get("enabled", True):
            continue
        if not getattr(args, "quiet", False):
            eprint(f"[*] {name}: {domain}")
        results.append(modules[name].execute(domain, settings))
    summary = Result(module="scan", target=domain, data=_summarize(results))
    return [summary] + results


def emit(results: List[Result], args: argparse.Namespace, config: Config) -> None:
    color = bool(config.section("global")["color"]) and not args.no_color and supports_color(sys.stdout)
    if args.json:
        sys.stdout.write(render(results, "json"))
    elif not args.quiet and args.output != "-":
        print(render_results(results, color))
    if args.output:
        path = export_results(results, args.output, args.format)
        if path != "-" and not args.quiet:
            eprint(f"[+] Saved {len(results)} result(s) to {path}")


def main(argv: Optional[List[str]] = None) -> int:
    modules = get_modules()
    parser = build_parser(modules)
    args = parser.parse_args(argv)
    configure_logging(args.verbose)
    if not args.command:
        parser.print_help()
        return 0

    try:
        config = Config.load(build_defaults(modules), args.config)
        if args.command == "modules":
            return cmd_modules(modules, config)
        if args.command == "config":
            return cmd_config(args, config, modules)

        results: List[Result] = []
        if args.command == "scan":
            for domain in args.targets:
                results.extend(run_scan(domain, args, config, modules))
        else:
            module = modules[args.command]
            settings_cli = _cli_overrides(args)
            targets = args.targets if module.target_arg else [""]
            if not targets:
                targets = [""]
            for target in targets:
                settings = config.module_settings(module.name, settings_cli)
                if not args.quiet and target:
                    eprint(f"[*] {module.name}: {target}")
                results.append(module.execute(target, settings))
        emit(results, args, config)
    except KeyboardInterrupt:
        eprint("\n[!] Interrupted")
        return 130
    except (ConfigError, ExportError, ModuleError, OsintError) as exc:
        eprint(f"error: {exc}")
        return 2
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
