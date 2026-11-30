# OSINT Toolbox

A modular, dependency-light **OSINT toolbox for the command line**. One consistent CLI, one common export system
and per-module configuration for DNS, WHOIS, TLS certificates, IP intelligence, file metadata and a set of extra
reconnaissance tools.

```text
$ osintbox scan example.com -o report.html
[*] dns: example.com
[*] whois: example.com
[*] certs: example.com
...
[+] Saved 8 result(s) to report.html
```

> **Use responsibly.** Only investigate targets you are allowed to investigate and only run active tools
> (`ports`, `dns --axfr`, `subdomains --brute`) against systems you own or have written permission to test.
> Some modules send your queries to third-party services; see [Data sources and privacy](#data-sources-and-privacy).

## Features

| Module | What it does |
| --- | --- |
| `dns` | Record lookups (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, ... or `ALL`), custom resolvers, DNSSEC presence, optional zone-transfer test |
| `whois` | Built-in WHOIS client for domains **and** IPs, follows registry/registrar/RIR referrals, parses dates, age and expiry |
| `certs` | Live TLS certificate (subject, issuer, SANs, key, fingerprints, validity, trust check) + Certificate Transparency search |
| `ip` | Reverse DNS, geolocation + ASN, Shodan InternetDB (ports, CPEs, CVEs), pivot links; accepts IPs or domains |
| `metadata` | Hashes, real file type and embedded metadata: EXIF/GPS, PDF, DOCX/XLSX/PPTX (incl. revision authors), ODF |
| `subdomains` | Passive discovery (crt.sh, HackerTarget) + DNS brute force with wildcard detection |
| `http` | Redirect chain, security-header audit, cookies, technology hints, `robots.txt`/`sitemap.xml`/`security.txt`, favicon hash |
| `ports` | Threaded TCP connect scanner with banner grabbing |
| `email` | MX, SPF, DKIM selectors, DMARC, MTA-STS, TLS-RPT, BIMI, disposable-domain check, optional Gravatar |
| `username` | Profile existence on ~30 public sites (extendable with a JSON file) |
| `github` | Public GitHub profile intelligence: orgs, repos, languages, SSH keys, e-mails seen in commits |
| `wayback` | Archived snapshots and historical URLs (with a list of "interesting" files such as `.sql`, `.env`, `.bak`) |
| `ioc` | Extract IPs, domains, URLs, e-mails, hashes, CVEs, BTC addresses and MACs from files, stdin or text |
| `dorks` | Generate search-engine dorks for domains, people, e-mails and usernames (no requests are sent) |
| `hash` | Hash text or files with many algorithms |
| `defang` | Defang / refang URLs, domains, IPs and e-mails |
| `scan` | Runs the domain modules against a domain and adds a summary |

Cross-cutting features:

* **Common export system**: every module returns the same `Result` structure, so JSON, JSON Lines, CSV, Markdown,
  HTML and plain text export work for all of them.
* **Module configuration**: JSON config file + environment variables + CLI flags, managed with `osintbox config`.
* **Safe by default**: terminal output is sanitised against escape-sequence injection, CSV cells are protected
  against formula injection, the HTML report ships with a strict Content-Security-Policy and escapes everything,
  XML with DTDs/entities is refused, API tokens are masked and the config file is created with mode `0600`.

## Installation

Requires Python 3.9+.

```bash
git clone https://github.com/LinarkDMC/osint-toolbox.git
cd osint-toolbox
python -m venv .venv && source .venv/bin/activate   # optional
pip install -e .            # core
pip install -e ".[all]"     # + Pillow (image metadata) and pypdf (PDF metadata)
```

Run it as `osintbox ...` or `python -m osintbox ...`.

## Quick start

```bash
osintbox modules                              # list modules and their state

osintbox dns example.com                      # default record set
osintbox dns example.com -t A,MX,TXT -n 1.1.1.1
osintbox whois example.com
osintbox whois 8.8.8.8
osintbox certs example.com --ct               # live cert + CT logs
osintbox ip example.com                       # IPs behind a domain
osintbox metadata ./photos -r                 # recursive, finds GPS, authors, software
osintbox subdomains example.com --brute -w words.txt
osintbox http https://example.com
osintbox ports 192.0.2.10 -p 1-1024
osintbox email user@example.com
osintbox username johndoe
osintbox github torvalds
osintbox wayback example.com -m urls
osintbox ioc report.txt --public-only --defang
osintbox dorks example.com -e duckduckgo

osintbox scan example.com -o report.html      # everything for a domain
osintbox scan example.com --skip subdomains,http
```

Most commands accept several targets, which produce several results in a single report:

```bash
osintbox dns example.com example.org -o dns.csv
```

## Exporting results

Add `-o FILE` to any command. The format comes from the extension, or from `-f`:

| Format | Extension | Notes |
| --- | --- | --- |
| JSON | `.json` | Envelope with tool, version, timestamp and all results |
| JSON Lines | `.jsonl` | One result per line, great for pipelines |
| CSV | `.csv` | Long format `module,target,key,value`, formula-injection safe |
| Markdown | `.md` | Ready for notes or issue trackers |
| HTML | `.html` | Self-contained report, light/dark mode, no scripts |
| Text | `.txt` | Same text as the terminal |

```bash
osintbox certs example.com -o certs.json
osintbox whois example.com -o - -f md      # '-' writes to stdout
osintbox dns example.com --json | jq '.results[0].data.records.A'
```

`-q` silences terminal output, `--json` prints JSON to stdout and `--no-color` disables colors (the `NO_COLOR`
environment variable is respected too).

## Configuration

Every module has its own configuration section, plus a `global` section.
Settings are resolved in this order: **CLI flags > environment variables > config file > defaults**.

```bash
osintbox config path                        # where the file lives
osintbox config show                        # effective settings (secrets masked)
osintbox config show dns
osintbox config set dns.record_types A,AAAA,MX
osintbox config set global.timeout 5
osintbox config set github.token ghp_xxx    # or use the GITHUB_TOKEN env var
osintbox config disable ports               # a disabled module refuses to run
osintbox config enable ports
osintbox config unset dns.record_types      # back to the default
osintbox config init                        # write a complete config file to edit by hand
osintbox config reset
```

Environment variables follow `OSINTBOX_<SECTION>_<KEY>`, for example `OSINTBOX_GLOBAL_PROXY=socks5h://127.0.0.1:9050`
or `OSINTBOX_GITHUB_TOKEN=...`. `OSINTBOX_CONFIG` points to a different config file (so does `--config`).

Global settings:

| Key | Default | Description |
| --- | --- | --- |
| `timeout` | `10.0` | Network timeout in seconds |
| `user_agent` | `Mozilla/5.0 (compatible; osintbox/x.y)` | User-Agent for HTTP requests |
| `proxy` | `null` | HTTP(S) proxy URL used by all HTTP requests |
| `threads` | `20` | Worker threads for concurrent modules |
| `verify_tls` | `true` | Verify TLS certificates in HTTP requests |
| `color` | `true` | Colored terminal output |

Each module adds its own keys (run `osintbox config show <module>` to see them) and an `enabled` switch.

## Data sources and privacy

Local-only modules: `metadata`, `ioc`, `dorks`, `hash`, `defang`.
Modules that talk to the target or to DNS/WHOIS servers: `dns`, `whois`, `certs`, `ports`, `http`.
Modules that send data to third parties:

| Module | Service | What is sent |
| --- | --- | --- |
| `certs --ct`, `subdomains` | [crt.sh](https://crt.sh) | the domain |
| `subdomains` | [HackerTarget](https://hackertarget.com) | the domain |
| `ip` | [ipwho.is](https://ipwho.is), [Shodan InternetDB](https://internetdb.shodan.io) | the IP address |
| `email --gravatar` | [Gravatar](https://gravatar.com) | MD5 hash of the address |
| `username` | ~30 public sites | the username |
| `github` | GitHub REST API | the username (and token, if set) |
| `wayback` | [Internet Archive](https://web.archive.org) | the URL or domain |

Disable any of them with `osintbox config disable <module>`; the `ip` module also has `--no-geo` and `--no-internetdb`.

## Writing a module

Modules are small classes. Drop a file into `src/osintbox/modules/`, register it in
`modules/__init__.py`, and the CLI command, `--help`, configuration section, export and `osintbox modules` entry
appear automatically.

```python
from ..core import Module, ModuleError, Result, register


@register
class HelloModule(Module):
    name = "hello"                       # command name and config section
    help = "Say hello to a target."
    category = "demo"
    defaults = {"greeting": "Hello"}     # valid config keys + their defaults

    def add_arguments(self, parser):
        # default=None means "fall back to the configuration value"
        parser.add_argument("--greeting", dest="greeting")

    def run(self, target, opts, result: Result):
        if not target:
            raise ModuleError("Empty target")          # fatal error
        result.data["message"] = f"{opts['greeting']}, {target}!"
        # non-fatal problems: result.errors.append("something went wrong")
```

Set `in_domain_scan = True` and add the name to `SCAN_ORDER` in `cli.py` to include the module in `osintbox scan`.

## Project layout

```text
src/osintbox/
├── cli.py          argument parsing, scan, config commands
├── core.py         Result, Module base class, registry
├── config.py       layered configuration
├── export.py       common export system (json, jsonl, csv, md, html, txt)
├── output.py       terminal rendering
├── utils.py        target parsing, HTTP/DNS helpers
└── modules/        one file per module
tests/              offline test-suite (only talks to localhost)
```

## Development

```bash
pip install -e ".[all,dev]"
pytest
```

The tests never reach the internet: network-facing modules are tested against local servers.

## Limitations

* `username` relies on how sites answer to anonymous requests; expect some false positives and negatives.
* WHOIS output varies by registry and many registries redact personal data (GDPR).
* `ports` is a plain TCP connect scan (no SYN scan, no UDP).
* Legacy Office files (`.doc`, `.xls`, `.ppt`) are detected but their metadata is not parsed yet.

## License

[MIT](LICENSE)
