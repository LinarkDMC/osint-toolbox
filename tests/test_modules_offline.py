"""Offline tests: nothing here touches the network (only localhost)."""
import datetime as dt
import socket
import ssl
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import pytest

from osintbox.cli import build_defaults, main
from osintbox.config import Config
from osintbox.core import get_modules
from osintbox.modules.ioc import extract
from osintbox.modules.metadata import analyse_file, sniff_type, xml_leaves
from osintbox.modules.ports import parse_ports
from osintbox.modules.whois_module import parse_date, parse_whois, summarize, DOMAIN_ALIASES
from osintbox.modules.email_module import analyse_dmarc, analyse_spf
from osintbox.core import ModuleError


def settings(name, **cli):
    cfg = Config(Path("unused.json"), build_defaults(get_modules()))
    return cfg.module_settings(name, cli)


def run(name, target, **cli):
    return get_modules()[name].execute(target, settings(name, **cli))


# ---------------------------------------------------------------- whois
WHOIS_SAMPLE = """\
% comment
Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2099-08-13T04:00:00Z
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
"""


def test_whois_parse_and_summary():
    fields = parse_whois(WHOIS_SAMPLE)
    summary = summarize(fields, DOMAIN_ALIASES)
    assert summary["registrar"] == "Example Registrar, Inc."
    assert summary["name_servers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert summary["status"] == ["clientTransferProhibited"]


def test_parse_date_variants():
    for text in ("2020-01-02T03:04:05Z", "2020-01-02", "02-Jan-2020", "2020.01.02", "2020-01-02 03:04:05 UTC"):
        assert parse_date(text).year == 2020
    assert parse_date("garbage") is None


# ---------------------------------------------------------------- email
def test_spf_and_dmarc_analysis():
    assert analyse_spf(["v=spf1 include:_spf.google.com -all"])["all_policy"].startswith("strict")
    assert analyse_spf(["v=spf1 +all"])["all_policy"].startswith("allows everyone")
    assert analyse_spf(["something else"])["present"] is False
    dmarc = analyse_dmarc(["v=DMARC1; p=reject; rua=mailto:x@example.com"])
    assert dmarc["policy"] == "reject" and dmarc["aggregate_reports"] == "mailto:x@example.com"
    assert analyse_dmarc([])["present"] is False


# ------------------------------------------------------------------ ioc
def test_ioc_extraction():
    text = ("Contact bob@example.com, visit hxxps://evil[.]example.org/login or 8.8.8.8, 10.0.0.1, "
            "hash d41d8cd98f00b204e9800998ecf8427e, CVE-2021-44228, file report.py and index.html, 10:30:45")
    from osintbox.utils import refang
    found = extract(refang(text))
    assert "bob@example.com" in found["emails"]
    assert "https://evil.example.org/login" in found["urls"]
    assert "evil.example.org" in found["domains"] and "report.py" not in found["domains"]
    assert found["ipv4"] == ["10.0.0.1", "8.8.8.8"]
    assert "ipv6" not in found
    assert found["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert found["cve"] == ["CVE-2021-44228"]
    assert extract(text, public_only=True)["ipv4"] == ["8.8.8.8"]


def test_ioc_module_text_option():
    result = run("ioc", "", text="ping 1.1.1.1 and example.net")
    assert result.ok and result.data["summary"] == {"domains": 1, "ipv4": 1}


# ---------------------------------------------------------------- ports
def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert 443 in parse_ports("top")
    for bad in ("0", "70000", "abc"):
        with pytest.raises(ModuleError):
            parse_ports(bad)


def test_port_scan_localhost_finds_listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        conn.sendall(b"220 test banner\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    result = run("ports", "127.0.0.1", ports=f"{port},{port + 1 if port < 65535 else port - 1}")
    server.close()
    assert result.ok
    assert result.data["open_count"] == 1
    assert result.data["open"][0]["port"] == port
    assert "220 test banner" in result.data["open"][0]["banner"]


# ------------------------------------------------------------- metadata
def make_docx(path):
    core = (b'<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
            b'<dc:creator>Alice Example</dc:creator><cp:lastModifiedBy>Bob Example</cp:lastModifiedBy>'
            b'<dcterms:created>2024-01-01T10:00:00Z</dcterms:created></cp:coreProperties>')
    app = (b'<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           b'<Application>Microsoft Office Word</Application><Company>ACME</Company></Properties>')
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
        z.writestr("word/document.xml", b'<w:document xmlns:w="x"><w:ins w:author="Carol Reviewer"/></w:document>')


def test_metadata_docx(tmp_path):
    path = tmp_path / "report.docx"
    make_docx(path)
    entry = analyse_file(path)
    assert entry["detected_type"] == "application/zip"
    high = entry["highlights"]
    assert high["author"] == "Alice Example" and high["last_modified_by"] == "Bob Example"
    assert high["software"] == "Microsoft Office Word" and high["company"] == "ACME"
    assert high["revision_authors"] == ["Carol Reviewer"]
    assert len(entry["hashes"]["sha256"]) == 64


def test_metadata_refuses_xml_entities():
    with pytest.raises(ModuleError):
        xml_leaves(b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


def test_metadata_image_gps(tmp_path):
    PIL = pytest.importorskip("PIL.Image")
    from PIL import Image
    img = Image.new("RGB", (4, 4))
    exif = Image.Exif()
    exif[0x010F] = "TestMake"
    exif[0x0110] = "TestModel"
    exif[0x013B] = "Jane Photographer"
    exif[0x8825] = {1: "N", 2: (40.0, 26.0, 46.0), 3: "W", 4: (79.0, 58.0, 56.0)}
    path = tmp_path / "photo.jpg"
    img.save(path, exif=exif)
    entry = analyse_file(path)
    assert entry["highlights"]["device"] == "TestMake TestModel"
    assert entry["highlights"]["author"] == "Jane Photographer"
    gps = entry["metadata"]["gps"]
    assert abs(gps["latitude"] - 40.446111) < 1e-4 and abs(gps["longitude"] + 79.982222) < 1e-4


def test_metadata_directory_summary(tmp_path):
    make_docx(tmp_path / "a.docx")
    (tmp_path / "b.txt").write_text("hello")
    result = run("metadata", str(tmp_path))
    assert result.ok and result.data["summary"]["files_analysed"] == 2
    assert "Alice Example" in result.data["summary"]["people"]


def test_sniff_type():
    assert sniff_type(b"%PDF-1.7") == "application/pdf"
    assert sniff_type(b"RIFF\x00\x00\x00\x00WEBP") == "image/webp"
    assert sniff_type(b"hello") == "unknown"


# ---------------------------------------------------------- certificates
def test_certs_against_local_self_signed_server(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]

    def serve():
        for _ in range(2):  # one unverified + one verifying handshake
            try:
                conn, _ = server.accept()
                with context.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    result = run("certs", f"127.0.0.1:{port}")
    server.close()
    assert result.ok, result.errors
    info = result.data["certificate"]
    assert info["common_name"] == "localhost" and info["self_signed"] is True
    assert info["public_key"] == {"type": "RSA", "bits": 2048}
    assert info["alt_names"] == ["localhost"] and 85 <= info["days_remaining"] <= 90
    assert result.data["validation"]["trusted"] is False


# ----------------------------------------------------------------- misc
def test_hash_defang_dorks_modules():
    assert run("hash", "abc", algorithms=["md5"]).data["hashes"]["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert run("defang", "http://a.example.com").data["output"] == "hxxp://a[.]example[.]com"
    dorks = run("dorks", "example.com")
    assert dorks.data["kind"] == "domain" and "site%3Aexample.com" in dorks.data["dorks"][0]["url"]
    assert run("dorks", "jane@example.com").data["kind"] == "email"


def test_disabled_module_refuses():
    result = get_modules()["hash"].execute("x", {**settings("hash"), "enabled": False})
    assert not result.ok and "disabled" in result.errors[0]


def test_cli_end_to_end_export(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = main(["--config", str(tmp_path / "cfg.json"), "hash", "abc", "-a", "sha256", "-o", str(out), "-q"])
    assert code == 0 and out.exists()
    code = main(["--config", str(tmp_path / "cfg.json"), "config", "set", "hash.algorithms", "md5"])
    assert code == 0
    code = main(["--config", str(tmp_path / "cfg.json"), "config", "disable", "hash"])
    assert code == 0
    assert main(["--config", str(tmp_path / "cfg.json"), "hash", "abc", "-q"]) == 1
    assert main(["--config", str(tmp_path / "cfg.json"), "config", "set", "hash.bogus", "1"]) == 2


# ------------------------------------------------------------------ http
def test_http_module_against_local_server():
    import http.server

    page = (b"<html><head><title> Test  Page </title><meta name='generator' content='WordPress 6.5'>"
            b"<link rel='icon' href='/fav.ico'></head><body><script src='/wp-content/x.js'></script></body></html>")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/old":
                self.send_response(301)
                self.send_header("Location", "/")
                self.end_headers()
            elif self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "TestServer/1.0")
                self.send_header("Set-Cookie", "sid=abc; HttpOnly")
                self.end_headers()
                self.wfile.write(page)
            elif self.path == "/fav.ico":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"\x00\x01icon-bytes" * 10)
            elif self.path == "/robots.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /secret\nSitemap: http://x/sitemap.xml\n")
            else:
                self.send_response(404)
                self.end_headers()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        result = run("http", f"http://127.0.0.1:{httpd.server_address[1]}/old")
    finally:
        httpd.shutdown()
    assert result.ok, result.errors
    data = result.data
    assert [hop["status"] for hop in data["redirect_chain"]] == [301, 200]
    assert data["title"] == "Test Page"
    assert {"WordPress", "WordPress 6.5"} <= set(data["technologies"]), data["technologies"]
    assert any("TestServer/1.0" in t for t in data["technologies"])
    assert data["cookies"] == [{"name": "sid", "secure": False, "httponly": True, "samesite": None}]
    assert "Content-Security-Policy" in data["security_headers"]["missing"]
    assert data["well_known"]["robots.txt"]["disallow"] == ["/secret"]
    assert data["well_known"]["sitemap.xml"] == "not found"
    assert data["favicon"]["shodan_query"].startswith("http.favicon.hash:")
    assert data["notice"].startswith("The final URL")
