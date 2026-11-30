import pytest

from osintbox.core import ModuleError
from osintbox.modules.http_module import favicon_hash, murmur3_32
from osintbox.output import format_tree, sanitize
from osintbox.utils import csv_list, defang, is_ip, normalize_domain, refang, split_host_port


def test_normalize_domain():
    assert normalize_domain("https://Example.COM:8443/path?q=1") == "example.com"
    assert normalize_domain("example.com.") == "example.com"
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    for bad in ("localhost", "-bad.com", "a..com", "1.2.3.4", ""):
        with pytest.raises(ModuleError):
            normalize_domain(bad)


def test_split_host_port():
    assert split_host_port("example.com:8443") == ("example.com", 8443)
    assert split_host_port("https://example.com/x") == ("example.com", 443)
    assert split_host_port("example.com", 443) == ("example.com", 443)
    assert split_host_port("2001:db8::1", 443) == ("2001:db8::1", 443)
    assert split_host_port("[::1]:8080") == ("::1", 8080)
    with pytest.raises(ModuleError):
        split_host_port("example.com:99999")


def test_is_ip_and_csv():
    assert is_ip("1.2.3.4") and is_ip("::1") and not is_ip("example.com")
    assert csv_list("a, b,,c") == ["a", "b", "c"]


def test_defang_refang_roundtrip():
    text = "http://evil.example.com/a and bob@example.org"
    out = defang(text)
    assert "http://" not in out and "[.]" in out and "[@]" in out
    assert refang(out) == text


def test_sanitize_strips_terminal_escapes():
    assert "\x1b" not in sanitize("hi \x1b[31mred\x1b[0m")
    assert "\x1b" not in format_tree({"k": "\x1b]0;pwned\x07"})


def test_format_tree_shapes():
    text = format_tree({"a": 1, "b": [1, 2], "c": [{"x": 1, "y": 2}, {"x": 3}], "d": {}, "e": None})
    assert "a: 1" in text and "b: 1, 2" in text and "- x: 1" in text and "d: -" in text and "e: -" in text


def test_murmur3_reference_values():
    assert murmur3_32(b"") == 0
    assert murmur3_32(b"foo") == -156908512  # same as mmh3.hash("foo")
    assert murmur3_32(b"test") & 0xFFFFFFFF == 0xBA6BD213
    assert isinstance(favicon_hash(b"\x00\x01\x02" * 50), int)
