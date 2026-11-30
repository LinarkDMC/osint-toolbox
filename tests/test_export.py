import csv
import io
import json

from osintbox.core import Result
from osintbox.export import export_results, flatten, infer_format, render


def sample():
    return [
        Result(module="dns", target="example.com",
               data={"records": {"A": ["1.2.3.4"], "MX": [{"preference": 10, "exchange": "mx.example.com"}]}}),
        Result(module="whois", target="<script>alert(1)</script>", data={"note": "=cmd|' /C calc'!A0"},
               errors=["boom"]),
    ]


def test_infer_format():
    assert infer_format("a.csv") == "csv"
    assert infer_format("a.HTML") == "html"
    assert infer_format("a.unknown") == "json"
    assert infer_format("a.csv", "md") == "md"


def test_flatten():
    pairs = dict(flatten({"a": [1, {"b": 2}], "c": {}}))
    assert pairs == {"a[0]": 1, "a[1].b": 2, "c": ""}


def test_json_and_jsonl():
    doc = json.loads(render(sample(), "json"))
    assert doc["tool"] == "osintbox" and len(doc["results"]) == 2
    assert doc["results"][1]["ok"] is False
    lines = render(sample(), "jsonl").strip().splitlines()
    assert len(lines) == 2 and json.loads(lines[0])["module"] == "dns"


def test_csv_is_long_format_and_safe():
    rows = list(csv.reader(io.StringIO(render(sample(), "csv"))))
    assert rows[0] == ["module", "target", "key", "value"]
    assert ["dns", "example.com", "records.A[0]", "1.2.3.4"] in rows
    values = [r[3] for r in rows]
    assert not any(v.startswith("=") for v in values)  # formula injection neutralised


def test_html_escapes_untrusted_data():
    page = render(sample(), "html")
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "Content-Security-Policy" in page


def test_markdown_and_txt():
    assert "## dns: example.com" in render(sample(), "md")
    assert "[dns] example.com" in render(sample(), "txt")


def test_export_writes_file(tmp_path):
    path = export_results(sample(), str(tmp_path / "out" / "report.html"))
    assert (tmp_path / "out" / "report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert path.endswith("report.html")
