"""Metadata module: hashes, file type and embedded metadata (EXIF, PDF, Office, ODF)."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import mimetypes
import os
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core import Module, ModuleError, Result, register

_MAX_XML = 2_000_000

_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"II*\x00", "image/tiff"),
    (b"MM\x00*", "image/tiff"),
    (b"BM", "image/bmp"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"),
    (b"ID3", "audio/mpeg"),
    (b"\x7fELF", "application/x-elf"),
    (b"MZ", "application/x-dosexec"),
    (b"Rar!", "application/x-rar"),
    (b"7z\xbc\xaf", "application/x-7z-compressed"),
    (b"\x1f\x8b", "application/gzip"),
]


def sniff_type(head: bytes) -> str:
    """Detect a file type from its magic bytes."""
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "image/webp"
    for magic, mime in _SIGNATURES:
        if head.startswith(magic):
            return mime
    return "unknown"


def _hashes(path: Path) -> Dict[str, str]:
    digests = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
    }
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def _iso(timestamp: float) -> str:
    return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ XML
def xml_leaves(data: bytes) -> Dict[str, Any]:
    """Parse a metadata XML part into ``{local_tag: text}`` (DTDs are refused)."""
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ModuleError("XML containing a DTD or entities was refused")
    root = ET.fromstring(data)
    out: Dict[str, Any] = {}
    for element in root.iter():
        if element is root or len(element):
            continue
        text = (element.text or "").strip()
        if not text:
            continue
        tag = element.tag.rsplit("}", 1)[-1]
        if tag in out:
            if not isinstance(out[tag], list):
                out[tag] = [out[tag]]
            out[tag].append(text)
        else:
            out[tag] = text
    return out


def _read_part(archive: zipfile.ZipFile, name: str) -> Optional[bytes]:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > _MAX_XML:
        return None
    return archive.read(name)


def _archive_metadata(path: Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    meta: Dict[str, Any] = {}
    highlights: Dict[str, Any] = {}
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return {"note": "not a valid ZIP container"}, highlights
    with archive:
        names = archive.namelist()
        meta["entries"] = len(names)
        if "docProps/core.xml" in names:
            kind = "docx" if any(n.startswith("word/") for n in names) else (
                "xlsx" if any(n.startswith("xl/") for n in names) else (
                    "pptx" if any(n.startswith("ppt/") for n in names) else "ooxml"))
            meta["format"] = kind
            for part, key in (("docProps/core.xml", "core"), ("docProps/app.xml", "app")):
                blob = _read_part(archive, part)
                if blob:
                    try:
                        meta[key] = xml_leaves(blob)
                    except (ET.ParseError, ModuleError) as exc:
                        meta[key] = {"error": str(exc)}
            authors = set()
            for part in ("word/comments.xml", "word/document.xml"):
                blob = _read_part(archive, part)
                if blob:
                    authors.update(m.decode("utf-8", "replace") for m in re.findall(rb'w:author="([^"]*)"', blob))
            if authors:
                meta["revision_authors"] = sorted(authors)
            core, app = meta.get("core", {}), meta.get("app", {})
            highlights = _compact({
                "author": core.get("creator"),
                "last_modified_by": core.get("lastModifiedBy"),
                "software": app.get("Application"),
                "company": app.get("Company"),
                "created": core.get("created"),
                "modified": core.get("modified"),
                "revision_authors": meta.get("revision_authors"),
            })
        elif "meta.xml" in names and "mimetype" in names:
            meta["format"] = "odf"
            blob = _read_part(archive, "meta.xml")
            if blob:
                try:
                    meta["meta"] = xml_leaves(blob)
                except (ET.ParseError, ModuleError) as exc:
                    meta["meta"] = {"error": str(exc)}
            odf = meta.get("meta", {})
            highlights = _compact({
                "author": odf.get("creator") or odf.get("initial-creator"),
                "software": odf.get("generator"),
                "created": odf.get("creation-date"),
                "modified": odf.get("date"),
            })
        else:
            meta["format"] = "zip"
            meta["contents"] = names[:25]
    return meta, highlights


# ----------------------------------------------------------------- PDF
_PDF_KEYS = ("Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate")


def _pdf_metadata(path: Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    info: Dict[str, str] = {}
    meta: Dict[str, Any] = {}
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(path))
        meta["encrypted"] = bool(reader.is_encrypted)
        try:
            meta["pages"] = len(reader.pages)
        except Exception:
            meta["pages"] = "unknown (encrypted?)"
        for key, value in (reader.metadata or {}).items():
            info[str(key).lstrip("/")] = str(value)
    except ImportError:
        meta["note"] = "pypdf not installed; using a basic fallback (pip install osint-toolbox[pdf])"
        blob = path.read_bytes()[:5_000_000]
        pattern = rb"/(" + b"|".join(k.encode() for k in _PDF_KEYS) + rb")\s*\((.*?)(?<!\\)\)"
        for key, value in re.findall(pattern, blob, flags=re.DOTALL):
            info[key.decode()] = value.decode("latin-1", "replace")[:300]
    except Exception as exc:  # corrupt or unsupported PDF
        meta["error"] = f"{type(exc).__name__}: {exc}"
    meta["info"] = info
    highlights = _compact({
        "author": info.get("Author"),
        "software": info.get("Producer") or info.get("Creator"),
        "created": info.get("CreationDate"),
        "modified": info.get("ModDate"),
    })
    return meta, highlights


# ---------------------------------------------------------------- images
def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        text = value.decode("utf-8", "ignore").strip("\x00 ")
        return text if text and text.isprintable() and len(text) <= 200 else f"<{len(value)} bytes>"
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    try:
        number = float(value)
        return round(number, 6) if number == number else None
    except (TypeError, ValueError, ZeroDivisionError):
        return str(value)


def _to_degrees(values, ref) -> Optional[float]:
    try:
        d, m, s = (float(x) for x in values)
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    degrees = d + m / 60 + s / 3600
    if isinstance(ref, bytes):
        ref = ref.decode("ascii", "ignore")
    return round(-degrees if ref in ("S", "W") else degrees, 6)


def _image_metadata(path: Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    try:
        from PIL import ExifTags, Image
    except ImportError:
        return {"note": "Pillow not installed (pip install osint-toolbox[images])"}, {}
    meta: Dict[str, Any] = {}
    highlights: Dict[str, Any] = {}
    try:
        with Image.open(path) as image:
            meta.update({"format": image.format, "mode": image.mode, "width": image.width, "height": image.height})
            exif = image.getexif()
            tags: Dict[str, Any] = {}
            for tag_id, value in exif.items():
                tags[ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")] = _jsonable(value)
            try:
                for tag_id, value in exif.get_ifd(0x8769).items():  # Exif sub-IFD
                    tags[ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")] = _jsonable(value)
            except Exception:
                pass
            if tags:
                meta["exif"] = tags
            gps: Dict[str, Any] = {}
            try:
                raw_gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in exif.get_ifd(0x8825).items()}
            except Exception:
                raw_gps = {}
            if raw_gps:
                lat = _to_degrees(raw_gps.get("GPSLatitude"), raw_gps.get("GPSLatitudeRef"))
                lon = _to_degrees(raw_gps.get("GPSLongitude"), raw_gps.get("GPSLongitudeRef"))
                if lat is not None and lon is not None:
                    gps = {"latitude": lat, "longitude": lon,
                           "map": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}"}
                if "GPSAltitude" in raw_gps:
                    gps["altitude_m"] = _jsonable(raw_gps["GPSAltitude"])
                if gps:
                    meta["gps"] = gps
            text = {k: v for k, v in image.info.items() if isinstance(v, str) and len(v) < 1000}
            if text:
                meta["embedded_text"] = text
            device = " ".join(str(tags[k]) for k in ("Make", "Model") if tags.get(k))
            highlights = _compact({
                "author": tags.get("Artist"),
                "software": tags.get("Software"),
                "device": device or None,
                "taken": tags.get("DateTimeOriginal") or tags.get("DateTime"),
                "gps": gps or None,
            })
    except Exception as exc:
        meta["error"] = f"{type(exc).__name__}: {exc}"
    return meta, highlights


def _compact(data: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in data.items() if v not in (None, "", [], {})}


def analyse_file(path: Path) -> Dict[str, Any]:
    """Collect all available metadata for a single file."""
    stat = path.stat()
    with open(path, "rb") as handle:
        head = handle.read(16)
    detected = sniff_type(head)
    entry: Dict[str, Any] = {
        "path": str(path),
        "size_bytes": stat.st_size,
        "modified": _iso(stat.st_mtime),
        "changed_or_created": _iso(stat.st_ctime),
        "extension_mime": mimetypes.guess_type(path.name)[0] or "unknown",
        "detected_type": detected,
        "hashes": _hashes(path),
    }
    meta: Dict[str, Any] = {}
    highlights: Dict[str, Any] = {}
    try:
        if detected.startswith("image/"):
            meta, highlights = _image_metadata(path)
        elif detected == "application/pdf":
            meta, highlights = _pdf_metadata(path)
        elif detected == "application/zip":
            meta, highlights = _archive_metadata(path)
        elif detected == "application/x-ole-storage":
            meta = {"note": "legacy Office (OLE) files are not parsed yet"}
    except (OSError, ModuleError) as exc:
        meta = {"error": str(exc)}
    if meta:
        entry["metadata"] = meta
    if highlights:
        entry["highlights"] = highlights
    return entry


@register
class MetadataModule(Module):
    name = "metadata"
    help = "Extract hashes and embedded metadata from files (EXIF/GPS, PDF, Office, ODF)."
    category = "files"
    target_arg = {"metavar": "PATH", "help": "File(s) or directory(ies) to analyse", "nargs": "+"}
    defaults = {"recursive": False, "max_files": 500}
    epilog = "Files are only read locally. Image and PDF support needs Pillow / pypdf (optional extras)."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-r", "--recursive", dest="recursive", action="store_true", default=None,
                            help="descend into sub-directories")
        parser.add_argument("--max-files", dest="max_files", type=int, metavar="N",
                            help="maximum number of files to analyse per directory")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        root = Path(target).expanduser()
        if not root.exists():
            raise ModuleError(f"Path does not exist: {target}")
        limit = int(opts["max_files"])
        files: List[Path] = []
        if root.is_file():
            files = [root]
        else:
            for current, dirs, names in os.walk(root):
                files.extend(Path(current) / name for name in sorted(names))
                if not opts.get("recursive"):
                    break
                dirs.sort()
                if len(files) >= limit:
                    break
            if len(files) > limit:
                result.errors.append(f"Only the first {limit} files were analysed (--max-files)")
                files = files[:limit]

        entries, authors, software, devices = [], set(), set(), set()
        with_gps = 0
        for path in files:
            if path.is_symlink() or not path.is_file():
                continue
            try:
                entry = analyse_file(path)
            except OSError as exc:
                result.errors.append(f"{path}: {exc}")
                continue
            entries.append(entry)
            high = entry.get("highlights", {})
            for key, bucket in (("author", authors), ("last_modified_by", authors),
                                ("software", software), ("device", devices)):
                if high.get(key):
                    bucket.add(str(high[key]))
            bucket_extra = high.get("revision_authors") or []
            authors.update(map(str, bucket_extra))
            if high.get("gps"):
                with_gps += 1
        result.data["summary"] = _compact({
            "files_analysed": len(entries),
            "files_with_gps": with_gps or None,
            "people": sorted(authors),
            "software": sorted(software),
            "devices": sorted(devices),
        })
        result.data["files"] = entries
