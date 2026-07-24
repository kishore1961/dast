## doc_metadata.py — technique #5: document metadata extraction
#
# ACTIVE (downloads the target's published documents). Runs against the doc-flavored URLs
# search_dorking/wayback surfaced (filtered by _patterns.DOC_EXTENSIONS). `exiftool` is
# the Primary (broadest format coverage, including legacy binary Office formats the
# Python fallback doesn't parse); the pure-Python fallback needs zero installs and no new
# deps:
#   - PDF   -> regex over the raw bytes for the /Info dict (/Author /Producer /CreationDate)
#   - OOXML -> stdlib zipfile + xml over docProps/core.xml + docProps/app.xml (.docx/.xlsx/.pptx only —
#              legacy .doc/.xls/.ppt are OLE binary, not handled here; exiftool covers those)
#   - images -> Pillow (already a dependency) EXIF
# Leaks usernames/software-versions/internal-paths -> feeds email_people_osint/ + tech fp.
# See reconnaissance/tools.md technique 5.

from __future__ import annotations

import io
import os
import re
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional

from ..._config import log
from .._patterns import DOC_EXTENSIONS
from ..context import ContentReconContext
from ..models import DocMetadata

NAME = "doc_metadata"
PASSIVE = False  # downloads files — skipped under --only-passive
DEPENDS_ON = ["search_dorking", "wayback"]
TOOLS = ["exiftool", "metagoofil"]

MAX_DOCS = 25  # cap downloads so a huge wayback set doesn't turn into a mass download

_OOXML_EXTENSIONS = (".docx", ".xlsx", ".pptx")
_IMAGE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".tiff")

_OOXML_CORE_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
}
_OOXML_APP_NS = {"": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"}

_PDF_FIELD_PATTERNS = {
    "author": re.compile(rb"/Author\s*\(((?:[^()\\]|\\.)*)\)"),
    "producer": re.compile(rb"/Producer\s*\(((?:[^()\\]|\\.)*)\)"),
    "creator": re.compile(rb"/Creator\s*\(((?:[^()\\]|\\.)*)\)"),
    "creation_date": re.compile(rb"/CreationDate\s*\(((?:[^()\\]|\\.)*)\)"),
    "mod_date": re.compile(rb"/ModDate\s*\(((?:[^()\\]|\\.)*)\)"),
}


def _candidate_doc_urls(ctx: ContentReconContext) -> List[str]:
    """From the combined discovered-URL set, keep those that look like downloadable docs."""
    return [u for u in ctx.get_urls() if u.lower().split("?")[0].endswith(DOC_EXTENSIONS)][:MAX_DOCS]


def _via_exiftool(ctx: ContentReconContext, url: str) -> Optional[DocMetadata]:
    """Primary: download the file, then `exiftool -json <path>` -> DocMetadata."""
    resp = ctx.get(url)
    if resp is None or resp.status_code != 200 or not resp.content:
        return None

    fd, path = tempfile.mkstemp(suffix=os.path.splitext(url.split("?")[0])[1] or ".bin")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(resp.content)
        tr = ctx.registry.run("exiftool", ["-json", path], timeout=20, parse="json")
        ctx.record_request()
    finally:
        if os.path.isfile(path):
            os.remove(path)

    if not tr.ok or not tr.parsed:
        return None
    entry = tr.parsed[0] if isinstance(tr.parsed, list) and tr.parsed else tr.parsed
    if not isinstance(entry, dict):
        return None
    return DocMetadata(
        url=url,
        author=str(entry.get("Author") or entry.get("Creator") or ""),
        software=str(entry.get("Producer") or entry.get("Software") or ""),
        created=str(entry.get("CreateDate") or entry.get("DateTimeOriginal") or ""),
        modified=str(entry.get("ModifyDate") or ""),
    )


def _decode_pdf_string(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be", errors="replace")
        except Exception:
            pass
    return raw.decode("latin-1", errors="replace").replace("\\(", "(").replace("\\)", ")")


def _parse_pdf_info(url: str, data: bytes) -> Optional[DocMetadata]:
    fields: Dict[str, str] = {}
    for key, pattern in _PDF_FIELD_PATTERNS.items():
        m = pattern.search(data)
        if m:
            fields[key] = _decode_pdf_string(m.group(1))
    if not fields:
        return None
    return DocMetadata(
        url=url,
        author=fields.get("author", ""),
        software=fields.get("producer") or fields.get("creator") or "",
        created=fields.get("creation_date", ""),
        modified=fields.get("mod_date", ""),
    )


def _parse_ooxml_core(url: str, data: bytes) -> Optional[DocMetadata]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            if "docProps/core.xml" not in names:
                return None
            root = ET.fromstring(zf.read("docProps/core.xml"))
            author = root.findtext("dc:creator", default="", namespaces=_OOXML_CORE_NS) or ""
            last_modified_by = root.findtext("cp:lastModifiedBy", default="", namespaces=_OOXML_CORE_NS) or ""
            created = root.findtext("dcterms:created", default="", namespaces=_OOXML_CORE_NS) or ""
            modified = root.findtext("dcterms:modified", default="", namespaces=_OOXML_CORE_NS) or ""

            software = ""
            if "docProps/app.xml" in names:
                app_root = ET.fromstring(zf.read("docProps/app.xml"))
                software = app_root.findtext("Application", default="", namespaces=_OOXML_APP_NS) or ""

            if not (author or last_modified_by or software or created):
                return None
            return DocMetadata(
                url=url, author=author or last_modified_by, software=software,
                created=created, modified=modified,
            )
    except (zipfile.BadZipFile, ET.ParseError, KeyError) as e:
        log.debug(f"  OOXML metadata parse failed for {url}: {e}")
        return None


def _parse_image_exif(url: str, data: bytes) -> Optional[DocMetadata]:
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS

        img = Image.open(io.BytesIO(data))
        exif_data = img.getexif()
        if not exif_data:
            return None
        tags = {TAGS.get(k, k): v for k, v in exif_data.items()}
        software = str(tags.get("Software", "") or "")
        author = str(tags.get("Artist", "") or "")
        created = str(tags.get("DateTime", "") or "")
        if not (software or author or created):
            return None
        return DocMetadata(url=url, author=author, software=software, created=created)
    except Exception as e:
        log.debug(f"  Image EXIF parse failed for {url}: {e}")
        return None


def _fetch_and_parse(ctx: ContentReconContext, url: str) -> Optional[DocMetadata]:
    resp = ctx.get(url)
    if resp is None or resp.status_code != 200 or not resp.content:
        return None
    ext = url.lower().split("?")[0]
    data = resp.content
    if ext.endswith(".pdf"):
        return _parse_pdf_info(url, data)
    if ext.endswith(_OOXML_EXTENSIONS):
        return _parse_ooxml_core(url, data)
    if ext.endswith(_IMAGE_EXTENSIONS):
        return _parse_image_exif(url, data)
    # Legacy binary Office formats (.doc/.xls/.ppt) aren't parsed by this fallback —
    # they're OLE compound files, not worth hand-rolling a parser for; exiftool covers
    # them when installed.
    return None


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    candidates = _candidate_doc_urls(ctx)
    if not candidates:
        return {"technique": NAME, "skipped": "no document-like URLs discovered upstream", "docs_examined": 0}

    tool = ctx.registry.choose(NAME)
    docs: List[DocMetadata] = []
    for url in candidates:
        meta = _via_exiftool(ctx, url) if tool == "exiftool" else _fetch_and_parse(ctx, url)
        if meta:
            ctx.add_doc_metadata(meta)
            docs.append(meta)

    return {
        "technique": NAME,
        "tool_used": tool if docs and tool == "exiftool" else ("python-fallback" if docs else tool),
        "docs_examined": len(candidates),
        "metadata": [d.to_dict() for d in docs],
    }
