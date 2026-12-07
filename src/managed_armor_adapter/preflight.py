"""Pure-stdlib magic-byte inspection, fixed-size overlapping text splitter, and URL batcher.

ZERO third-party document, XML, or image parsing libraries are imported or used here.
All binary document/image parsing is delegated strictly to Google-managed Model Armor
and Google-managed Document AI.
"""

from __future__ import annotations

import io
import math
import re
import zipfile

from managed_armor_adapter.config import Settings

URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)

# Canonical MIME types accepted by Google Cloud Document AI & Model Armor
MIME_BY_TYPE: dict[str, str] = {
    "PDF": "application/pdf",
    "JPEG": "image/jpeg",
    "PNG": "image/png",
    "BMP": "image/bmp",
    "WEBP": "image/webp",
    "GIF": "image/gif",
    "TIFF": "image/tiff",
    "DOCX": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "XLSX": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "PPTX": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "CSV": "text/csv",
    "TEXT": "text/plain",
}

# Model Armor ByteDataType mapping for Path A (Fast Path)
MODEL_ARMOR_BYTE_TYPE: dict[str, str] = {
    "PDF": "PDF",
    "JPEG": "IMAGE",
    "PNG": "IMAGE",
    "BMP": "IMAGE",
    "DOCX": "WORD_DOCUMENT",
    "XLSX": "EXCEL_DOCUMENT",
    "PPTX": "POWERPOINT_DOCUMENT",
    "CSV": "CSV",
}

# Formats natively accepted by Document AI Enterprise OCR (OCR_PROCESSOR)
DOCAI_OCR_TYPES = {"PDF", "JPEG", "PNG", "BMP", "WEBP", "GIF", "TIFF"}

# Standalone image formats (used by Trap #1 visual safety guard when >4 MB or non-JPEG/PNG/BMP)
STANDALONE_IMAGE_TYPES = {"JPEG", "PNG", "BMP", "WEBP", "GIF", "TIFF"}

# Formats natively accepted by Document AI Layout Parser (LAYOUT_PARSER_PROCESSOR)
DOCAI_LAYOUT_TYPES = {"DOCX", "XLSX", "PPTX"}


class PreFlightRejectionError(Exception):
    """Raised when a payload must be rejected fail-closed before calling GCP APIs."""

    def __init__(self, code: str, message: str, http_status: int = 415) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def detect_magic_type(
    data: bytes,
    settings: Settings,
    content_type: str = "",
    filename: str = "",
) -> tuple[str, str]:
    """Identify payload type strictly via magic bytes (never trusting extensions alone).

    For OOXML archives (DOCX/XLSX/PPTX), inspects only the ZIP central directory
    (`infolist`) via Python stdlib without extracting or parsing any XML.
    """
    if not data:
        raise PreFlightRejectionError("EMPTY_PAYLOAD", "Request payload is empty.", http_status=400)

    if data.startswith(b"%PDF-"):
        return "PDF", MIME_BY_TYPE["PDF"]
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG", MIME_BY_TYPE["PNG"]
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG", MIME_BY_TYPE["JPEG"]
    if data.startswith(b"BM"):
        return "BMP", MIME_BY_TYPE["BMP"]
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        return "WEBP", MIME_BY_TYPE["WEBP"]
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF", MIME_BY_TYPE["GIF"]
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF", MIME_BY_TYPE["TIFF"]

    if data.startswith(b"PK\x03\x04"):
        # Inspect ZIP directory entries ONLY (zero extraction, zero XML parsing) + anti-zip-bomb guard
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > settings.max_zip_entries:
                    raise PreFlightRejectionError(
                        "ARCHIVE_BOMB",
                        f"Office archive exceeds maximum entry limit ({settings.max_zip_entries}).",
                        http_status=422,
                    )
                total_uncompressed = 0
                names: set[str] = set()
                for info in infos:
                    # Reject zip-slip traversal paths inside Office containers
                    normalized = info.filename.replace("\\", "/")
                    if normalized.startswith("/") or ".." in normalized.split("/"):
                        raise PreFlightRejectionError(
                            "ZIP_SLIP_DETECTED",
                            "Archive contains disallowed path traversal entry.",
                            http_status=422,
                        )
                    total_uncompressed += info.file_size
                    if total_uncompressed > settings.max_zip_uncompressed_bytes:
                        raise PreFlightRejectionError(
                            "ARCHIVE_BOMB",
                            "Archive exceeds maximum safe uncompressed ceiling.",
                            http_status=422,
                        )
                    names.add(normalized)

                if "word/document.xml" in names:
                    return "DOCX", MIME_BY_TYPE["DOCX"]
                if "xl/workbook.xml" in names:
                    return "XLSX", MIME_BY_TYPE["XLSX"]
                if "ppt/presentation.xml" in names:
                    return "PPTX", MIME_BY_TYPE["PPTX"]
        except PreFlightRejectionError:
            raise
        except zipfile.BadZipFile:
            raise PreFlightRejectionError("CORRUPT_ARCHIVE", "Corrupted ZIP/Office container.", http_status=422)

        raise PreFlightRejectionError(
            "UNSUPPORTED_ARCHIVE",
            "Generic ZIP archives are disallowed in inline sanitization mode.",
            http_status=415,
        )

    # Otherwise must be valid UTF-8 text or CSV (decode full bounded <=10 MiB payload
    # so multi-byte UTF-8 characters are never falsely split across a fixed byte slice)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise PreFlightRejectionError(
            "UNSUPPORTED_BINARY",
            "Unsupported or unrecognized binary file type (fail-closed).",
            http_status=415,
        )

    lower_ct = content_type.lower()
    lower_fn = filename.lower()
    if "csv" in lower_ct or lower_fn.endswith(".csv"):
        return "CSV", MIME_BY_TYPE["CSV"]
    return "TEXT", MIME_BY_TYPE["TEXT"]


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~3.5 chars/token, safe across English & multi-byte UTF-8)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 3.5))


def split_text_fixed_overlap(
    text: str,
    settings: Settings,
    *,
    repeat_header_row: bool = False,
) -> list[tuple[str, str]]:
    """Deterministic ~35-line pure-stdlib text splitter for Google-managed Model Armor calls.

    Enforces BOTH:
      1. <= chunk_max_bytes UTF-8 (well below Model Armor's 0.5 MB SDP limit)
      2. <= chunk_max_tokens (well below Model Armor's 65,536-token PI/RAI/CSAM limit)
    With newline snapping (look-back 1,000 chars), sliding-window overlap (2,048 chars),
    and optional header-row repetition for tabular CSV data.
    """
    if not text or not text.strip():
        return []

    header_prefix = ""
    if repeat_header_row:
        nl_idx = text.find("\n")
        if 0 < nl_idx <= 4096:
            header_prefix = text[: nl_idx + 1]

    max_chars_by_tokens = int(settings.chunk_max_tokens * 3.5)
    if len(text.encode("utf-8")) <= settings.chunk_max_bytes and len(text) <= max_chars_by_tokens:
        return [("text_chunk_0", text)]

    chunks: list[tuple[str, str]] = []
    start = 0
    n = len(text)
    idx = 0
    while start < n:
        prefix = header_prefix if (idx > 0 and header_prefix) else ""
        budget_chars = max(512, max_chars_by_tokens - len(prefix))
        budget_bytes = max(1024, settings.chunk_max_bytes - len(prefix.encode("utf-8")))

        end = min(n, start + budget_chars)
        slice_text = text[start:end]

        while len(slice_text.encode("utf-8")) > budget_bytes and len(slice_text) > 1000:
            shrink = int(len(slice_text) * (budget_bytes / len(slice_text.encode("utf-8"))) * 0.96)
            end = start + max(512, shrink)
            slice_text = text[start:end]

        if end < n:
            nl = slice_text.rfind("\n", max(0, len(slice_text) - 1000))
            if nl > len(slice_text) // 2:
                end = start + nl + 1
                slice_text = text[start:end]

        chunks.append((f"text_chunk_{idx}", prefix + slice_text))
        idx += 1
        if end >= n:
            break
        start = max(start + 1, end - settings.chunk_overlap_chars)

    return chunks


def extract_url_batches(text: str, settings: Settings) -> tuple[int, list[tuple[str, str]]]:
    """Deduplicate all HTTP(S) URLs; if > 256, create parallel 200-URL batches."""
    urls = list(dict.fromkeys(URL_RE.findall(text or "")))
    if len(urls) <= settings.fast_path_max_urls:
        return len(urls), []
    batches: list[tuple[str, str]] = []
    step = settings.url_batch_size
    for i in range(0, len(urls), step):
        batch = urls[i : i + step]
        batches.append((f"url_batch_{i // step}", "URLs to inspect:\n" + "\n".join(batch)))
    return len(urls), batches
