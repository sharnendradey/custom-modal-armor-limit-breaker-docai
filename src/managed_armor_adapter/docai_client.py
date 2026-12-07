"""Async HTTP/2 Google Cloud Document AI v1 client (Enterprise OCR & optional Layout Parser).

Replaces ALL third-party open-source PDF, Office, and image parsing libraries with
Google-managed SLA-backed Document AI APIs (VPC-SC & CMEK compatible).
"""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any, Protocol

import google.auth
import google.auth.transport.requests
import httpx

from managed_armor_adapter.config import Settings
from managed_armor_adapter.models import DocAIExtractionResult


class DocAIExtractionError(Exception):
    """Fail-closed error returned when Google Document AI cannot extract a file."""

    def __init__(self, code: str, message: str, http_status: int = 503) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


class DocumentAIClientProtocol(Protocol):
    async def extract_text(
        self,
        raw_bytes: bytes,
        detected_type: str,
        mime_type: str,
        timeout: float,
    ) -> DocAIExtractionResult: ...

    async def aclose(self) -> None: ...


def _flatten_layout_blocks(blocks: list[dict[str, Any]], out: list[str]) -> None:
    """Recursively flatten Document AI Layout Parser blocks (text, tables, lists) to row-order text."""
    for block in blocks:
        if not isinstance(block, dict):
            continue
        text_block = block.get("textBlock")
        if isinstance(text_block, dict):
            txt = (text_block.get("text") or "").strip()
            if txt:
                out.append(txt)
            sub_blocks = text_block.get("blocks")
            if isinstance(sub_blocks, list):
                _flatten_layout_blocks(sub_blocks, out)

        table_block = block.get("tableBlock")
        if isinstance(table_block, dict):
            for row_group in ("headerRows", "bodyRows"):
                for row in table_block.get(row_group) or []:
                    if not isinstance(row, dict):
                        continue
                    cell_texts: list[str] = []
                    for cell in row.get("cells") or []:
                        if not isinstance(cell, dict):
                            continue
                        cell_parts: list[str] = []
                        _flatten_layout_blocks(cell.get("blocks") or [], cell_parts)
                        cell_texts.append(" ".join(cell_parts).strip())
                    row_line = " | ".join(cell_texts).strip(" |")
                    if row_line:
                        out.append(row_line)

        list_block = block.get("listBlock")
        if isinstance(list_block, dict):
            for entry in list_block.get("listEntries") or []:
                if isinstance(entry, dict):
                    _flatten_layout_blocks(entry.get("blocks") or [], out)


def parse_docai_response(
    processor_kind: str,
    body: dict[str, Any],
    latency_ms: float,
    max_text_bytes: int,
) -> DocAIExtractionResult:
    """Extract normalized UTF-8 text and page count from a Document AI `:process` JSON response."""
    doc = body.get("document") or {}
    pages = doc.get("pages") or []
    page_count = len(pages) if isinstance(pages, list) else 0

    if processor_kind == "LAYOUT_PARSER_PROCESSOR":
        layout = doc.get("documentLayout") or {}
        blocks = layout.get("blocks") or []
        parts: list[str] = []
        if isinstance(blocks, list):
            _flatten_layout_blocks(blocks, parts)
        extracted_text = "\n".join(parts).strip()
        if not extracted_text:
            # Fallback to document.text if present
            extracted_text = (doc.get("text") or "").strip()
        if page_count == 0 and isinstance(blocks, list) and blocks:
            max_end = 0
            for blk in blocks:
                span = blk.get("pageSpan") if isinstance(blk, dict) else None
                if isinstance(span, dict):
                    max_end = max(max_end, int(span.get("pageEnd") or 0))
            page_count = max_end
    else:
        extracted_text = (doc.get("text") or "").strip()

    if len(extracted_text.encode("utf-8")) > max_text_bytes:
        raise DocAIExtractionError(
            "EXTRACTED_TEXT_BOMB",
            f"Document AI extracted text exceeded safe memory bound ({max_text_bytes:,} bytes).",
            http_status=422,
        )

    return DocAIExtractionResult(
        processor_kind=processor_kind,
        extracted_text=extracted_text,
        page_count=page_count,
        latency_ms=round(latency_ms, 2),
    )


class LiveDocumentAIClient:
    """Persistent HTTP/2 REST client calling Google Cloud Document AI v1 via ADC."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        self._auth_req = google.auth.transport.requests.Request()
        self._token_lock = asyncio.Lock()
        self._http = httpx.AsyncClient(
            http2=True,
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
        )

    async def _get_access_token(self) -> str:
        if self._creds.valid and self._creds.token:
            return str(self._creds.token)
        async with self._token_lock:
            if not self._creds.valid or not self._creds.token:
                await asyncio.to_thread(self._creds.refresh, self._auth_req)
            return str(self._creds.token)

    async def extract_text(
        self,
        raw_bytes: bytes,
        detected_type: str,
        mime_type: str,
        timeout: float,
    ) -> DocAIExtractionResult:
        use_layout = detected_type in ("DOCX", "XLSX", "PPTX")
        if use_layout:
            if not self.settings.has_docai_layout:
                raise DocAIExtractionError(
                    "DOCAI_LAYOUT_NOT_CONFIGURED",
                    (
                        f"{detected_type} requires Google Document AI Layout Parser "
                        "(set DOCAI_LAYOUT_PROCESSOR_ID) or route >4 MB Office files to async GCS."
                    ),
                    http_status=503,
                )
            endpoint = self.settings.docai_layout_endpoint
            processor_kind = "LAYOUT_PARSER_PROCESSOR"
            payload: dict[str, Any] = {
                "rawDocument": {
                    "content": base64.b64encode(raw_bytes).decode("ascii"),
                    "mimeType": mime_type,
                },
                "fieldMask": "documentLayout,text",
            }
        else:
            if not self.settings.has_docai_ocr:
                raise DocAIExtractionError(
                    "DOCAI_OCR_NOT_CONFIGURED",
                    "Google Document AI Enterprise OCR processor is not configured (set DOCAI_OCR_PROCESSOR_ID).",
                    http_status=503,
                )
            endpoint = self.settings.docai_ocr_endpoint
            processor_kind = "OCR_PROCESSOR"
            payload = {
                "rawDocument": {
                    "content": base64.b64encode(raw_bytes).decode("ascii"),
                    "mimeType": mime_type,
                },
                "imagelessMode": self.settings.docai_imageless_mode,
                "fieldMask": "text,pages.pageNumber",
                "processOptions": {
                    "ocrConfig": {
                        "enableNativePdfParsing": True,
                    }
                },
            }

        t0 = time.perf_counter()
        try:
            token = await self._get_access_token()
            resp = await self._http.post(
                endpoint,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=max(2.0, timeout),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
        except httpx.TimeoutException:
            raise DocAIExtractionError(
                "DOCAI_TIMEOUT",
                "Google Document AI timed out within synchronous budget (fail-closed).",
                http_status=503,
            )
        except Exception as exc:
            raise DocAIExtractionError(
                "DOCAI_TRANSPORT_ERROR",
                f"Document AI request failed: {exc}",
                http_status=503,
            )

        if resp.status_code >= 400:
            err_body = resp.text[:400]
            err_lower = err_body.lower()
            if "password" in err_lower or "encrypted" in err_lower:
                raise DocAIExtractionError(
                    "ENCRYPTED_DOCUMENT",
                    "Encrypted or password-protected document rejected (fail-closed).",
                    http_status=403,
                )
            if "page" in err_lower and ("limit" in err_lower or "exceed" in err_lower):
                limit_pages = (
                    self.settings.docai_layout_max_sync_pages
                    if processor_kind == "LAYOUT_PARSER_PROCESSOR"
                    else self.settings.docai_max_sync_pages
                )
                mode_label = (
                    "Layout Parser synchronous mode"
                    if processor_kind == "LAYOUT_PARSER_PROCESSOR"
                    else "Enterprise OCR imageless synchronous mode"
                )
                raise DocAIExtractionError(
                    "DOCAI_PAGE_LIMIT_EXCEEDED",
                    (
                        f"Document exceeds Google Document AI {mode_label} limit "
                        f"({limit_pages} pages); offload to asynchronous Cloud Storage "
                        "Document AI batch pipeline (up to 500 pages / 1 GB)."
                    ),
                    http_status=503,
                )
            if resp.status_code == 429:
                raise DocAIExtractionError(
                    "DOCAI_QUOTA_EXCEEDED",
                    "Google Document AI quota exceeded (HTTP 429, fail-closed).",
                    http_status=503,
                )
            if resp.status_code == 400:
                raise DocAIExtractionError(
                    "DOCAI_INVALID_DOCUMENT",
                    "Document AI rejected corrupted or malformed input (fail-closed).",
                    http_status=422,
                )
            raise DocAIExtractionError(
                "DOCAI_HTTP_ERROR",
                f"Document AI returned HTTP {resp.status_code} (fail-closed).",
                http_status=503,
            )

        return parse_docai_response(
            processor_kind=processor_kind,
            body=resp.json(),
            latency_ms=elapsed_ms,
            max_text_bytes=self.settings.max_extracted_text_bytes,
        )

    async def aclose(self) -> None:
        await self._http.aclose()
