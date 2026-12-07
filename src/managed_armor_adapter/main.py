"""FastAPI entrypoint for Option 2: Managed-First Thin Adapter (Document AI + Model Armor).

100% drop-in compatible with Apigee X ServiceCallout + Zero-JS EV-ExtractVerdict headers.
Zero third-party PDF, Office, or image parsing libraries.
"""

from __future__ import annotations

import base64
import json
import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from managed_armor_adapter.config import Settings, get_settings
from managed_armor_adapter.docai_client import DocumentAIClientProtocol, LiveDocumentAIClient
from managed_armor_adapter.engine import ManagedSanitizationEngine
from managed_armor_adapter.model_armor_client import LiveModelArmorClient, ModelArmorClientProtocol
from managed_armor_adapter.models import SanitizationReport
from managed_armor_adapter.security import (
    SecurityHeadersMiddleware,
    TokenBucketRateLimiter,
    sanitize_filename,
    verify_gateway_auth,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("managed_armor_adapter")


async def _read_body_bounded(request: Request, max_bytes: int) -> bytes:
    """Stream request body into RAM while strictly enforcing the 10 MiB Apigee inline cap."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds maximum inline limit ({max_bytes:,} bytes).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _header_safe(value: str, max_len: int = 180) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in value)
    return " ".join(cleaned.split())[:max_len]


def create_app(
    settings: Settings | None = None,
    armor_client_override: ModelArmorClientProtocol | None = None,
    docai_client_override: DocumentAIClientProtocol | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    rate_limiter = TokenBucketRateLimiter(max_per_minute=cfg.rate_limit_rpm)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        armor_client = armor_client_override or LiveModelArmorClient(cfg)
        docai_client = docai_client_override or LiveDocumentAIClient(cfg)
        app.state.engine = ManagedSanitizationEngine(cfg, armor_client, docai_client)
        app.state.armor_client = armor_client
        app.state.docai_client = docai_client
        yield
        if armor_client_override is None:
            await armor_client.aclose()
        if docai_client_override is None:
            await docai_client.aclose()

    app = FastAPI(
        title="Apigee Model Armor Managed-First Thin Adapter (Option 2 — Zero OSS Parsers)",
        version="1.0.0",
        docs_url=None if cfg.environment == "production" else "/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "mode": "OPTION_2_MANAGED_FIRST_ZERO_OSS_PARSERS",
            "model_armor_template": cfg.template_resource,
            "docai_ocr_configured": str(cfg.has_docai_ocr).lower(),
            "docai_layout_configured": str(cfg.has_docai_layout).lower(),
            "max_payload_mb": str(cfg.max_payload_bytes // (1024 * 1024)),
        }

    @app.post("/v1/sanitize")
    async def sanitize_payload(request: Request) -> JSONResponse:
        # 1. Authenticate + per-caller rate limit
        verify_gateway_auth(request, cfg.gateway_api_key, cfg.environment)
        caller_key = request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        rate_limiter.check(caller_key)

        corr_id = _header_safe(request.headers.get("X-Correlation-Id") or str(uuid.uuid4()), 64)
        content_type = (request.headers.get("Content-Type") or "application/octet-stream").lower()
        filename = sanitize_filename(request.headers.get("X-Filename") or "uploaded_payload")
        prompt_text: str | None = None

        budget_seconds = cfg.internal_budget_seconds
        raw_budget_ms = request.headers.get("X-Apigee-Timeout-Budget-Ms")
        if raw_budget_ms and raw_budget_ms.isdigit():
            budget_seconds = min(cfg.internal_budget_seconds, max(2.0, int(raw_budget_ms) / 1000.0))

        # 2. Read payload safely (supports raw binary passthrough, multipart/form-data, Base64 JSON)
        if content_type.startswith("multipart/form-data"):
            form = await request.form()
            upload = form.get("file")
            raw_prompt = form.get("prompt")
            if isinstance(raw_prompt, str) and raw_prompt.strip():
                prompt_text = raw_prompt
            if upload is not None and hasattr(upload, "read"):
                raw_bytes = await upload.read(cfg.max_payload_bytes + 1)
                if len(raw_bytes) > cfg.max_payload_bytes:
                    raise HTTPException(status_code=413, detail="Uploaded file exceeds 10 MiB inline limit.")
                filename = sanitize_filename(getattr(upload, "filename", None) or filename)
                content_type = (getattr(upload, "content_type", None) or content_type).lower()
            elif prompt_text:
                raw_bytes = prompt_text.encode("utf-8")
                prompt_text = None
                content_type = "text/plain"
            else:
                raise HTTPException(status_code=400, detail="Multipart request must include 'file' or 'prompt'.")

        elif content_type.startswith("application/json"):
            body_bytes = await _read_body_bounded(request, cfg.max_payload_bytes)
            try:
                data = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid JSON payload.")
            if not isinstance(data, dict):
                raise HTTPException(status_code=400, detail="JSON payload must be an object.")

            filename = sanitize_filename(data.get("filename") or filename)
            if isinstance(data.get("text"), str) and data["text"].strip():
                prompt_text = data["text"]

            if isinstance(data.get("content_base64"), str) and data["content_base64"].strip():
                try:
                    raw_bytes = base64.b64decode(data["content_base64"], validate=True)
                except Exception:
                    raise HTTPException(status_code=400, detail="Invalid base64 in 'content_base64'.")
                if len(raw_bytes) > cfg.max_payload_bytes:
                    raise HTTPException(status_code=413, detail="Decoded payload exceeds 10 MiB inline limit.")
                content_type = str(data.get("content_type") or "application/octet-stream").lower()
            elif prompt_text:
                raw_bytes = prompt_text.encode("utf-8")
                prompt_text = None
                content_type = "text/plain"
            else:
                raise HTTPException(status_code=400, detail="JSON must supply 'text' and/or 'content_base64'.")
        else:
            raw_bytes = await _read_body_bounded(request, cfg.max_payload_bytes)
            if not raw_bytes:
                raise HTTPException(status_code=400, detail="Empty request body.")

        # 3. Execute Managed-First Thin Adapter (Document AI + Model Armor)
        engine: ManagedSanitizationEngine = request.app.state.engine
        report: SanitizationReport = await engine.sanitize(
            raw_bytes,
            content_type=content_type,
            filename=filename,
            prompt_text=prompt_text,
            correlation_id=corr_id,
            budget_seconds=budget_seconds,
        )

        # Metadata-only audit log (NEVER log customer payload text, PII, or credentials!)
        logger.info(
            "sanitize_complete corr_id=%s file=%s type=%s bytes=%d path=%s verdict=%s docai_calls=%d ma_calls=%d skipped=%d total_ms=%.1f",
            report.correlation_id,
            report.filename,
            report.preflight.detected_type,
            report.preflight.byte_size,
            report.route_path.value,
            report.verdict.value,
            report.docai_calls_made,
            report.calls_made,
            report.skipped_count,
            report.total_ms,
        )

        findings_summary = ",".join(
            sorted(
                {
                    f"{f.filter_name}:{f.match_state}"
                    for f in report.findings
                    if f.match_state == "MATCH_FOUND"
                }
            )
        ) or "NONE"

        # Flat Zero-JS headers 100% compatible with Apigee X EV-ExtractVerdict
        headers = {
            "X-Armor-Verdict": report.verdict.value,
            "X-Armor-Path": report.route_path.value,
            "X-Armor-Calls-Made": str(report.calls_made),
            "X-Armor-DocAI-Calls": str(report.docai_calls_made),
            "X-Armor-Skipped-Count": str(report.skipped_count),
            "X-Armor-Latency-Ms": str(int(round(report.total_ms))),
            "X-Armor-Findings": _header_safe(findings_summary),
            "X-Armor-Reason": _header_safe(report.reason),
            "X-Armor-Architecture": report.architecture_mode,
            "X-Correlation-Id": report.correlation_id,
        }
        return JSONResponse(status_code=200, content=report.model_dump(), headers=headers)

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    # Strictly bind localhost for local development/testing (mandatory-secure-web-skills).
    uvicorn.run("managed_armor_adapter.main:app", host="127.0.0.1", port=8080, reload=False)
