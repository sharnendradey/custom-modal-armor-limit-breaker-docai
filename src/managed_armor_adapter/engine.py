"""Option 2 Managed-First Thin Adapter Engine (Google Document AI + Model Armor).

Design principles for strict banking governance:
  1. ZERO third-party PDF, Office, or image parsing libraries (no PyMuPDF, pypdf, Pillow, openpyxl).
  2. ZERO custom security decisions — 100% of allow/block verdicts come from Google Model Armor.
  3. Path A (Fast Path): <= 4 MB payloads call Model Armor directly (0 Document AI calls).
     If Model Armor returns EXECUTION_SKIPPED (e.g. >5 embedded images or >65k tokens inside a <=4 MB PDF),
     automatically escalates to Path B (Google-Managed Document AI -> fixed text split -> Model Armor).
  4. Path B (Managed Document AI Pipeline): > 4 MB – 10 MiB docs/images or unsupported image formats
     (WebP/GIF/TIFF) are parsed by Google-Managed Document AI (Enterprise OCR / optional Layout Parser),
     split cleanly via pure stdlib, and inspected in parallel via Model Armor with Fail-Fast & Fail-Closed.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Coroutine

from managed_armor_adapter.config import Settings
from managed_armor_adapter.docai_client import DocAIExtractionError, DocumentAIClientProtocol
from managed_armor_adapter.model_armor_client import COMPLETED_EXECUTION_STATES, ModelArmorClientProtocol
from managed_armor_adapter.models import (
    FilterFinding,
    PreFlightSummary,
    RoutePath,
    SanitizationReport,
    UnitScanResult,
    Verdict,
)
from managed_armor_adapter.preflight import (
    DOCAI_LAYOUT_TYPES,
    DOCAI_OCR_TYPES,
    MODEL_ARMOR_BYTE_TYPE,
    STANDALONE_IMAGE_TYPES,
    PreFlightRejectionError,
    detect_magic_type,
    estimate_tokens,
    extract_url_batches,
    split_text_fixed_overlap,
)


class ManagedSanitizationEngine:
    """Thin, stateless, fail-closed adapter orchestrating Google Document AI + Model Armor."""

    def __init__(
        self,
        settings: Settings,
        armor_client: ModelArmorClientProtocol,
        docai_client: DocumentAIClientProtocol,
    ) -> None:
        self.settings = settings
        self.armor_client = armor_client
        self.docai_client = docai_client

    async def _run_parallel_fail_fast(
        self,
        work_items: list[Callable[[float], Coroutine[Any, Any, UnitScanResult]]],
        deadline: float,
    ) -> tuple[list[UnitScanResult], bool]:
        """Run Model Armor units concurrently (bounded HTTP/2) and cancel remaining on first MATCH_FOUND."""
        if not work_items:
            return [], False

        sem = asyncio.Semaphore(self.settings.max_concurrent_ma_calls)
        results: list[UnitScanResult] = []
        fail_fast = False

        async def _guarded(fn: Callable[[float], Coroutine[Any, Any, UnitScanResult]]) -> UnitScanResult:
            async with sem:
                remaining = deadline - time.perf_counter()
                if remaining <= 0.25:
                    return UnitScanResult(
                        unit_id="budget_exceeded",
                        modality="SYSTEM",
                        execution_state="TIMEOUT",
                        match_state="UNKNOWN",
                        error="Internal compute deadline exceeded before Model Armor dispatch.",
                    )
                call_timeout = min(self.settings.per_call_timeout_seconds, remaining)
                return await fn(call_timeout)

        tasks = [asyncio.create_task(_guarded(fn)) for fn in work_items]
        pending: set[asyncio.Task[UnitScanResult]] = set(tasks)

        try:
            while pending:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    for t in pending:
                        t.cancel()
                    results.append(
                        UnitScanResult(
                            unit_id="deadline_watchdog",
                            modality="SYSTEM",
                            execution_state="TIMEOUT",
                            match_state="UNKNOWN",
                            error="Internal computation budget exceeded (fail-closed).",
                        )
                    )
                    break

                done, pending = await asyncio.wait(
                    pending,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    for t in pending:
                        t.cancel()
                    results.append(
                        UnitScanResult(
                            unit_id="deadline_watchdog",
                            modality="SYSTEM",
                            execution_state="TIMEOUT",
                            match_state="UNKNOWN",
                            error="Internal computation budget exceeded (fail-closed).",
                        )
                    )
                    break

                for t in done:
                    res = t.result()
                    results.append(res)
                    if res.match_state == "MATCH_FOUND":
                        fail_fast = True
                        for p in pending:
                            p.cancel()
                        pending.clear()
                        break
        finally:
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        return results, fail_fast

    def _aggregate_verdict(
        self,
        *,
        corr_id: str,
        filename: str,
        route_path: RoutePath,
        preflight: PreFlightSummary,
        unit_results: list[UnitScanResult],
        fail_fast: bool,
        docai_calls: int,
        docai_pages: int,
        preflight_ms: float,
        docai_ms: float,
        ma_ms: float,
        total_ms: float,
    ) -> SanitizationReport:
        findings: list[FilterFinding] = []
        any_match = False
        skipped_count = 0

        for r in unit_results:
            findings.extend(r.findings)
            if r.match_state == "MATCH_FOUND":
                any_match = True
            if r.execution_state not in COMPLETED_EXECUTION_STATES:
                skipped_count += 1

        if any_match:
            return SanitizationReport(
                correlation_id=corr_id,
                filename=filename,
                verdict=Verdict.BLOCKED,
                http_status=403,
                route_path=route_path,
                reason="Google Model Armor detected policy violation or sensitive data.",
                calls_made=len(unit_results),
                docai_calls_made=docai_calls,
                docai_pages_processed=docai_pages,
                skipped_count=skipped_count,
                fail_fast_triggered=fail_fast,
                preflight_ms=round(preflight_ms, 2),
                docai_ms=round(docai_ms, 2),
                model_armor_ms=round(ma_ms, 2),
                total_ms=round(total_ms, 2),
                preflight=preflight,
                findings=findings,
                unit_results=unit_results,
            )

        if skipped_count > 0 or not unit_results:
            return SanitizationReport(
                correlation_id=corr_id,
                filename=filename,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                http_status=503,
                route_path=route_path,
                reason=(
                    f"Fail-closed: {skipped_count} unit(s) did not complete with EXECUTION_SUCCESS "
                    "(preventing silent bypass)."
                ),
                calls_made=len(unit_results),
                docai_calls_made=docai_calls,
                docai_pages_processed=docai_pages,
                skipped_count=skipped_count,
                fail_fast_triggered=fail_fast,
                preflight_ms=round(preflight_ms, 2),
                docai_ms=round(docai_ms, 2),
                model_armor_ms=round(ma_ms, 2),
                total_ms=round(total_ms, 2),
                preflight=preflight,
                findings=findings,
                unit_results=unit_results,
            )

        return SanitizationReport(
            correlation_id=corr_id,
            filename=filename,
            verdict=Verdict.ALLOW,
            http_status=200,
            route_path=route_path,
            reason="All Google Model Armor filters completed with EXECUTION_SUCCESS and zero matches.",
            calls_made=len(unit_results),
            docai_calls_made=docai_calls,
            docai_pages_processed=docai_pages,
            skipped_count=0,
            fail_fast_triggered=False,
            preflight_ms=round(preflight_ms, 2),
            docai_ms=round(docai_ms, 2),
            model_armor_ms=round(ma_ms, 2),
            total_ms=round(total_ms, 2),
            preflight=preflight,
            findings=[],
            unit_results=unit_results,
        )

    async def sanitize(
        self,
        raw_bytes: bytes,
        *,
        content_type: str = "",
        filename: str = "uploaded_payload",
        prompt_text: str | None = None,
        correlation_id: str,
        budget_seconds: float | None = None,
    ) -> SanitizationReport:
        t_start = time.perf_counter()
        effective_budget = min(
            self.settings.internal_budget_seconds,
            budget_seconds if budget_seconds is not None else self.settings.internal_budget_seconds,
        )
        deadline = t_start + effective_budget

        # ── Step 1: Pure-stdlib magic-byte & size Pre-Flight (< 5 ms, ZERO OSS parsers) ──
        t_pf = time.perf_counter()
        if len(raw_bytes) > self.settings.max_payload_bytes:
            pf_summary = PreFlightSummary(
                detected_type="OVERSIZED",
                mime_type=content_type or "application/octet-stream",
                byte_size=len(raw_bytes),
                fast_path_eligible=False,
                escalation_reasons=["exceeds_10mib_apigee_cap"],
            )
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=Verdict.BLOCKED,
                http_status=413,
                route_path=RoutePath.PREFLIGHT_REJECT,
                reason="Payload exceeds Apigee 10 MiB inline cap; use asynchronous Cloud Storage Signed URL flow.",
                preflight_ms=round((time.perf_counter() - t_pf) * 1000.0, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=pf_summary,
            )

        try:
            detected_type, mime_type = detect_magic_type(
                raw_bytes,
                self.settings,
                content_type=content_type,
                filename=filename,
            )
        except PreFlightRejectionError as exc:
            pf_summary = PreFlightSummary(
                detected_type="REJECTED",
                mime_type=content_type or "application/octet-stream",
                byte_size=len(raw_bytes),
                fast_path_eligible=False,
                escalation_reasons=[exc.code],
            )
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=Verdict.BLOCKED,
                http_status=exc.http_status,
                route_path=RoutePath.PREFLIGHT_REJECT,
                reason=f"{exc.code}: {exc.message}",
                preflight_ms=round((time.perf_counter() - t_pf) * 1000.0, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=pf_summary,
            )

        escalation_reasons: list[str] = []
        decoded_text = ""
        est_tokens = 0
        url_count = 0

        if detected_type in ("TEXT", "CSV"):
            decoded_text = raw_bytes.decode("utf-8", errors="replace")
            combined = f"{prompt_text}\n{decoded_text}" if prompt_text else decoded_text
            est_tokens = estimate_tokens(combined)
            url_count, _ = extract_url_batches(combined, self.settings)
            if len(combined.encode("utf-8")) > self.settings.fast_path_max_sdp_bytes:
                escalation_reasons.append(f"text_exceeds_sdp_limit ({len(combined.encode('utf-8')):,} B)")
            if est_tokens > self.settings.fast_path_max_tokens:
                escalation_reasons.append(f"tokens_exceed_fast_path ({est_tokens:,})")
            if url_count > self.settings.fast_path_max_urls:
                escalation_reasons.append(f"urls_exceed_256 ({url_count})")
        else:
            if len(raw_bytes) > self.settings.fast_path_max_bytes:
                escalation_reasons.append(f"size_exceeds_4mb ({len(raw_bytes):,} B)")
            if len(raw_bytes) < self.settings.fast_path_min_byte_item:
                escalation_reasons.append(f"below_69b_byteitem_floor ({len(raw_bytes)} B)")
            if detected_type not in MODEL_ARMOR_BYTE_TYPE:
                escalation_reasons.append(f"unsupported_ma_image_format ({detected_type})")
            if self.settings.sdp_deidentify_enabled and detected_type in ("PDF", "DOCX", "XLSX", "PPTX"):
                escalation_reasons.append("sdp_deidentify_rich_doc_skip_guard")

        fast_path_eligible = len(escalation_reasons) == 0
        preflight = PreFlightSummary(
            detected_type=detected_type,
            mime_type=mime_type,
            byte_size=len(raw_bytes),
            estimated_tokens=est_tokens,
            url_count=url_count,
            fast_path_eligible=fast_path_eligible,
            escalation_reasons=escalation_reasons,
        )
        preflight_ms = (time.perf_counter() - t_pf) * 1000.0

        # ── Step 2: Path A — Direct Model Armor Fast Path (ZERO Document AI calls) ──
        if fast_path_eligible:
            t_ma = time.perf_counter()
            work: list[Callable[[float], Coroutine[Any, Any, UnitScanResult]]] = []

            if prompt_text and prompt_text.strip() and detected_type not in ("TEXT", "CSV"):
                pt = prompt_text
                work.append(lambda to, t=pt: self.armor_client.sanitize_text("fast_path_prompt", t, to))
                if self.settings.has_companion_sdp:
                    work.append(
                        lambda to, t=pt: self.armor_client.sanitize_text(
                            "fast_path_prompt_sdp", t, to, use_sdp_template=True
                        )
                    )

            if detected_type == "TEXT":
                txt = f"{prompt_text}\n{decoded_text}" if prompt_text else decoded_text
                work.append(lambda to, t=txt: self.armor_client.sanitize_text("fast_path_text", t, to))
                if self.settings.has_companion_sdp:
                    work.append(
                        lambda to, t=txt: self.armor_client.sanitize_text(
                            "fast_path_text_sdp", t, to, use_sdp_template=True
                        )
                    )
            elif detected_type == "CSV" and len(raw_bytes) < self.settings.fast_path_min_byte_item:
                txt = f"{prompt_text}\n{decoded_text}" if prompt_text else decoded_text
                work.append(lambda to, t=txt: self.armor_client.sanitize_text("fast_path_small_csv", t, to))
                if self.settings.has_companion_sdp:
                    work.append(
                        lambda to, t=txt: self.armor_client.sanitize_text(
                            "fast_path_small_csv_sdp", t, to, use_sdp_template=True
                        )
                    )
            else:
                ma_byte_type = MODEL_ARMOR_BYTE_TYPE[detected_type]
                work.append(
                    lambda to, b=raw_bytes, bt=ma_byte_type: self.armor_client.sanitize_bytes(
                        f"fast_path_{bt.lower()}", b, bt, to
                    )
                )
                # When companion SDP template is configured, also run SDP on rich docs / CSV in parallel
                if self.settings.has_companion_sdp and ma_byte_type in (
                    "PDF",
                    "WORD_DOCUMENT",
                    "EXCEL_DOCUMENT",
                    "POWERPOINT_DOCUMENT",
                    "CSV",
                ):
                    work.append(
                        lambda to, b=raw_bytes, bt=ma_byte_type: self.armor_client.sanitize_bytes(
                            f"fast_path_{bt.lower()}_sdp", b, bt, to, use_sdp_template=True
                        )
                    )

            fast_results, fast_ff = await self._run_parallel_fail_fast(work, deadline)
            ma_ms = (time.perf_counter() - t_ma) * 1000.0

            any_match = any(r.match_state == "MATCH_FOUND" for r in fast_results)
            any_skipped = any(r.execution_state == "EXECUTION_SKIPPED" for r in fast_results)
            any_hard_error = any(r.execution_state in ("ERROR", "TIMEOUT") for r in fast_results)

            # If clean or blocked (and not skipped), return immediately!
            if any_match or (not any_skipped and not any_hard_error):
                return self._aggregate_verdict(
                    corr_id=correlation_id,
                    filename=filename,
                    route_path=RoutePath.FAST_PATH,
                    preflight=preflight,
                    unit_results=fast_results,
                    fail_fast=fast_ff,
                    docai_calls=0,
                    docai_pages=0,
                    preflight_ms=preflight_ms,
                    docai_ms=0.0,
                    ma_ms=ma_ms,
                    total_ms=(time.perf_counter() - t_start) * 1000.0,
                )

            # Automatic managed fallback when Model Armor returns EXECUTION_SKIPPED on <=4 MB doc
            # (e.g. >5 embedded images or >65k tokens inside a small PDF — caught with ZERO local PDF parsing!)
            # Note (Trap #1): Do NOT escalate standalone images to text-only Document AI OCR unless opted in.
            is_doc_escalatable = detected_type in ({"PDF"} | DOCAI_LAYOUT_TYPES) or (
                detected_type in STANDALONE_IMAGE_TYPES and self.settings.allow_image_ocr_only_fallback
            )
            if any_skipped and is_doc_escalatable:
                preflight.escalation_reasons.append("fast_path_model_armor_execution_skipped")
                return await self._run_managed_docai_path(
                    raw_bytes=raw_bytes,
                    detected_type=detected_type,
                    mime_type=mime_type,
                    prompt_text=prompt_text,
                    filename=filename,
                    correlation_id=correlation_id,
                    preflight=preflight,
                    route_path=RoutePath.FAST_PATH_FALLBACK_DOCAI,
                    deadline=deadline,
                    t_start=t_start,
                    preflight_ms=preflight_ms,
                )

            # Otherwise fail-closed on timeout/error/text skip
            return self._aggregate_verdict(
                corr_id=correlation_id,
                filename=filename,
                route_path=RoutePath.FAST_PATH,
                preflight=preflight,
                unit_results=fast_results,
                fail_fast=fast_ff,
                docai_calls=0,
                docai_pages=0,
                preflight_ms=preflight_ms,
                docai_ms=0.0,
                ma_ms=ma_ms,
                total_ms=(time.perf_counter() - t_start) * 1000.0,
            )

        # ── Step 3: Path B1 — Pure Text / CSV Fixed-Overlap Splitting (No Document AI needed) ──
        if detected_type in ("TEXT", "CSV"):
            full_text = f"{prompt_text}\n{decoded_text}" if prompt_text else decoded_text
            return await self._screen_extracted_text(
                extracted_text=full_text,
                is_csv=(detected_type == "CSV"),
                filename=filename,
                correlation_id=correlation_id,
                preflight=preflight,
                route_path=RoutePath.TEXT_CHUNKING_ONLY,
                docai_calls=0,
                docai_pages=0,
                docai_ms=0.0,
                deadline=deadline,
                t_start=t_start,
                preflight_ms=preflight_ms,
            )

        # ── Step 4: Trap #1 Banking Visual Safety Guard for >4 MB / Unsupported Standalone Images ──
        # Document AI OCR extracts text ONLY (no visual CSAM / visual RAI object detection).
        # Fail closed by default unless explicitly opted in for text-only screenshot/receipt workflows.
        if detected_type in STANDALONE_IMAGE_TYPES and not self.settings.allow_image_ocr_only_fallback:
            is_oversized_img = len(raw_bytes) > self.settings.fast_path_max_bytes
            status_code = 413 if is_oversized_img else 415
            guard_code = (
                "OVER_4MB_IMAGE_VISUAL_GUARD"
                if is_oversized_img
                else "UNSUPPORTED_IMAGE_FORMAT_VISUAL_GUARD"
            )
            preflight.escalation_reasons.append(guard_code)
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=Verdict.BLOCKED,
                http_status=status_code,
                route_path=RoutePath.PREFLIGHT_REJECT,
                reason=(
                    f"{guard_code}: Standalone images must be <= 4 MB JPEG/PNG/BMP so Google Model Armor "
                    "performs full Visual + OCR screening (Document AI OCR inspects text only). "
                    "Compress/convert client-side or set ALLOW_IMAGE_OCR_ONLY_FALLBACK=true for text-only scans."
                ),
                preflight_ms=round(preflight_ms, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=preflight,
            )

        # ── Step 5: Path B2 — Google-Managed Document AI Pipeline (ZERO OSS Parsers!) ──
        return await self._run_managed_docai_path(
            raw_bytes=raw_bytes,
            detected_type=detected_type,
            mime_type=mime_type,
            prompt_text=prompt_text,
            filename=filename,
            correlation_id=correlation_id,
            preflight=preflight,
            route_path=RoutePath.MANAGED_DOCAI_PIPELINE,
            deadline=deadline,
            t_start=t_start,
            preflight_ms=preflight_ms,
        )

    async def _run_managed_docai_path(
        self,
        *,
        raw_bytes: bytes,
        detected_type: str,
        mime_type: str,
        prompt_text: str | None,
        filename: str,
        correlation_id: str,
        preflight: PreFlightSummary,
        route_path: RoutePath,
        deadline: float,
        t_start: float,
        preflight_ms: float,
    ) -> SanitizationReport:
        remaining = deadline - time.perf_counter()
        if remaining <= self.settings.min_ma_reserve_seconds + 1.0:
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                http_status=503,
                route_path=route_path,
                reason=(
                    "Insufficient compute budget remaining for Google Document AI extraction + "
                    "reserved Model Armor screening window (fail-closed)."
                ),
                preflight_ms=round(preflight_ms, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=preflight,
            )

        docai_timeout = min(
            self.settings.docai_timeout_seconds,
            max(1.0, remaining - self.settings.min_ma_reserve_seconds),
        )
        t_docai = time.perf_counter()
        try:
            docai_res = await self.docai_client.extract_text(
                raw_bytes=raw_bytes,
                detected_type=detected_type,
                mime_type=mime_type,
                timeout=docai_timeout,
            )
        except DocAIExtractionError as exc:
            verdict = Verdict.BLOCKED if exc.http_status in (403, 422) else Verdict.QUARANTINED_INCOMPLETE
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=verdict,
                http_status=exc.http_status,
                route_path=route_path,
                reason=f"{exc.code}: {exc.message}",
                docai_calls_made=1,
                preflight_ms=round(preflight_ms, 2),
                docai_ms=round((time.perf_counter() - t_docai) * 1000.0, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=preflight,
            )

        docai_ms = (time.perf_counter() - t_docai) * 1000.0
        combined_text = (
            f"{prompt_text}\n{docai_res.extracted_text}"
            if (prompt_text and prompt_text.strip())
            else docai_res.extracted_text
        ).strip()

        # Fail-closed if Document AI extracted zero text from an oversized/unverified visual file
        # (prevents silent pass of purely visual unsafe images > 4 MB that contain no OCR text)
        if not combined_text:
            return SanitizationReport(
                correlation_id=correlation_id,
                filename=filename,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                http_status=503,
                route_path=route_path,
                reason=(
                    "DOCAI_EMPTY_VISUAL_ONLY: Google Document AI extracted 0 text from this >4 MB/unsupported "
                    "file; fail-closed quarantine (visual-only screening requires <=4 MB JPEG/PNG/BMP)."
                ),
                docai_calls_made=1,
                docai_pages_processed=docai_res.page_count,
                preflight_ms=round(preflight_ms, 2),
                docai_ms=round(docai_ms, 2),
                total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                preflight=preflight,
            )

        return await self._screen_extracted_text(
            extracted_text=combined_text,
            is_csv=False,
            filename=filename,
            correlation_id=correlation_id,
            preflight=preflight,
            route_path=route_path,
            docai_calls=1,
            docai_pages=docai_res.page_count,
            docai_ms=docai_ms,
            deadline=deadline,
            t_start=t_start,
            preflight_ms=preflight_ms,
        )

    async def _screen_extracted_text(
        self,
        *,
        extracted_text: str,
        is_csv: bool,
        filename: str,
        correlation_id: str,
        preflight: PreFlightSummary,
        route_path: RoutePath,
        docai_calls: int,
        docai_pages: int,
        docai_ms: float,
        deadline: float,
        t_start: float,
        preflight_ms: float,
    ) -> SanitizationReport:
        chunks = split_text_fixed_overlap(extracted_text, self.settings, repeat_header_row=is_csv)
        url_count, url_batches = extract_url_batches(extracted_text, self.settings)
        preflight.estimated_tokens = estimate_tokens(extracted_text)
        preflight.url_count = url_count

        work: list[Callable[[float], Coroutine[Any, Any, UnitScanResult]]] = []
        for unit_id, chunk_txt in chunks:
            work.append(lambda to, u=unit_id, t=chunk_txt: self.armor_client.sanitize_text(u, t, to))
            if self.settings.has_companion_sdp:
                work.append(
                    lambda to, u=f"{unit_id}_sdp", t=chunk_txt: self.armor_client.sanitize_text(
                        u, t, to, use_sdp_template=True
                    )
                )
        for unit_id, batch_txt in url_batches:
            work.append(lambda to, u=unit_id, t=batch_txt: self.armor_client.sanitize_text(u, t, to))

        t_ma = time.perf_counter()
        results, fail_fast = await self._run_parallel_fail_fast(work, deadline)
        ma_ms = (time.perf_counter() - t_ma) * 1000.0

        return self._aggregate_verdict(
            corr_id=correlation_id,
            filename=filename,
            route_path=route_path,
            preflight=preflight,
            unit_results=results,
            fail_fast=fail_fast,
            docai_calls=docai_calls,
            docai_pages=docai_pages,
            preflight_ms=preflight_ms,
            docai_ms=docai_ms,
            ma_ms=ma_ms,
            total_ms=(time.perf_counter() - t_start) * 1000.0,
        )
