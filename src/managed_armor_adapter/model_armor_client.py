"""Async HTTP/2 Google Cloud Model Armor v1 client using Application Default Credentials."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any, Protocol

import google.auth
import google.auth.transport.requests
import httpx

from managed_armor_adapter.config import Settings
from managed_armor_adapter.models import FilterFinding, UnitScanResult

COMPLETED_EXECUTION_STATES = {"EXECUTION_SUCCESS", "EXECUTION_FINISHED"}


class ModelArmorClientProtocol(Protocol):
    async def sanitize_text(
        self,
        unit_id: str,
        text: str,
        timeout: float,
        *,
        use_sdp_template: bool = False,
    ) -> UnitScanResult: ...
    async def sanitize_bytes(
        self,
        unit_id: str,
        data: bytes,
        byte_data_type: str,
        timeout: float,
        *,
        use_sdp_template: bool = False,
    ) -> UnitScanResult: ...
    async def aclose(self) -> None: ...


def parse_model_armor_response(
    unit_id: str,
    modality: str,
    body: dict[str, Any],
    latency_ms: float,
) -> UnitScanResult:
    """Strictly inspect top-level and per-filter executionState & matchState (Fail-Closed)."""
    san = body.get("sanitizationResult") or {}
    overall_match = san.get("filterMatchState") or "UNKNOWN"
    invocation_result = san.get("invocationResult") or "SUCCESS"
    filter_results = san.get("filterResults") or {}

    findings: list[FilterFinding] = []
    any_skipped = False
    any_match = overall_match == "MATCH_FOUND"

    for filter_key, wrapper in filter_results.items():
        if not isinstance(wrapper, dict):
            continue
        inner = next((v for v in wrapper.values() if isinstance(v, dict)), None)
        if not inner:
            continue
        if "inspectResult" in inner and isinstance(inner["inspectResult"], dict):
            exec_state = inner["inspectResult"].get("executionState", "EXECUTION_STATE_UNSPECIFIED")
            match_state = inner["inspectResult"].get("matchState", "NO_MATCH_FOUND")
            info_types = [
                f.get("infoType", "")
                for f in (inner["inspectResult"].get("findings") or [])
                if isinstance(f, dict)
            ]
            detail = ",".join(sorted({t for t in info_types if t}))
        else:
            exec_state = inner.get("executionState", "EXECUTION_STATE_UNSPECIFIED")
            match_state = inner.get("matchState", "NO_MATCH_FOUND")
            detail = str(inner.get("confidenceLevel") or "")
            msg_items = inner.get("messageItems") or []
            if msg_items and isinstance(msg_items, list):
                msgs = [m.get("message", "") for m in msg_items if isinstance(m, dict)]
                if msgs:
                    detail = "; ".join(m for m in msgs if m)

        if exec_state not in COMPLETED_EXECUTION_STATES:
            any_skipped = True
        if match_state == "MATCH_FOUND":
            any_match = True
            findings.append(
                FilterFinding(
                    filter_name=filter_key,
                    match_state=match_state,
                    execution_state=exec_state,
                    detail=detail,
                )
            )
        elif exec_state not in COMPLETED_EXECUTION_STATES:
            findings.append(
                FilterFinding(
                    filter_name=filter_key,
                    match_state=match_state,
                    execution_state=exec_state,
                    detail=detail or "Filter execution skipped",
                )
            )

    if invocation_result not in ("SUCCESS", "INVOCATION_RESULT_UNSPECIFIED"):
        any_skipped = True

    if any_match:
        return UnitScanResult(
            unit_id=unit_id,
            modality=modality,
            execution_state="EXECUTION_SUCCESS" if not any_skipped else "EXECUTION_SKIPPED",
            match_state="MATCH_FOUND",
            latency_ms=round(latency_ms, 2),
            findings=findings,
        )

    if any_skipped or not filter_results:
        return UnitScanResult(
            unit_id=unit_id,
            modality=modality,
            execution_state="EXECUTION_SKIPPED",
            match_state="NO_MATCH_FOUND",
            latency_ms=round(latency_ms, 2),
            findings=findings,
            error="One or more Model Armor filters returned EXECUTION_SKIPPED or PARTIAL.",
        )

    return UnitScanResult(
        unit_id=unit_id,
        modality=modality,
        execution_state="EXECUTION_SUCCESS",
        match_state="NO_MATCH_FOUND",
        latency_ms=round(latency_ms, 2),
        findings=[],
    )


class LiveModelArmorClient:
    """Persistent HTTP/2 client calling Google Cloud Model Armor v1 via ADC."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        self._auth_req = google.auth.transport.requests.Request()
        self._token_lock = asyncio.Lock()
        self._http = httpx.AsyncClient(
            http2=True,
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )

    async def _get_access_token(self) -> str:
        if self._creds.valid and self._creds.token:
            return str(self._creds.token)
        async with self._token_lock:
            if not self._creds.valid or not self._creds.token:
                await asyncio.to_thread(self._creds.refresh, self._auth_req)
            return str(self._creds.token)

    async def _post(
        self,
        unit_id: str,
        modality: str,
        payload: dict[str, Any],
        timeout: float,
        *,
        endpoint_override: str | None = None,
    ) -> UnitScanResult:
        t0 = time.perf_counter()
        target_url = endpoint_override or self.settings.model_armor_endpoint
        try:
            token = await self._get_access_token()
            resp = await self._http.post(
                target_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=max(1.0, timeout),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code == 429:
                return UnitScanResult(
                    unit_id=unit_id,
                    modality=modality,
                    execution_state="ERROR",
                    match_state="UNKNOWN",
                    latency_ms=round(elapsed_ms, 2),
                    error="Model Armor HTTP 429 quota exceeded (1,200 QPM default).",
                )
            if resp.status_code >= 400:
                return UnitScanResult(
                    unit_id=unit_id,
                    modality=modality,
                    execution_state="ERROR",
                    match_state="UNKNOWN",
                    latency_ms=round(elapsed_ms, 2),
                    error=f"Model Armor HTTP {resp.status_code}: {resp.text[:240]}",
                )
            return parse_model_armor_response(unit_id, modality, resp.json(), elapsed_ms)
        except httpx.TimeoutException:
            return UnitScanResult(
                unit_id=unit_id,
                modality=modality,
                execution_state="TIMEOUT",
                match_state="UNKNOWN",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error="Model Armor request timed out.",
            )
        except Exception as exc:
            return UnitScanResult(
                unit_id=unit_id,
                modality=modality,
                execution_state="ERROR",
                match_state="UNKNOWN",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error=f"Model Armor call failed: {exc}",
            )

    async def sanitize_text(
        self,
        unit_id: str,
        text: str,
        timeout: float,
        *,
        use_sdp_template: bool = False,
    ) -> UnitScanResult:
        endpoint = (
            self.settings.sdp_model_armor_endpoint
            if (use_sdp_template and self.settings.has_companion_sdp)
            else self.settings.model_armor_endpoint
        )
        return await self._post(
            unit_id=unit_id,
            modality="TEXT",
            payload={"userPromptData": {"text": text}},
            timeout=timeout,
            endpoint_override=endpoint,
        )

    async def sanitize_bytes(
        self,
        unit_id: str,
        data: bytes,
        byte_data_type: str,
        timeout: float,
        *,
        use_sdp_template: bool = False,
    ) -> UnitScanResult:
        b64 = base64.b64encode(data).decode("ascii")
        endpoint = (
            self.settings.sdp_model_armor_endpoint
            if (use_sdp_template and self.settings.has_companion_sdp)
            else self.settings.model_armor_endpoint
        )
        return await self._post(
            unit_id=unit_id,
            modality=byte_data_type,
            payload={
                "userPromptData": {
                    "byteItem": {
                        "byteDataType": byte_data_type,
                        "byteData": b64,
                    }
                }
            },
            timeout=timeout,
            endpoint_override=endpoint,
        )

    async def aclose(self) -> None:
        await self._http.aclose()
