"""Pydantic v2 domain models for the Managed-First Thin Adapter (Option 2)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCKED = "BLOCKED"
    QUARANTINED_INCOMPLETE = "QUARANTINED_INCOMPLETE"


class RoutePath(str, Enum):
    FAST_PATH = "FAST_PATH"
    FAST_PATH_FALLBACK_DOCAI = "FAST_PATH_FALLBACK_DOCAI"
    MANAGED_DOCAI_PIPELINE = "MANAGED_DOCAI_PIPELINE"
    TEXT_CHUNKING_ONLY = "TEXT_CHUNKING_ONLY"
    PREFLIGHT_REJECT = "PREFLIGHT_REJECT"


class FilterFinding(BaseModel):
    filter_name: str
    match_state: str
    execution_state: str
    detail: str = ""


class UnitScanResult(BaseModel):
    unit_id: str
    modality: str  # TEXT | PDF | IMAGE | CSV | WORD_DOCUMENT | EXCEL_DOCUMENT | POWERPOINT_DOCUMENT
    execution_state: str  # EXECUTION_SUCCESS | EXECUTION_SKIPPED | ERROR | TIMEOUT
    match_state: str  # MATCH_FOUND | NO_MATCH_FOUND | UNKNOWN
    latency_ms: float = 0.0
    findings: list[FilterFinding] = Field(default_factory=list)
    error: str | None = None


class DocAIExtractionResult(BaseModel):
    processor_kind: str  # OCR_PROCESSOR | LAYOUT_PARSER_PROCESSOR
    extracted_text: str
    page_count: int = 0
    latency_ms: float = 0.0


class PreFlightSummary(BaseModel):
    detected_type: str
    mime_type: str
    byte_size: int
    estimated_tokens: int = 0
    url_count: int = 0
    fast_path_eligible: bool = False
    escalation_reasons: list[str] = Field(default_factory=list)


class SanitizationReport(BaseModel):
    correlation_id: str
    filename: str
    verdict: Verdict
    http_status: int
    route_path: RoutePath
    reason: str
    architecture_mode: str = "OPTION_2_MANAGED_FIRST_ZERO_OSS_PARSERS"
    calls_made: int = 0
    docai_calls_made: int = 0
    docai_pages_processed: int = 0
    skipped_count: int = 0
    fail_fast_triggered: bool = False
    preflight_ms: float = 0.0
    docai_ms: float = 0.0
    model_armor_ms: float = 0.0
    total_ms: float = 0.0
    preflight: PreFlightSummary
    findings: list[FilterFinding] = Field(default_factory=list)
    unit_results: list[UnitScanResult] = Field(default_factory=list)
