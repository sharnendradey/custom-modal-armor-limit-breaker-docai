# Apigee Model Armor Integration Architecture

*Enterprise Solution Design — Banking Managed-First Architecture (Google Document AI + Model Armor)*

**Scope:** Apigee Inline ServiceCallout (<= 10 MB) | **Deployment:** Multi-Region Baseline (US/EU) | **Governance:** Zero OSS File Parsers • Managed GCP SLA • Fail-Closed Enforcement

---

## 1. Executive Summary & Banking Governance Rationale

Google Cloud Model Armor provides strong out-of-the-box AI guardrails for small prompts and attachments, but enterprise payloads frequently exceed its [official size, token, URL, and embedded-image limits](https://docs.cloud.google.com/model-armor/quotas). When an attachment crosses those limits, Model Armor returns **`EXECUTION_SKIPPED`** alongside `NO_MATCH_FOUND` — creating a silent fail-open risk if unchecked.

In regulated banking environments, embedding heavy third-party open-source document and image parsers (such as AGPL-licensed `PyMuPDF`, `pypdf`, `Pillow`, `openpyxl`, or XML libraries) inside the security inspection boundary introduces ongoing CVE ownership, software supply-chain audit scope, and shared-responsibility concerns. **Option 2 (Managed-First Thin Adapter)** eliminates that risk by delegating **100% of binary document extraction and 100% of security verdicts to Google-managed, SLA-backed GCP services** ([Document AI](https://cloud.google.com/document-ai/docs/process-documents-ocr) and [Model Armor](https://docs.cloud.google.com/model-armor/overview)), leaving only a minimal stateless transport and ~35-line pure-stdlib text splitter inside Cloud Run.

### Platform Metric Limits & Managed-First Mitigations

- **Apigee Inline Cap ([10 MB](https://cloud.google.com/apigee/docs/api-platform/reference/limits)):** `ServiceCallout` supports up to 10 MB inline (~7.3 MB raw if Base64-encoded). Raw binary payloads are passed through natively to avoid UTF-8 corruption; larger files or heavy page counts route through an asynchronous Cloud Storage + Document AI Batch flow.
- **File & Image Size ([≤ 4 MB](https://docs.cloud.google.com/model-armor/quotas#input-size-limit)):** Payloads `≤ 4 MB` enter the **Direct Model Armor Fast Path** at $0 extra extraction cost. PDFs `> 4 MB` route to **Google-Managed Document AI Enterprise OCR**; standalone images `> 4 MB` or in unsupported formats fail closed by default (`HTTP 413/415`) so all standalone images receive full Model Armor visual + OCR screening.
- **Embedded Images & Office Files ([≤ 5 images; JPEG/PNG/BMP](https://docs.cloud.google.com/model-armor/screen-images#embedded-images-in-documents)):** If a `≤ 4 MB` PDF contains `> 5` embedded images (or `> 65k` tokens), Model Armor returns `EXECUTION_SKIPPED` at **$0 Model Armor token cost** and the adapter automatically escalates it to **Document AI Enterprise OCR** (`enableNativePdfParsing=true`), extracting both digital text and OCR text from embedded images and scanned pages with zero local PDF parsers. Optional **Document AI Layout Parser** handles `> 4 MB` Office files (`DOCX`/`XLSX`/`PPTX`).
- **Text, Token & URL Limits ([65k tokens / 0.5 MB SDP / 256 URLs](https://docs.cloud.google.com/model-armor/quotas#token-limits)):** Long text, CSVs, and Document AI outputs are split deterministically via ~35 lines of Python stdlib into overlapping chunks (`≤ 240 KB` UTF-8 & `≤ 58k` tokens) with parallel `200`-URL batching so nothing past a boundary or URL #256 is ever missed.
- **Regional Availability & Compliance ([US / EU Multi-Region](https://docs.cloud.google.com/model-armor/feature-availability-by-region)):** Multimodal text + image screening requires **US** or **EU** multi-regions. Apigee X, Cloud Run, Document AI, and Model Armor co-locate in the same multi-region inside a single **VPC Service Controls perimeter** using **Private Service Connect (PSC)** endpoints and optional [CMEK encryption](https://cloud.google.com/document-ai/docs/manage/encryption/cmek).

### Shared Responsibility & Banking Governance Comparison

| Governance Dimension | Option 1: Native Only (`≤ 4 MB`) | **Option 2: Managed-First (Recommended for Banks)** | Option 3: Custom OSS Pre-Processing |
| :--- | :--- | :--- | :--- |
| **Third-Party File/Image Parsers** | None | **None (Zero OSS parsers; transport + stdlib only)** | `PyMuPDF`/`pypdf`, `Pillow`, `openpyxl`, `defusedxml` |
| **Document Extraction SLA & CVE Ownership** | Google-managed | **Google-managed ([Document AI](https://cloud.google.com/document-ai/docs/security-compliance) SLA, VPC-SC, CMEK)** | Customer-owned container patching & parser CVEs |
| **Security Verdict Authority** | 100% Model Armor | **100% Google Model Armor (zero custom verdicts)** | 100% Model Armor (after custom OSS unpacking) |
| **Inline Scope (`≤ 10 MB`)** | Rejects `> 4 MB` & `> 5` imgs | **Full `≤ 10 MB` (`≤ 30p` PDF OCR / `≤ 15p` Office Layout)** | Full `≤ 10 MB` (incl. `> 4 MB` image tiling/re-encoding) |
| **Extra Extraction Cost (`> 4 MB`)** | $0 | **$0 on Path A (`≤ 4 MB`); `$1.50/1k` pages OCR (`> 4 MB`)** | $0 API cost (higher Cloud Run RAM/CPU + audit cost) |

---

## 2. System Architecture & Managed Dual-Path Execution Model

For every inline request up to **10 MB**, Apigee calls a stateless, private Cloud Run Managed-First Adapter (`--no-allow-unauthenticated`) via [`ServiceCallout`](https://cloud.google.com/apigee/docs/api-platform/reference/policies/service-callout-policy) using native [Google OIDC Authentication](https://cloud.google.com/apigee/docs/api-platform/security/google-auth/overview) (required because Apigee's built-in [`SanitizeUserPrompt`](https://cloud.google.com/apigee/docs/api-platform/reference/policies/sanitize-user-prompt-policy) policy does not support PDFs or non-text attachments, while [Cloud Run supports up to 32 MiB over HTTP/1.1 and unlimited HTTP/2](https://cloud.google.com/run/quotas)). The adapter runs a pure-stdlib pre-flight gate (**`< 5 ms`**, zero OSS file parsers) and routes traffic cleanly across two managed paths:

1. **Path A — Direct Model Armor Fast Path (`≤ 4 MB` | `~0.2 – 1.2 s` | `0` Document AI Calls):** Payloads `≤ 4 MB` in native formats (`TEXT`, `CSV`, `PDF`, `DOCX`, `XLSX`, `PPTX`, `JPEG`, `PNG`, `BMP`) go straight to a single multimodal Model Armor template in one API call — delivering full Visual Scan + Built-in OCR + PI/SDP/RAI/URL screening at $0 extra extraction cost. If Model Armor returns `EXECUTION_SKIPPED` on a `≤ 4 MB` document (e.g., `> 5` embedded images or `> 65k` tokens), the adapter automatically escalates it to Path B with zero local PDF parsing.
2. **Path B — Google-Managed Document AI Pipeline (`> 4 MB – 10 MB` or Path-A Skipped | `~2.5 – 9.0 s`):** PDFs exceeding 4 MB (or skipped on Path A) are extracted by **Google-Managed Document AI Enterprise OCR** (`imagelessMode=true`, `enableNativePdfParsing=true`), and `> 4 MB` Office files by optional **Document AI Layout Parser** (while large plain text / CSV skips Document AI entirely). Extracted text is bounded via ~35 lines of stdlib splitting and scanned concurrently over HTTP/2 by **Model Armor** with Fail-Fast cancellation and strict Fail-Closed `executionState` verification.

![Figure 1: Option 2 Managed-First Sanitization Architecture and Decision Workflow](assets/option2_decision_architecture.png)

*Figure 1: Option 2 Managed-First Sanitization Architecture and Decision Workflow (Google Document AI + Model Armor, Zero OSS File Parsers)*

**Streaming Text & Long Agent Runs:** Apigee `ServiceCallout` handles standard buffered requests (up to 10 MB). For live streaming text or long-running agents, bypass `ServiceCallout` and call Model Armor's [streaming APIs](https://docs.cloud.google.com/model-armor/sanitize-prompts-responses#sanitize-streaming) (`StreamSanitizeUserPrompt` / `StreamSanitizeModelResponse`, or ADK `streamQuery`) in **real-time mode**, which scans chunks up to 10,000 tokens each with **unlimited total tokens** *(by contrast, buffered streaming mode is capped at 10,000 total tokens for PI, RAI, and CSAM filters)*.

---

## 3. End-to-End Customer Flow & Component Specifications

### A. Pure-Stdlib Pre-Flight Gate & Direct Fast Path (`≤ 4 MB`)

Upon arrival in Cloud Run, a minimal Python stdlib Pre-Flight Gate (`< 5 ms`, zero third-party parsers) enforces four strict controls before invoking any Google Cloud API:

- **Magic-Byte Allow-List & Binary Rejection:** Inspects raw file header signatures (never trusting extensions or MIME headers) and immediately blocks executables, archives, and unknown binaries (`HTTP 415`, $0 GCP API spend).
- **OOXML Zip Header Guard (Zero Extraction, Zero XML Parsing):** For `DOCX`/`XLSX`/`PPTX` payloads (`PK\x03\x04`), reads only the ZIP central directory via Python stdlib `zipfile.infolist()` to block zip-slip traversal (`../`) and zip-bomb uncompressed expansion (`> 50 MiB` or `> 500` entries) with `HTTP 422` without ever extracting or parsing XML.
- **Full-Payload UTF-8 & Size/Token/URL Gate:** Validates bounded `≤ 10 MiB` UTF-8 text without slicing across multi-byte characters, routes plain text and `< 69 B` CSVs safely via native text input (avoiding Model Armor's `< 69 B` `byteItem` error), and checks `≤ 480 KB` SDP / `≤ 58k` tokens / `≤ 256` URLs.
- **Zero-Parser Path-A Auto-Escalation (`EXECUTION_SKIPPED` Safety Net):** Because no local PDF library inspects embedded images beforehand, `≤ 4 MB` PDFs enter Path A directly. When a small PDF contains `> 5` embedded images, Model Armor returns `EXECUTION_SKIPPED` ([exempt from Model Armor image token billing](https://docs.cloud.google.com/model-armor/screen-images#tokens)) and the adapter transparently escalates the PDF to Google-Managed Document AI Enterprise OCR.

### B. Google-Managed Document AI Extraction (`> 4 MB – 10 MB` or Skipped Docs)

Replaces all open-source PDF, Office, and image libraries with SLA-backed Google Cloud Document AI APIs running inside the bank's VPC-SC perimeter with zero disk persistence:

1. **Enterprise Document OCR (`OCR_PROCESSOR` — PDFs `> 4 MB` or Path-A Skipped):** Calls Document AI v1 `:process` with `imagelessMode: true` (extending online synchronous capacity from 15 to **[30 pages](https://cloud.google.com/document-ai/limits)**) and **[`enableNativePdfParsing: true`](https://cloud.google.com/document-ai/docs/process-documents-ocr)**. This hybrid mode natively reads digital PDF text layers AND automatically executes optical OCR across scanned pages and embedded images inside the PDF, returning one unified text stream at **[$1.50 per 1,000 pages](https://cloud.google.com/document-ai/pricing)** (first 1,000 pages/month free). Password-protected PDFs fail closed immediately (`HTTP 403 ENCRYPTED_DOCUMENT`).
2. **Optional Layout Parser (`LAYOUT_PARSER_PROCESSOR` — `> 4 MB` Office Files):** `OCR_PROCESSOR` does not accept `DOCX`/`XLSX`/`PPTX`; `≤ 4 MB` Office files already pass directly through Path A at $0 Document AI cost. For `> 4 MB` Office files, enabling optional [Document AI Layout Parser](https://cloud.google.com/document-ai/docs/layout-parse-chunk) flattens text blocks, lists, and table rows (`Col1 | Col2`) synchronously up to **15 pages** (`$10.00 / 1,000 pages`). If left unconfigured, `> 4 MB` Office files fail closed cleanly (`HTTP 503`) for async GCS handling.
3. **Standalone Image Visual Safety Guard (Default Fail-Closed):** Because Document AI OCR extracts **text only** (no visual CSAM or visual unsafe-imagery detection), standalone images `> 4 MB` or in unsupported formats (`WebP`, `GIF`, `TIFF`) are **rejected fail-closed by default (`HTTP 413` / `415`)** with clear guidance to submit standalone images `≤ 4 MB` in `JPEG`/`PNG`/`BMP` so Model Armor runs full native Visual + OCR inspection. *(An explicit opt-in flag `ALLOW_IMAGE_OCR_ONLY_FALLBACK=true` is available strictly for approved text-only screenshot/receipt workflows, while still fail-closing on zero-text visual-only images.)*
4. **Large Text & CSV Bypass (`0` Document AI Calls):** Plain text and CSV payloads exceeding `480 KB` / `58k` tokens / `256` URLs skip Document AI entirely ($0 extraction cost, `< 10 ms`) and proceed straight to Section 3.C splitting.

### C. Deterministic ~35-Line Pure-Stdlib Splitting & Parallel Model Armor

![Figure 2: End-to-End 5-Stage Managed-First Sanitization Pipeline (Google Document AI + Model Armor)](assets/option2_5stage_pipeline.png)

*Figure 2: Transparent 5-Stage Managed-First Pipeline — Zero OSS File Parsers, Pure-Stdlib Bounding, Parallel HTTP/2 Model Armor, and Fail-Closed Verdict Audit*

Rather than introducing third-party chunking frameworks, extracted text is bounded in ~35 lines of auditable Python stdlib to stay safely inside [Model Armor's token, SDP byte, and URL limits](https://docs.cloud.google.com/model-armor/quotas):

1. **Dual Size & Token Ceiling:** Each chunk is bounded at both `≤ 240 KB` UTF-8 bytes (well under the `0.5 MB` SDP cap, even for multi-byte non-English text) and `≤ 58,000` tokens (estimated conservatively at `3.5` chars/token to remain below the `65,536`-token PI/RAI/CSAM limit).
2. **Newline Snapping & CSV Header Repetition:** Looks back up to `1,000` characters to split cleanly on newline (`\n`) boundaries so sentences and table rows are never cut mid-record. For CSV files, the header row is repeated at the top of every chunk so SDP retains column context (`SSN`, `Account_ID`).
3. **Sliding-Window Overlap (`~512` tokens / `2,048` chars):** Every subsequent chunk repeats the trailing `2,048` characters of the previous chunk so PII or prompt injections spanning a split boundary always appear intact in at least one Model Armor scan.
4. **URL Deduplication & `200`-URL Batching:** Whenever extracted text contains `> 256` unique HTTP(S) URLs, all unique links are deduplicated and screened in separate `200`-URL batches so malicious links past Model Armor's [256-URL cap](https://docs.cloud.google.com/model-armor/quotas#token-limits) are never missed.
5. **Parallel HTTP/2 Screening, Companion SDP & Fail-Fast Cancellation:** All text chunks and URL batches execute concurrently over `8` HTTP/2 streams against Model Armor (`US` or `EU`). When a companion regional SDP template is configured, **both** primary and companion templates execute in parallel (preventing silent filter omission). On the first confirmed `MATCH_FOUND`, in-flight tasks cancel immediately to minimize latency and preserve the `1,200 QPM` project quota.

### D. Fail-Closed Enforcement & Real-World Banking Walkthrough

- **Strict `executionState` Audit:** **100% of security verdicts originate from Google Model Armor.** Every unit and every active filter must return `EXECUTION_SUCCESS` / `EXECUTION_FINISHED`. Confirmed hits return **`BLOCKED` (`HTTP 403`)**; any unresolved `EXECUTION_SKIPPED`, Document AI page-limit error (`> 30p` OCR / `> 15p` Layout), HTTP `429` throttle, or compute timeout triggers a **fail-closed block (`HTTP 503`)**. Metadata-only audit logs never record raw customer text or PII.

> **Walkthrough Example (8 MB Mortgage Loan Application PDF — 14 Digital Pages, 4 Scanned ID Pages, 12 Embedded Images):** Native Model Armor skips this entire file (`> 4 MB` and `> 5` embedded images) and returns `NO_MATCH_FOUND`. With Option 2, Apigee passes the intact 8 MB binary to Cloud Run over PSC with Google OIDC; the pure-stdlib Pre-Flight Gate validates the `%PDF-` signature (`< 2 ms`, zero OSS parsers) and routes directly to **Google-Managed Document AI Enterprise OCR** (`imagelessMode=true`, `enableNativePdfParsing=true`). In ~3.2 s, Document AI extracts all 14 digital pages plus OCR text from all 4 scanned IDs and 12 embedded images inside the bank's VPC-SC perimeter. The ~35-line splitter creates 2 overlapping chunks (`≤ 240 KB`), parallel HTTP/2 Model Armor calls detect an unmasked SSN + embedded prompt injection on scanned page 16, fail-fast cancellation aborts remaining calls, and Apigee returns `HTTP 403` cleanly in **~4.5 seconds** with zero disk writes and zero third-party parser libraries.

---

## 4. Architecture Hardening & Transparent Boundaries (Adversarial Review)

Prior to finalization, Option 2 underwent a full adversarial architecture review verified against live Google Cloud documentation and offline regression tests (`10/10` unit tests passing, zero OSS parsers imported):

| Boundary / Risk Area | Hardened Control in Option 2 | Operational Guidance |
| :--- | :--- | :--- |
| **Visual-Only Safety on `> 4 MB` Images** | **Fail-Closed Visual Guard (`HTTP 413/415`):** Rejects `> 4 MB` & `WebP`/`GIF`/`TIFF` standalone images by default because Document AI OCR inspects text only. | Keep standalone images `≤ 4 MB` JPEG/PNG/BMP so Path A runs full Model Armor Visual + OCR natively. *(Note: `> 4 MB` / `> 5`-image PDFs receive 100% digital + embedded-image text/OCR screening via Document AI + Model Armor.)* |
| **Document AI Sync Page Cap (`30p` / `15p`)** | Deterministic fail-closed `HTTP 503` (`DOCAI_PAGE_LIMIT_EXCEEDED`) reporting exact processor cap (`30p` OCR vs. `15p` Layout). | Route documents `> 30` pages (PDF) or `> 15` pages (`> 4 MB` Office) to the **Async GCS + Document AI Batch** flow (Section 5, up to `500` pages / `1 GB`). |
| **Layered Sync Latency Budget** | Strict nesting: **Internal `22 s` < Apigee `25–30 s` < Cloud Run `35 s`**. Document AI capped at `min(14 s, rem − 3 s)` reserving `≥ 3 s` for Model Armor. | Prevents raw Apigee `504` timeouts even on Path-A fallback → 30-page OCR → parallel Model Armor flows. |
| **Companion Regional SDP Templates** | Parallel dispatch to **both** primary multimodal template and companion SDP template on every text and document unit. | Eliminates silent omission of PI/RAI/Malicious URI filters when regional SDP policies live in a separate template. |
| **Dual-API Quota & VPC-SC / PSC Isolation** | Bounded `8`-stream HTTP/2 concurrency + Fail-Fast cancellation; standard regional `.googleapis.com` endpoints compatible with PSC private DNS. | Size quotas for **both** Document AI online RPM and Model Armor `1,200 QPM`; place Apigee, Cloud Run, Document AI, and Model Armor in one VPC-SC perimeter. |

---

## 5. Asynchronous Design (`> 10 MB` or `> 30 Pages`)

- **Inline Synchronous Boundary (`≤ 10 MB` & `≤ 30` PDF Pages / `≤ 15` Office `> 4 MB` Pages):** Validated synchronously via Apigee `ServiceCallout` in Cloud Run memory with zero persistent storage.
- **Large or Multi-Hundred-Page Uploads (`> 10 MB` or `> 30` Pages — Still 100% Google-Managed):** Payloads exceeding [Apigee's 10 MB inline cap](https://cloud.google.com/apigee/docs/api-platform/reference/limits) or Document AI's synchronous page ceiling upload directly to a staging bucket via [Cloud Storage Signed URLs](https://cloud.google.com/storage/docs/access-control/signed-urls), bypassing Apigee's data plane. An Eventarc trigger invokes **Google-Managed Document AI Asynchronous Batch Processing (`batchProcessDocuments`)** — scaling up to **[500 pages and 1 GB per file](https://cloud.google.com/document-ai/limits)** (5,000 files/batch) with zero third-party OSS parsers — followed by the identical Cloud Run splitter and parallel Model Armor screening pipeline before releasing the clean document to downstream AI services.

---

## 6. Proposed Solution Limits

### Synchronous Design Limits (Inline via Apigee `ServiceCallout`)

- **Region:** [US or EU multi-region](https://docs.cloud.google.com/model-armor/feature-availability-by-region) required for multimodal text + image screening, co-located with Document AI (`us` / `eu`) inside the same VPC-SC perimeter *(text-only Model Armor is supported in additional [regional locations](https://docs.cloud.google.com/model-armor/locations))*.
- **Max Payload Size:** **10 MB** inline cap ([Apigee default payload buffer](https://cloud.google.com/apigee/docs/api-platform/reference/limits); ~7.3 MB raw file if Base64-encoded). Standalone images are capped at **4 MB** (`JPEG`/`PNG`/`BMP`) by default for native Model Armor Visual + OCR screening.
- **Synchronous Page Cap (`> 4 MB` or Skipped Docs):** Up to **[30 pages](https://cloud.google.com/document-ai/limits)** for PDFs via Document AI Enterprise OCR (`imagelessMode=true`), and up to **15 pages** for `> 4 MB` Office files (`DOCX`/`XLSX`/`PPTX`) via optional Document AI Layout Parser.
- **Memory (Cloud Run Thin Adapter):** In-memory only — recommended **1 GiB RAM / 2 vCPU** (lower than custom OSS parsing because Document AI offloads binary/image rendering; Cloud Run supports up to [32 GiB RAM / 8 vCPU](https://cloud.google.com/run/docs/configuring/services/memory-limits)).
- **Layered Timeout Budget:** Recommended **25–30 s** Apigee `ServiceCallout` timeout ([Apigee default is 55 s](https://cloud.google.com/apigee/docs/api-platform/reference/policies/service-callout-policy)), **22 s** Cloud Run internal budget (`≤ 14 s` Document AI + `≥ 3 s` reserved Model Armor window), and **35 s** Cloud Run service timeout.
- **Throughput Quota:** Governed by Model Armor's default **[1,200 QPM per project](https://docs.cloud.google.com/model-armor/quotas)** and [Document AI online processing quotas](https://cloud.google.com/document-ai/limits) *(both increasable via Cloud Customer Care)*.

### Asynchronous Design Limits (Cloud Storage Signed URL → Document AI Batch → Cloud Run)

- **Region:** [US or EU multi-region](https://docs.cloud.google.com/model-armor/feature-availability-by-region) for Model Armor and Document AI (`us` / `eu`), with Cloud Storage staging/clean buckets co-located in the same multi-region under VPC-SC and [CMEK](https://cloud.google.com/document-ai/docs/manage/encryption/cmek).
- **Max Payload Size & Page Cap:** Cloud Storage supports up to **[5 TiB per object](https://cloud.google.com/storage/quotas)** via [resumable Signed URLs](https://cloud.google.com/storage/docs/access-control/signed-urls); Google-managed Document AI batch processing natively supports up to **[1 GB and 500 pages per document](https://cloud.google.com/document-ai/limits)** (up to 5,000 files per batch) with zero third-party OSS parsers.
- **Memory (Cloud Run Worker / Job):** Recommended **1–2 GiB RAM** (up to [32 GiB RAM / 8 vCPU](https://cloud.google.com/run/docs/configuring/services/memory-limits)) streaming extracted Document AI JSON output shards directly to Model Armor.
- **Execution Timeout:** Up to **[60 minutes](https://cloud.google.com/run/docs/configuring/request-timeout)** on Cloud Run Services, or up to **[168 hours (7 days)](https://cloud.google.com/run/docs/configuring/task-timeout)** on Cloud Run Jobs.
- **Throughput Quota:** Governed by Model Armor's **[1,200 QPM per project](https://docs.cloud.google.com/model-armor/quotas)** and Document AI batch concurrency quotas, smoothed asynchronously via Cloud Tasks / Eventarc queueing and bounded HTTP/2 concurrency.
