# Apigee Model Armor Integration Architecture

*Enterprise Solution Design — Banking Managed-First Architecture (Google Document AI + Model Armor)*

**Scope:** Apigee Inline ServiceCallout (≤ 10 MB) + Async Batch (> 10 MB / > 30p) | **Deployment:** Multi-Region (US/EU) | **Governance:** Zero OSS File Parsers • Managed GCP SLA • Fail-Closed

---

## 1. Executive Summary & Banking Governance Rationale

[Google Cloud Model Armor](https://docs.cloud.google.com/model-armor/overview) provides managed AI guardrails for prompts and attachments, but enterprise documents frequently exceed its [official size, token, URL, and embedded-image limits](https://docs.cloud.google.com/model-armor/quotas). When an attachment crosses those ceilings, Model Armor returns **`EXECUTION_SKIPPED`** alongside `NO_MATCH_FOUND` — creating a silent fail-open risk if unchecked.

In regulated banking environments, embedding third-party open-source document and image parsers (`PyMuPDF`, `pypdf`, `Pillow`, `openpyxl`, XML libraries) inside the security boundary introduces ongoing CVE ownership, AGPL licensing exposure, and custom-code maintenance debt. **Option 2 (Managed-First Thin Adapter)** eliminates that risk by delegating **100% of binary document extraction and 100% of security verdicts to Google-managed, SLA-backed GCP services** ([Document AI](https://cloud.google.com/document-ai/docs/process-documents-ocr) and [Model Armor](https://docs.cloud.google.com/model-armor/overview)), keeping Cloud Run strictly a minimal stateless transport (`1 GiB RAM`) and ~35-line pure-stdlib text splitter.

### Platform Limits & Managed-First Mitigations (Official GCP Documentation)

- **Apigee Inline Cap ([10 MB](https://cloud.google.com/apigee/docs/api-platform/reference/limits)):** `ServiceCallout` buffers up to 10 MB inline (~7.3 MB raw if Base64-encoded). Raw binary passthrough prevents UTF-8 corruption; larger payloads (`> 10 MB`) or heavy page counts (`> 30` pages) offload to an asynchronous Cloud Storage + Document AI Batch pipeline.
- **File & Image Size ([≤ 4 MB](https://docs.cloud.google.com/model-armor/quotas#input-size-limit)):** Payloads `≤ 4 MB` enter the **Direct Model Armor Fast Path** at `$0` extra extraction cost. PDFs `> 4 MB` route to **Google-Managed Document AI Enterprise OCR**; standalone images `> 4 MB` or in unsupported formats fail closed by default (`HTTP 413/415`) so standalone images always receive full Model Armor Visual + OCR screening.
- **Embedded Images & Office Files ([≤ 5 images; JPEG/PNG/BMP](https://docs.cloud.google.com/model-armor/screen-images#embedded-images-in-documents) | [Supported Docs](https://docs.cloud.google.com/model-armor/overview#ma-support-screening-pdfs)):** When a `≤ 4 MB` PDF hides `> 5` embedded images or a dense Excel workbook (`XLSX`) exceeds inline token/SDP limits, Model Armor returns `EXECUTION_SKIPPED` ([exempt from Model Armor size/image-cap token billing](https://docs.cloud.google.com/model-armor/screen-images#tokens)) and the adapter automatically escalates to **Document AI Enterprise OCR** (`enableNativePdfParsing=true`) or **Document AI Layout Parser** with zero local PDF/XML libraries.
- **Text, Token & URL Limits ([65,536 tokens / 0.5 MB SDP / 256 URLs](https://docs.cloud.google.com/model-armor/quotas#token-limits)):** Long text, CSVs, and Document AI outputs are split deterministically via ~35 lines of Python stdlib into overlapping chunks (`≤ 240 KB` UTF-8 & `≤ 58k` tokens) with parallel `200`-URL batching so nothing past a chunk boundary or URL #256 is ever missed.
- **Regional Availability & Perimeter Isolation ([US / EU Multi-Region](https://docs.cloud.google.com/model-armor/feature-availability-by-region) | [VPC-SC](https://cloud.google.com/vpc-service-controls/docs/overview) | [PSC](https://cloud.google.com/vpc/docs/private-service-connect)):** Multimodal text + image screening requires **US** or **EU** multi-regions. Apigee X, Cloud Run, Document AI, and Model Armor co-locate in one VPC Service Controls perimeter over Private Service Connect (PSC) endpoints with optional [CMEK encryption](https://cloud.google.com/document-ai/docs/manage/encryption/cmek).

### Banking Governance Comparison (Backed by 60-Document Live Enterprise Benchmark)

| Governance & Performance Dimension | Option 1: Native Only (`≤ 4 MB`) | **Option 2: Managed-First (Recommended)** | Option 3: Custom OSS Parsers |
| :--- | :--- | :--- | :--- |
| **Third-Party File/Image Parsers** | None | **None — zero OSS parsers** (transport + stdlib only) | `PyMuPDF` (AGPL), `Pillow`, `defusedxml`, `openpyxl` |
| **Extraction SLA & CVE Ownership** | Google-managed | **Google-managed ([Document AI SLA](https://cloud.google.com/document-ai/docs/security-compliance), VPC-SC, CMEK)** | Customer owns parser CVEs & format maintenance |
| **Real Enterprise Clean Pass Rate (60-Doc Eval)** | Fails `> 4 MB`, `> 5` imgs & dense XLSX | **`93.3%` inline (`100%` on real `XLSX`/`DOCX`/`PPTX`)** | `86.7%` inline (custom code missed `XLSX`/`PPTX`) |
| **Model Armor QPM Efficiency (`1,200 QPM` Cap)** | Lowest calls (limited scope) | **`60.7%` fewer MA calls (`2.65/doc`; `30×` less on 97-img PDF)** | `2.54×` higher QPM burn (`6.74/doc`; `61` calls/heavy PDF) |
| **Inline Scope & Trade-Off Boundary** | Rejects `> 4 MB` & `> 5` imgs | **`≤ 10 MB`, `≤ 30p` PDF / `≤ 15p` Office (`> 30p` → Async Batch)** | Handles `> 30p` PDFs & `> 4 MB` PNGs inline (`2×` faster p50) |

---

## 2. System Architecture & Unified Sync + Async Execution Model

For every inline request up to **10 MB**, Apigee calls a private, stateless Cloud Run Thin Adapter (`--no-allow-unauthenticated`, `1 GiB RAM`) via [`ServiceCallout`](https://cloud.google.com/apigee/docs/api-platform/reference/policies/service-callout-policy) using native [Google OIDC Authentication](https://cloud.google.com/apigee/docs/api-platform/security/google-auth/overview) *(required because Apigee's built-in [`SanitizeUserPrompt`](https://cloud.google.com/apigee/docs/api-platform/reference/policies/sanitize-user-prompt-policy) policy does not support PDFs or binary documents, while [Cloud Run supports up to 32 MiB over HTTP/1.1 and unlimited HTTP/2](https://cloud.google.com/run/quotas))*. The adapter runs a pure-stdlib Pre-Flight Gate (**`< 5 ms`**, zero OSS parsers) and routes across two managed paths, while workloads `> 10 MB` or `> 30` pages route seamlessly to the Async Cloud Storage + Document AI Batch flow:

1. **Path A — Direct Model Armor Fast Path (`≤ 4 MB` | `~0.3 – 2.5 s` | `0` Document AI Calls):** Payloads `≤ 4 MB` in native formats (`Text`, `CSV`, `PDF`, `DOCX`, `XLSX`, `PPTX`, `JPEG`, `PNG`, `BMP`) go straight to Model Armor in 1–2 parallel calls (primary multimodal + optional companion SDP) at `$0` extra extraction cost. Even multi-dozen-page digital PDFs (`≤ 4 MB`) clear Path A directly when within Model Armor limits. If Model Armor returns `EXECUTION_SKIPPED` (e.g., `> 5` embedded images or dense multi-sheet Excel), the adapter automatically escalates to Path B with zero local PDF/XML parsing.
2. **Path B — Google-Managed Document AI Pipeline (`> 4 MB – 10 MB` or Path-A Skipped | `~2.3 – 8.4 s`):** PDFs are extracted by **Google-Managed [Document AI Enterprise OCR](https://cloud.google.com/document-ai/docs/process-documents-ocr)** (`imagelessMode=true`, `enableNativePdfParsing=true`), and Office files (`DOCX`/`XLSX`/`PPTX`) by **[Document AI Layout Parser](https://cloud.google.com/document-ai/docs/layout-parse-chunk)** (large Text/CSV skips Document AI completely). Extracted text is bounded via ~35 lines of stdlib splitting and scanned concurrently over HTTP/2 by **Model Armor** with Fail-Fast cancellation and strict Fail-Closed `executionState` enforcement.

![Figure 1: End-to-End Banking Architecture — Managed-First AI Sanitization (Sync ≤ 10 MB + Async > 10 MB / > 30p)](assets/option2_decision_architecture.png)

*Figure 1: Self-Explanatory End-to-End Banking Architecture — Unified Synchronous Inline (`≤ 10 MB`) & Asynchronous Batch (`> 10 MB` / `> 30p`) Flow inside VPC Service Controls*

**Streaming Text & Long Agent Runs:** Apigee `ServiceCallout` handles buffered requests (`≤ 10 MB`). For live streaming text or long-running agents, bypass `ServiceCallout` and call Model Armor's [streaming APIs](https://docs.cloud.google.com/model-armor/sanitize-prompts-responses#sanitize-streaming) (`StreamSanitizeUserPrompt` / `StreamSanitizeModelResponse`, or ADK `streamQuery`) in **real-time mode** (`10,000` tokens/chunk, **unlimited total tokens**; *by contrast, buffered streaming mode caps PI, RAI, and CSAM at `10,000` total tokens*).

---

## 3. End-to-End Flow & Component Specifications

### A. Pure-Stdlib Pre-Flight Gate & Direct Fast Path (`≤ 4 MB`)

Upon arrival in Cloud Run, a minimal Python stdlib Pre-Flight Gate (`< 5 ms`, zero third-party file or image parsers) enforces four controls before invoking any Google Cloud API:

- **Magic-Byte Allow-List & Binary Rejection:** Inspects raw file header bytes (never trusting extensions or MIME headers) and immediately blocks executables, generic ZIP archives, and unknown binaries (`HTTP 415`, `$0` GCP API spend).
- **OOXML Zip Header Guard (Zero Extraction, Zero XML Parsing):** For `DOCX`/`XLSX`/`PPTX` files (`PK\x03\x04`), inspects only the ZIP central directory via Python stdlib `zipfile.infolist()` to reject zip-slip traversal (`../`) and zip-bomb expansion (`> 50 MiB` or `> 500` entries) with `HTTP 422` without ever extracting or parsing XML.
- **Full-Payload UTF-8 & Size/Token/URL Gate:** Validates bounded `≤ 10 MiB` UTF-8 text without slicing across multi-byte characters, routes plain text and `< 69 B` CSVs safely via native text input (avoiding Model Armor's `< 69 B` `byteItem` error), and checks `≤ 480 KB` SDP / `≤ 58k` tokens / `≤ 256` URLs.
- **Zero-Parser Path-A Auto-Escalation (`EXECUTION_SKIPPED` Safety Net):** Without local PDF or Excel libraries inspecting contents beforehand, `≤ 4 MB` documents enter Path A directly. When a PDF exceeds `5` embedded images or a multi-sheet Excel workbook exceeds inline SDP/token ceilings, Model Armor returns `EXECUTION_SKIPPED` ([exempt from size/image-cap token billing](https://docs.cloud.google.com/model-armor/screen-images#tokens)) and the adapter automatically escalates to Document AI.

### B. Google-Managed Document AI Extraction (`> 4 MB – 10 MB` or Path-A Skipped)

Replaces all open-source PDF, Office, and image libraries with SLA-backed Google Cloud Document AI APIs running inside the bank's VPC-SC perimeter with zero persistent disk storage:

1. **Enterprise Document OCR (`OCR_PROCESSOR` — PDFs `> 4 MB` or Path-A Skipped):** Calls Document AI v1 `:process` with `imagelessMode: true` (extending online synchronous capacity from 15 to **[30 pages](https://cloud.google.com/document-ai/limits)**) and **[`enableNativePdfParsing: true`](https://cloud.google.com/document-ai/docs/process-documents-ocr)**. This hybrid mode reads digital PDF text layers natively AND automatically runs optical OCR on scanned pages and embedded images inside the PDF, returning one unified text stream at **[$1.50 per 1,000 pages](https://cloud.google.com/document-ai/pricing)** (first 1,000 pages/month free). Password-protected PDFs fail closed (`HTTP 403`).
2. **Layout Parser (`LAYOUT_PARSER_PROCESSOR` — `> 4 MB` Office & Dense `≤ 4 MB` Excel):** `OCR_PROCESSOR` does not accept `DOCX`/`XLSX`/`PPTX`. Enabling **[Document AI Layout Parser](https://cloud.google.com/document-ai/docs/layout-parse-chunk)** handles both `> 4 MB` Office files AND dense `≤ 4 MB` Excel workbooks that auto-escalate from Path A, flattening sheets, lists, and table rows (`Col1 | Col2`) synchronously up to **[15 pages](https://cloud.google.com/document-ai/limits)** (`$10.00 / 1,000 pages`). If left unconfigured, Office escalations fail closed cleanly (`HTTP 503`).
3. **Standalone Image Visual Safety Guard (Default Fail-Closed):** Because Document AI OCR inspects **text only** (no visual CSAM or visual unsafe-imagery detection), standalone images `> 4 MB` or in unsupported formats (`WebP`, `GIF`, `TIFF`) fail closed immediately (`HTTP 413` / `415`, `0 ms`, `$0` API spend). Clients keep standalone images `≤ 4 MB` in `JPEG`/`PNG`/`BMP` so Model Armor runs full native [Visual + Built-in OCR](https://docs.cloud.google.com/model-armor/screen-images) on Path A. *(An opt-in flag `ALLOW_IMAGE_OCR_ONLY_FALLBACK=true` exists strictly for approved text-only receipt/scan workflows, still fail-closing on zero-text visual-only images.)*
4. **Large Text & CSV Bypass (`0` Document AI Calls):** Plain text, HTML, and CSV payloads exceeding `480 KB` / `58k` tokens / `256` URLs skip Document AI entirely (`$0` extraction cost, `< 10 ms`) straight to Section 3.C splitting.

### C. Deterministic ~35-Line Pure-Stdlib Splitting & Parallel Model Armor

![Figure 2: Transparent 5-Stage Managed-First Pipeline (Document AI + Model Armor)](assets/option2_5stage_pipeline.png)

*Figure 2: Transparent 5-Stage Managed-First Pipeline — Pure-Stdlib Pre-Flight, Google Document AI, ~35-Line Bounded Splitter, Parallel HTTP/2 Model Armor & Fail-Closed Audit*

Rather than introducing third-party chunking frameworks, extracted text is bounded in ~35 lines of auditable Python stdlib to remain safely under [Model Armor's token, SDP byte, and URL caps](https://docs.cloud.google.com/model-armor/quotas):

1. **Dual Size & Token Ceiling:** Caps every chunk at both `≤ 240 KB` UTF-8 bytes (well under the `0.5 MB` SDP cap, even for multi-byte non-English text) and `≤ 58,000` tokens (estimated conservatively at `3.5` chars/token below the `65,536`-token PI/RAI/CSAM cap).
2. **Newline Snapping & CSV Header Repetition:** Looks back up to `1,000` characters to split on newline (`\n`) boundaries so sentences and table rows are never cut mid-record. For CSVs, the header row repeats on every chunk so SDP preserves column context (`SSN`, `Account_ID`).
3. **Sliding-Window Overlap (`~512` tokens / `2,048` chars):** Every new chunk repeats the trailing `2,048` characters of the previous chunk so sensitive data or prompt injections spanning a split boundary always appear intact in at least one scan.
4. **URL Deduplication & `200`-URL Batching:** Whenever extracted text contains `> 256` unique HTTP(S) URLs, all links are deduplicated and screened in separate `200`-URL batches so malicious links past Model Armor's [256-URL cap](https://docs.cloud.google.com/model-armor/quotas#token-limits) are never missed.
5. **Parallel HTTP/2 Screening, Companion SDP & Fail-Fast Cancellation:** All chunks and URL batches execute concurrently over `8` HTTP/2 streams against Model Armor (`US`/`EU`). When a companion regional SDP template is configured, **both** primary and companion templates execute in parallel (preventing silent filter omission). On the first confirmed `MATCH_FOUND`, remaining in-flight calls cancel immediately to reduce latency and protect the `1,200 QPM` project quota.

### D. Fail-Closed Enforcement & Real-World Banking Walkthrough

- **Strict `executionState` Audit:** **100% of security verdicts originate from Google Model Armor.** Every unit and every active filter must return `EXECUTION_SUCCESS` / `EXECUTION_FINISHED`. Confirmed hits return **`BLOCKED` (`HTTP 403`)**; any unresolved `EXECUTION_SKIPPED`, Document AI page-limit error (`> 30p` OCR / `> 15p` Layout), HTTP `429` throttle, or compute timeout triggers a **fail-closed block (`HTTP 503`)**. Audit logs record metadata only — never raw customer text or PII.

> **Walkthrough Example (5 MB Mortgage Application PDF — 18 Digital Pages, 4 Scanned ID Pages, 97 Embedded Images):** Native Model Armor skips this entire file (`> 4 MB` and `> 5` images) and returns `NO_MATCH_FOUND`. With Option 2, Apigee forwards the intact 5 MB binary to Cloud Run via PSC + Google OIDC; the pure-stdlib Pre-Flight Gate validates `%PDF-` (`< 2 ms`, zero OSS parsers) and invokes **Google-Managed Document AI Enterprise OCR** (`imagelessMode=true`, `enableNativePdfParsing=true`). In ~4–6 s, Document AI extracts all 22 pages including OCR from every scanned ID and embedded image inside the bank's VPC-SC perimeter. Instead of fanning out 60+ individual image calls, the ~35-line splitter sends just 2 parallel text chunks to Model Armor (`96.7%` QPM savings), catches an unmasked SSN and prompt injection on a scanned page, aborts in-flight calls via Fail-Fast, and blocks cleanly with `HTTP 403` — zero disk writes and zero third-party file parsers.

---

## 4. Live 60-Document Empirical Validation & Hardened Boundaries

Option 2 and Option 3 were evaluated live side-by-side through Apigee X across **60 diverse enterprise documents & combinations (`120` live calls)** — spanning standard and long-page PDFs (`1–114` pages), image-heavy decks (`10–99` images), multi-sheet Excel workbooks (`XLSX`), `DOCX`/`PPTX`, PNG screenshots (`≤ 4 MB` & `> 4 MB`), HTML/`306`-URL bundles, and adversarial PI/PII/OCR/AES-256 attacks — alongside `10/10` automated offline unit tests:

| Verified Metric / Boundary | Option 2 Live Empirical Result | Hardened Control & Operational Guidance |
| :--- | :--- | :--- |
| **Security & Zero Silent Skips** | **`0 / 60` silent skips**; **`100%` (`12/12`) threat & encrypted-doc prevention** (incl. hidden OCR attack inside a 38-image PDF & malware URL #306) | Every filter verified for `EXECUTION_SUCCESS`; encrypted docs & attacks blocked `403` (zero silent fail-open). |
| **Real Office & Clean Inline Pass** | **`93.3%` (`42/45`) clean pass rate**; **`100%` (`7/7`) real `XLSX`/`DOCX`/`PPTX` passed** *(vs. `14%` on custom OSS without `openpyxl`)* | Path A clears standard docs at `$0` Doc AI; dense `XLSX` & `> 4 MB` Office auto-escalate to Google Layout Parser. |
| **Model Armor QPM & Latency** | **`151` total MA calls (`2.65/doc` — `60.7%` less QPM burn than OSS)**; `p50 = 2.38 s`, `p95 = 8.39 s` (`2` MA calls vs. `61` on 97-img PDFs) | Strict timeout nesting (**Internal `22 s` < Apigee `25–30 s` < Cloud Run `35 s`**); Doc AI capped at `min(14 s, rem − 3 s)` reserving `≥ 3 s` for Model Armor. |
| **Sync Page Cap (`30p` / `15p`)** | `46p`–`114p` `> 4 MB` PDFs failed closed cleanly (`HTTP 503 DOCAI_PAGE_LIMIT_EXCEEDED` in `0.8–1.9 s`) | Offload `> 30p` PDFs or `> 15p` Office (`> 4 MB`) to **Async GCS + Document AI Batch** (Section 5, up to `500p / 1 GB`). |
| **Visual Safety (`> 4 MB` Images)** | `4.5–4.6 MB` standalone PNGs rejected fail-closed (`0 ms`, `$0` API spend, `OVER_4MB_IMAGE_VISUAL_GUARD`) | Keep standalone images `≤ 4 MB` JPEG/PNG/BMP so Path A executes full Model Armor Visual + OCR natively. *(Note: `> 4 MB` / `> 5`-image PDFs receive 100% digital + embedded-image text/OCR screening.)* |

---

## 5. Asynchronous Design (`> 10 MB` or `> 30 Pages`)

- **Inline Synchronous Boundary (`≤ 10 MB` & `≤ 30` PDF Pages / `≤ 15` Office `> 4 MB` Pages):** Validated synchronously via Apigee `ServiceCallout` in Cloud Run memory (`1 GiB RAM`) with zero persistent storage and zero OSS file parsers.
- **Large or Multi-Hundred-Page Uploads (`> 10 MB` or `> 30` Pages — 100% Google-Managed):** Payloads exceeding [Apigee's 10 MB inline cap](https://cloud.google.com/apigee/docs/api-platform/reference/limits) or [Document AI's 30-page sync cap](https://cloud.google.com/document-ai/limits) upload directly to a staging bucket via [Cloud Storage Signed URLs](https://cloud.google.com/storage/docs/access-control/signed-urls), bypassing Apigee's data plane. Eventarc triggers **Google-Managed Document AI Batch Processing (`batchProcessDocuments`)** — scaling up to **[500 pages and 1 GB per document](https://cloud.google.com/document-ai/limits)** (`5,000` files/batch) with zero third-party OSS parsers — followed by the identical Cloud Run ~35-line splitter and parallel Model Armor screening pipeline before releasing the verified document downstream.

---

## 6. Proposed Solution Limits & Official GCP Reference Links

### Synchronous Design Limits (Inline via Apigee `ServiceCallout`)

- **Region & Perimeter:** [US or EU multi-region](https://docs.cloud.google.com/model-armor/feature-availability-by-region) required for multimodal text + image screening, co-located with Document AI (`us`/`eu`) inside one [VPC Service Controls perimeter](https://cloud.google.com/vpc-service-controls/docs/overview) over [Private Service Connect (PSC)](https://cloud.google.com/vpc/docs/private-service-connect) *(text-only Model Armor is available in additional [regional locations](https://docs.cloud.google.com/model-armor/locations))*.
- **Max Payload Size:** **10 MB** inline cap ([Apigee default payload buffer](https://cloud.google.com/apigee/docs/api-platform/reference/limits); ~7.3 MB raw if Base64-encoded). Standalone images default to **≤ 4 MB (`JPEG`/`PNG`/`BMP`)** for native [Model Armor Visual + OCR](https://docs.cloud.google.com/model-armor/screen-images).
- **Synchronous Page Cap (`> 4 MB` or Skipped Docs):** Up to **[30 pages](https://cloud.google.com/document-ai/limits)** for PDFs via [Document AI Enterprise OCR](https://cloud.google.com/document-ai/docs/process-documents-ocr) (`imagelessMode=true`; [`$1.50/1k` pages](https://cloud.google.com/document-ai/pricing)), and up to **[15 pages](https://cloud.google.com/document-ai/limits)** for Office files (`DOCX`/`XLSX`/`PPTX`) via [Document AI Layout Parser](https://cloud.google.com/document-ai/docs/layout-parse-chunk) (`$10/1k` pages).
- **Memory (Cloud Run Thin Adapter):** In-memory only — recommended **1 GiB RAM / 2 vCPU** (Cloud Run supports up to [32 GiB RAM / 8 vCPU](https://cloud.google.com/run/docs/configuring/services/memory-limits) and [32 MiB HTTP/1.1 / unlimited HTTP/2](https://cloud.google.com/run/quotas)).
- **Layered Timeout Budget:** Recommended **25–30 s** Apigee `ServiceCallout` timeout ([Apigee default is 55 s](https://cloud.google.com/apigee/docs/api-platform/reference/policies/service-callout-policy)), **22 s** Cloud Run internal budget (`≤ 14 s` Document AI + `≥ 3 s` reserved Model Armor window), and **35 s** Cloud Run service timeout.
- **Throughput Quota:** Governed by Model Armor's default **[1,200 QPM per project](https://docs.cloud.google.com/model-armor/quotas)** and [Document AI online quotas](https://cloud.google.com/document-ai/limits) *(both increasable via Cloud Customer Care)*.

### Asynchronous Design Limits (Cloud Storage Signed URL → Document AI Batch → Cloud Run)

- **Region & Encryption:** [US or EU multi-region](https://docs.cloud.google.com/model-armor/feature-availability-by-region) for Model Armor and Document AI (`us`/`eu`), with Cloud Storage staging/clean buckets co-located under [VPC-SC](https://cloud.google.com/document-ai/docs/security-compliance) and [CMEK](https://cloud.google.com/document-ai/docs/manage/encryption/cmek).
- **Max Payload Size & Page Cap:** Cloud Storage supports up to **[5 TiB per object](https://cloud.google.com/storage/quotas)** via [resumable Signed URLs](https://cloud.google.com/storage/docs/access-control/signed-urls); Google-managed Document AI batch processing natively supports up to **[1 GB and 500 pages per document](https://cloud.google.com/document-ai/limits)** (`5,000` files/batch) with zero OSS parsers.
- **Memory (Cloud Run Worker / Job):** Recommended **1–2 GiB RAM** (up to [32 GiB RAM / 8 vCPU](https://cloud.google.com/run/docs/configuring/services/memory-limits)) streaming extracted Document AI JSON shards directly to Model Armor.
- **Execution Timeout:** Up to **[60 minutes](https://cloud.google.com/run/docs/configuring/request-timeout)** on Cloud Run Services, or up to **[168 hours (7 days)](https://cloud.google.com/run/docs/configuring/task-timeout)** on Cloud Run Jobs.
- **Throughput Quota:** Governed by Model Armor's **[1,200 QPM per project](https://docs.cloud.google.com/model-armor/quotas)** and [Document AI batch concurrency quotas](https://cloud.google.com/document-ai/limits), smoothed asynchronously via queueing and bounded HTTP/2 concurrency.
