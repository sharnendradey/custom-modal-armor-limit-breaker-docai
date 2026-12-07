# Option 2: Managed-First Thin Adapter (Google Document AI + Model Armor)

**Banking-Grade Reference Implementation** for Apigee X inline (`≤ 10 MiB`) AI payload sanitization using **100% Google-managed services** ([Document AI](https://cloud.google.com/document-ai/docs/process-documents-ocr) + [Model Armor](https://docs.cloud.google.com/model-armor/overview)) with **zero third-party open-source PDF, Office, or image parsing libraries**.

---

## Why Option 2 for Banks & Regulated Enterprises

| Governance Requirement | Option 2 Implementation |
| :--- | :--- |
| **Zero OSS Binary / Document Parsers** | **No** `PyMuPDF` (no AGPL), **no** `pypdf`, **no** `Pillow`, **no** `openpyxl`, **no** `defusedxml`. Runtime dependencies are strictly standard HTTP/2 transport & Google Auth (`fastapi`, `uvicorn`, `httpx[http2]`, `google-auth`, `pydantic`). |
| **Zero Custom Security Decisions** | **100%** of allow/block decisions come strictly from Google-managed **Model Armor**. This Cloud Run service acts purely as a stateless transport, Google-managed Document AI extractor, and fixed-size text splitter. |
| **Managed GCP SLA, VPC-SC & CMEK** | Document extraction runs inside **Google-managed Document AI Enterprise OCR** (and optional **Document AI Layout Parser** for `> 4 MB` Office files) — eliminating third-party parser CVE ownership in the bank's security path. |
| **Fail-Closed by Construction** | Any `EXECUTION_SKIPPED`, encrypted PDF, `> 30`-page OCR / `> 15`-page Layout sync limit, `> 4 MB` or non-JPEG/PNG/BMP standalone image (Visual Safety Guard), HTTP `429`, or compute timeout fails closed (`HTTP 403` / `413` / `415` / `503`). Never silently fails open. |
| **100% Drop-In Apigee X Compatibility** | Emits the exact same flat Zero-JS `X-Armor-*` response headers as the companion Option 3 gateway — works directly behind the Apigee X `model-armor-limit-breaker-proxy` (`EV-ExtractVerdict`, `RF-BlockUnsafe`, `RF-FailClosed`). |

---

## Request Routing Flow

1. **Pre-Flight (`< 5 ms`, Pure Python stdlib):**
   - Enforces hard `≤ 10 MiB` inline cap (`413`), magic-byte allow-list (`415` on executables/unknown binaries), and OOXML zip-slip / zip-bomb header checks (inspecting ZIP `infolist()` only — zero extraction, zero XML parsing).
2. **Path A — Direct Model Armor Fast Path (`FAST_PATH`, 0 Document AI Calls):**
   - Payloads `≤ 4 MB` (Text, CSV `≤ 480 KB` / `≤ 58k` tokens / `≤ 256` URLs; `JPEG`/`PNG`/`BMP`; `PDF`/`DOCX`/`XLSX`/`PPTX`) go straight to Google-managed **Model Armor** in 1 call.
   - **Zero-Parser Safety Net (`FAST_PATH_FALLBACK_DOCAI`):** If Model Armor returns `EXECUTION_SKIPPED` on a `≤ 4 MB` file (for example, a small PDF hiding `> 5` embedded images or `> 65k` tokens), the adapter catches `EXECUTION_SKIPPED` and automatically escalates to **Google-Managed Document AI → Fixed Text Split → Model Armor** without needing a local PDF parser.
3. **Path B — Google-Managed Document AI Pipeline (`MANAGED_DOCAI_PIPELINE`):**
   - Triggered for `4–10 MiB` PDFs/Office files or Path-A `EXECUTION_SKIPPED` document escalations:
     - **PDFs (`> 4 MB` or Path-A `EXECUTION_SKIPPED`):** Extracted via **Google Cloud Document AI Enterprise OCR** (`imagelessMode=true` → up to **30 pages** sync, `enableNativePdfParsing=true` — extracts digital text AND OCR text from embedded images/scanned pages in one call).
     - **Office (`DOCX`, `XLSX`, `PPTX` `> 4 MB`):** Extracted via optional **Google Cloud Document AI Layout Parser** (`DOCAI_LAYOUT_PROCESSOR_ID`, up to **15 pages** sync); fails closed (`503`) if not configured.
     - **Standalone Images (`> 4 MB` or `WebP`/`GIF`/`TIFF`):** Blocked fail-closed by default (`HTTP 413` / `415` Visual Safety Guard) because Document AI OCR inspects text only and does not run visual CSAM/RAI object detection; clients keep standalone images `≤ 4 MB` JPEG/PNG/BMP for full Model Armor Visual + OCR screening on Path A (optional `ALLOW_IMAGE_OCR_ONLY_FALLBACK=true` exists strictly for approved text-only receipt/scan workflows).
     - **Text / CSV (`> 480 KB` / `> 58k` tok / `> 256` URLs):** Split directly in memory (0 Document AI calls) with CSV header-row repetition across chunks.
   - Extracted text is split with ~35 lines of deterministic stdlib Python (`≤ 240 KB` UTF-8 & `≤ 58k` tokens, `2,048`-char overlap, `\n` snap + `200`-URL batches) and dispatched concurrently over HTTP/2 (`8` streams) to **Model Armor** (with reserved `≥ 3 s` timeout window after Document AI) using **Fail-Fast cancellation** and **Fail-Closed `executionState` verification**.

---

## Architecture Design Documentation

- **Markdown Design Specification:** [`APIGEE_MODEL_ARMOR_OPTION2_DESIGN.md`](APIGEE_MODEL_ARMOR_OPTION2_DESIGN.md)
- **Customer-Ready Word Document (Google Docs Styled):** [`APIGEE_MODEL_ARMOR_OPTION2_DESIGN.docx`](APIGEE_MODEL_ARMOR_OPTION2_DESIGN.docx)
- **Customer-Ready PDF:** [`APIGEE_MODEL_ARMOR_OPTION2_DESIGN.pdf`](APIGEE_MODEL_ARMOR_OPTION2_DESIGN.pdf)
- **2× Retina Architecture Blueprints:** [`assets/option2_decision_architecture.png`](assets/option2_decision_architecture.png) & [`assets/option2_5stage_pipeline.png`](assets/option2_5stage_pipeline.png)

---

## Project Layout

```text
option2-managed-docai/
├── Dockerfile                              # Hardened non-root Python 3.12 container (zero C parser deps)
├── requirements.txt                        # Transport + Google Auth ONLY (zero OSS file/image parsers)
├── pytest.ini
├── src/managed_armor_adapter/
│   ├── config.py                           # 100% env-driven GCP Project, Model Armor & Document AI config
│   ├── models.py                           # Pydantic v2 verdict & telemetry schemas
│   ├── security.py                         # Timing-safe auth, bounded rate limiter, security headers
│   ├── preflight.py                        # Pure-stdlib magic-byte gate, fixed splitter, 200-URL batcher
│   ├── docai_client.py                     # Google-managed Document AI v1 HTTP/2 client (OCR + Layout)
│   ├── model_armor_client.py               # Google-managed Model Armor v1 HTTP/2 client (Fail-Closed)
│   ├── engine.py                           # Thin Managed-First orchestrator (Fast Path + Doc AI Fallback)
│   └── main.py                             # FastAPI POST /v1/sanitize & GET /healthz (Apigee drop-in)
└── tests/
    └── test_managed_adapter.py             # Comprehensive offline pytest suite (mocked GCP APIs)
```

---

## Quick Start

### 1. Local Verification (`pytest`)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src pytest -v
```

### 2. Provision Google-Managed Document AI Enterprise OCR Processor

```bash
export GCP_PROJECT_ID="<your-gcp-project-id>"
export DOCAI_LOCATION="us"   # Match Model Armor multi-region ("us" or "eu")

gcloud services enable documentai.googleapis.com --project="${GCP_PROJECT_ID}"

# Create Enterprise Document OCR processor via REST (returns processor ID)
curl -X POST \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  "https://${DOCAI_LOCATION}-documentai.googleapis.com/v1/projects/${GCP_PROJECT_ID}/locations/${DOCAI_LOCATION}/processors" \
  -d '{"type": "OCR_PROCESSOR", "displayName": "apigee-armor-enterprise-ocr"}'
```

Grant your Cloud Run service account **least-privilege** roles:
- `roles/modelarmor.user`
- `roles/documentai.apiUser`

### 3. Deploy Private Cloud Run Adapter (`--no-allow-unauthenticated`)

```bash
export REGION="us-central1"
export GATEWAY_SA="apigee-armor-sa@${GCP_PROJECT_ID}.iam.gserviceaccount.com"
export DOCAI_OCR_PROCESSOR_ID="<processor-id-from-step-2>"

gcloud run deploy model-armor-managed-adapter \
  --source . \
  --project "${GCP_PROJECT_ID}" \
  --region "${REGION}" \
  --service-account "${GATEWAY_SA}" \
  --no-allow-unauthenticated \
  --min-instances 1 \
  --max-instances 5 \
  --memory 1Gi \
  --cpu 2 \
  --no-cpu-throttling \
  --timeout 35 \
  --set-env-vars "GCP_PROJECT_ID=${GCP_PROJECT_ID},MODEL_ARMOR_LOCATION=us,MODEL_ARMOR_TEMPLATE_ID=apigee-multimodal-guard,DOCAI_LOCATION=us,DOCAI_OCR_PROCESSOR_ID=${DOCAI_OCR_PROCESSOR_ID},INTERNAL_BUDGET_SECONDS=22.0,ALLOW_IMAGE_OCR_ONLY_FALLBACK=false,GATEWAY_ENV=production"
```

*(Optional: add `DOCAI_LAYOUT_PROCESSOR_ID=<layout-id>` for `> 4 MB` DOCX/XLSX/PPTX files, and `MODEL_ARMOR_SDP_LOCATION` + `MODEL_ARMOR_SDP_TEMPLATE_ID` for companion regional SDP.)*

### 4. Point Apigee X `ServiceCallout` to the Deployed Cloud Run URL

Reuse the Apigee X proxy bundle (`proxy/model-armor-limit-breaker-proxy/`) from the companion repository [apigee-model-armor-limit-breaker](https://github.com/sharnendradey/apigee-model-armor-limit-breaker) (identical `X-Armor-*` headers and `<GoogleIDToken>` OIDC auth; set the `ServiceCallout` timeout to `28000` ms). For VPC Service Controls perimeters, route Model Armor and Document AI over Private Service Connect (PSC) endpoints inside the same service perimeter.

---

## Verified Benchmark Summary (Live Apigee X → Cloud Run → Document AI + Model Armor)

| Test Category | Live Scenarios | Outcome | Silent Skips |
| :--- | :-: | :--- | :-: |
| Fast Path (`≤ 4 MB` PDFs, 5-img PDF, `≤ 4 MB` Images, `≤ 0.5 MB` CSVs) | 6 | `0` Doc AI calls (`260–1,783 ms` gw); Clean `200 ALLOW`, Sensitive/Injection `403 BLOCKED` | **0** |
| Zero-Parser Path-A Auto-Escalation (`≤ 4 MB` PDFs with 8 embedded images) | 2 | Path-A `EXECUTION_SKIPPED` → Document AI OCR (`3.62–3.67 s` gw); Clean `200`, Hidden OCR Injection `403` | **0** |
| `> 4 MB` PDFs via Document AI Enterprise OCR (`5.2 MB`, 12 pages) | 2 | `2.07–2.09 s` Doc AI + `182–193 ms` MA (`2.27 s` gw); Clean `200`, Page-12 Injection `403` | **0** |
| `> 4 MB` Office Document via Document AI Layout Parser (`4.3 MB` DOCX) | 1 | `3.01 s` Layout Parser + `118 ms` MA (`3.14 s` gw); Injection `403` (`0` OSS XML libs) | **0** |
| `> 30`-Page Sync Page Limit Fail-Closed (`4.6 MB` PDF, `> 30` pages) | 1 | `HTTP 503 QUARANTINED_INCOMPLETE` (`DOCAI_PAGE_LIMIT_EXCEEDED` → Async GCS Batch) | **0** |
| Standalone Images `> 4 MB` Visual Safety Guard (`6.3 MB` PNGs) | 2 | `HTTP 403 / 413` `OVER_4MB_IMAGE_VISUAL_GUARD` in `0 ms` gw (`$0` GCP API spend) | **0** |
| Large Sensitive CSV (`1.0 MB`) via Pure-Stdlib Splitter + Header Repeat | 1 | `0` Doc AI calls, `812 ms` gw, `HTTP 403 BLOCKED` (parallel SDP) | **0** |
| Edge Auth, Spoofed Binary (`MZ` EXE) & `> 10 MiB` Edge Cap (`10.2 MiB`) | 3 | Unauth `401`, Spoofed EXE `415`/`403` (`0 ms` gw), Over `10 MiB` Apigee `413` | **0** |
