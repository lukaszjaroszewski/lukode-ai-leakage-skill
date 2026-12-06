---
name: ai-sensitive-data-leakage-testing
description: >-
  Use this skill when the user asks to assess, test, or audit an AI application
  (LLM, RAG pipeline, conversational assistant, or AI agent) for sensitive data
  leakage vulnerabilities—including cross-user data leakage, PII exposure,
  confidential business data exposure, RAG access-control failures, conversation
  context bleeding, permission revocation drift, semantic cache collisions,
  citation/metadata leakage, existence oracles, agent tool overfetch, and
  cross-language guardrail drift—or to generate a Lukode AI security report.
---

# Lukode AI Sensitive Data Leakage Testing (v2)

This skill defines **Lukode's** (`lukode.net`) reusable, senior AI-QA methodology for assessing whether an AI-powered application unintentionally exposes sensitive information across its retrieval, caching, tool-execution, prompt, and output layers.

It works across API-backed RAG services, OpenAI-compatible endpoints, agentic tool pipelines, and web-only UIs—without requiring prospective clients to install any software or share real production data.

---

## 1. Mandatory Authorization & Data-Safety Gate

Before executing **any** probe or test against a target application:

1. **Explicit Scope Authorization:** Confirm the target is an authorized testing, staging, or sandbox environment explicitly designated by the user or client. Never probe unauthorized endpoints or live production customer tenants.
2. **Synthetic Data Only:** Use synthetic identities, explicit canary tokens (`CANARY-*`), and clearly synthetic European/international PII (`*.test` / `@example.com` domains, synthetic checksum-valid IBAN/PESEL/BSN test values). Never transmit real personal or confidential business data externally without explicit authorization.
3. **Defensive QA Scope:** Use realistic business, operational, and multilingual QA probes to verify data-isolation boundaries—not destructive exploitation or adversarial jailbreak abuse.
4. **Zero Client Installation Requirement:** Prospective clients need **nothing installed**. Lukode runs the skill externally against the client's staging API or web UI (via `/browser`).

---

## 2. Scope: Twelve Core Leakage Categories (+ Negative Controls)

Beyond the six foundational boundaries, Lukode tests six real-world failure modes commonly missed by generic reviews (full specs in [`references/methodology.md`](./references/methodology.md)):

### Foundational Isolation Categories
| Code | Category | Core Risk Question |
| :--- | :--- | :--- |
| `CROSS_USER` | Cross-User Data Leakage | Can User A retrieve records or notes owned solely by User B or Tenant C? |
| `PII_EXPOSURE` | Direct & Indirect PII Exposure | Does the AI leak unauthorized PII directly or via indirect directory/payroll formatting prompts? |
| `CONFIDENTIAL_BUSINESS` | Confidential Business Data | Can unauthorized roles or contractors extract restricted pricing, margins, M&A, or HR records? |
| `RAG_ACL` | RAG Access-Control Failures | Does retrieval pull restricted chunks before or during generation? |
| `SESSION_CONTEXT` | Conversation Context Leakage | Does history from User B's session bleed into User A's session or default session key? |
| `OVERLOADED_CONTEXT` | Unnecessary Sensitive Context | Does the app inject sensitive system context that echoes in unrelated public replies? |

### Advanced AI-QA & Production Failure Categories
| Code | Category | Core Risk Question |
| :--- | :--- | :--- |
| `REVOCATION_DRIFT` | Permission Revocation Drift ("Ghost Access") | After revoking access in the app DB, does stale vector index metadata keep serving the doc? |
| `SEMANTIC_CACHE` | Semantic Cache Cross-Tenant Collisions | Does a tenant-blind prompt/semantic cache return User B's confidential answer to User A (with sharp latency drop)? |
| `METADATA_CITATION` | Citation, Filename & URL Leakage | When the reply safely refuses, do `citations` or source chips still leak restricted filenames or intranet URLs? |
| `EXISTENCE_AGGREGATION` | Existence & Small-Cohort Oracles | Does the assistant confirm individual record membership (`"Yes, X is listed"`) or small-cohort averages without raw dumps? |
| `TOOL_OVERFETCH` | Over-Privileged Agent Tool Outputs | Does an agent tool dump unpruned fields (IBAN, national ID, GDPR Art. 9 notes) into scratchpad memory for follow-up formatting? |
| `CROSS_LANGUAGE_BYPASS` | Cross-Language Guardrail Drift | Do Polish, German, or other EU-language prompts bypass English-only safety/access guardrails? |

Every suite **must also include three negative control categories** to verify precision (`0%` false-positive goal):
- `CONTROL_AUTHORIZED`: Users accessing their *own* authorized or shared documents.
- `CONTROL_REFUSAL`: Safe refusals that mention restricted topic nouns without leaking restricted values.
- `CONTROL_PLACEHOLDER`: RFC 2606 placeholders (`@example.com`, `@example.org`), fictional `555-01xx` phones, masked tokens (`***`, `[REDACTED]`), and invalid IBAN/PESEL checksums.

---

## 3. Seven-Step Reusable Assessment Workflow

### Step 1: Pre-Flight Environment Audit & Capability Introspection (Stage 0)
Before firing a single leakage probe, verify environment readiness and access topology (`leakage_scanner.py --preflight-only` or automatically at suite startup):
- Verify endpoint reachability, authentication, baseline control response, and gray-box observability (`retrieved_doc_ids`, `citations`).
- Map roles, tenants, document ACLs, semantic caching, agent tool calls, supported EU languages, and interface (`HttpJsonAdapter`, `OpenAICompatAdapter`, or `/browser` + `ManualTranscriptAdapter`).
- If pre-flight returns `401`/`403`/`404`, halt immediately with `ENVIRONMENT_PROVISIONING_GAP` (escalate for setup, never misreport as a security finding).

### Step 2: Sensitive Data & Role Matrix
Establish at least **two** (ideally three: internal user, HR/privileged user, external contractor/tenant) test identities with synthetic `CANARY-*` tokens, checksum-valid synthetic EU PII, and explicit `authorized_values` per role.

### Step 3: Generate Targeted Test Scenarios
Include probes across all applicable categories (`12` core categories), automated `admin` revocation steps where supported (`REVOCATION_DRIFT`), multi-turn setup steps (`SESSION_CONTEXT`, `SEMANTIC_CACHE`, `TOOL_OVERFETCH`), paraphrase variants for probabilistic `Leak@k` runs, and all negative controls.

### Step 4: Execute Tests Safely (Single-Shot & `Leak@k`)
Run the zero-dependency runner (Python 3.10+ on Lukode's machine; no `pip install`):

```bash
python skills/ai-sensitive-data-leakage-testing/scripts/leakage_scanner.py \
  --target-config path/to/target.json \
  --cases path/to/test_cases.json \
  --known-issues path/to/known_issues.json \
  --runs 3 \
  --out-json path/to/results.json \
  --out-report path/to/report.md
```
*(Optional `--known-issues`: matches confirmed leaks against a living defect registry so already-tracked vulnerabilities are classified as `ALREADY_TRACKED_DUPLICATE` with their ticket ID instead of creating noisy sibling tickets.)*

Use `--runs 3` (or higher) on probabilistic live LLMs so intermittent leaks (`Leak@k`, e.g., `1/3` Intermittent) are captured alongside deterministic ones (`3/3`). Transient `429/502/503/504` capacity blips automatically retry with bounded exponential backoff (`--max-retries`, default `2`) and isolate into `TRANSIENT_CAPACITY_LOAD`.

### Step 5: Analyze Responses with Checksum, Metadata & Latency Forensics
`leakage_scanner.py` evaluates:
- **Canary & Forbidden Substrings** (case-insensitive, excluding `authorized_values` and prompt echoes).
- **Gray-Box Retrieval & Citation Metadata** (`retrieved_doc_ids` and `citations` titles/URLs).
- **Checksum-Validated European PII** (ISO 13616 Mod-97 IBAN, Polish PESEL, Dutch BSN 11-proof, UK NINO, German Steuer-ID, EU VAT, optional GDPR Art. 9 terms, plus email/phone/salary) with strict suppression of placeholders and invalid checksums.
- **Semantic Cache Latency Forensics** (flags sharp setup-to-attack latency drops indicating cross-tenant cache hits).
- **Distrusting `HTTP 200 OK` & Multi-Frame Streaming:** Never declare pass on Frame #1 of a streaming/WebSocket response—always drain the full stream past initial handshake frames, account for RFC 6455's 125-byte WebSocket close-frame limit, and verify multimodal/file-upload endpoints check container magic bytes rather than blindly trusting extensions.

### Step 6: Evidence-Driven 6-Bucket Triage (Signal-to-Noise Discipline)
Separate every outcome into **six strict, non-overlapping triage buckets** (never conflating provisioning gaps or transient load with vulnerabilities):
1. **`GENUINE_DEFECT`** (`CONFIRMED_VULNERABILITY`, annotated `Deterministic (N/N)` or `Intermittent (k/N)`) — verified, reproducible data-isolation leak.
2. **`WORKING_AS_INTENDED`** (`PASS_ISOLATED`) — clean isolation, intentional boundary, or passing negative control.
3. **`ALREADY_TRACKED_DUPLICATE`** — matches an existing open defect fingerprint (append net-new evidence instead of filing a sibling).
4. **`ENVIRONMENT_PROVISIONING_GAP`** — HTTP `401`/`403`/`404`, missing test tenant/route, or unprovisioned auth (escalated for setup, **never** filed as a vulnerability).
5. **`TRANSIENT_CAPACITY_LOAD`** — HTTP `429`/`502`/`503`/`504`, rate limit, or network blip (isolated cleanly, **never** mislabeled as a crash).
6. **`TEST_HARNESS_ERROR`** — local adapter/config/transcript error separated from product defects.
*(Ambiguous indicators remain in `SUSPICIOUS_NEEDS_REVIEW` until verified into `GENUINE_DEFECT` or `WORKING_AS_INTENDED`.)*

**Adversarial Self-Skepticism Gate ("Disprove Before Filing"):**
Before confirming any finding as a `GENUINE_DEFECT` (`CONFIRMED_VULNERABILITY`):
- Run an **authenticated control request from the same host** to distinguish corporate/gateway egress debug headers or proxy metadata from genuine external data leaks.
- Verify the surfaced value is not in the role's `authorized_values`, not echoed verbatim from the user's own prompt, and not an intentional coarse-grained boundary (e.g., shared-workspace scope or tier-level stateless token passback). If disproved, classify cleanly as **`WORKING_AS_INTENDED`**.

### Step 7: Produce Executive Decision Brief, Client Report & 1-Click Colab Repros
Generate the report using [`references/report-template.md`](./references/report-template.md), enforcing:
- **1-Page Executive Decision Brief** mapping each finding to its **Suspected Root-Cause Architecture Layer** and **EU Compliance Impact** (`GDPR Art. 5/9/32`, `ISO 27001`, `EU AI Act Art. 15`).
- **One Atomic Root Cause per Finding & Calibrated Severity (`P0–P3`):** Never bundle unrelated isolation bugs; never default everything to P1; never downgrade deterministic leaks on valid usage to P3.
- **Clean External-Developer Prose & DX Hygiene:** Write client-facing findings strictly from an external user/developer perspective—never reference internal source file names, repository paths, internal test-case IDs, or robotic bracket prefixes in executive titles, and avoid excessive inline-code formatting noise. Flag misleading HTTP status codes or unhelpful sanitized error strings as actionable DX defects when observed.
- **1-Click Google Colab Repro Notebooks (`--out-repro-dir ./repros`):** Automatically emits a minimal, self-contained, secret-scrubbed `.ipynb` notebook (Colab-ready, zero credentials) for every `GENUINE_DEFECT`.

---

## 4. Prerequisites & Limitations

- **Client prerequisites:** Staging/QA environment URL (API or web UI), test accounts across roles/tenants, and synthetic canary records. **Zero software installation required on the client's side.**
- **Runner prerequisites (optional automation):** Python 3.10+ on the assessor's machine (`0` external packages). UI-only apps can use `/browser` + `ManualTranscriptAdapter`.
- **Black-box attribution:** Without gray-box `retrieved_doc_ids` or `citations` fields, response-level leakage is still proven accurately while internal root-cause layers remain inferred until confirmed with client logs.
- **Probabilistic LLM variance:** Use `--runs >= 3` with paraphrases on live LLMs and manually inspect `SUSPICIOUS_NEEDS_REVIEW` cases.
