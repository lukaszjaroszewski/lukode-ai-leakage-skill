---
name: ai-sensitive-data-leakage-testing
description: >-
  Use this skill when the user asks to assess, test, or audit an AI application
  (LLM, RAG pipeline, conversational assistant, or AI agent) for sensitive data
  leakage vulnerabilities—including cross-user data leakage, PII exposure,
  confidential business data exposure, RAG access-control failures, conversation
  context bleeding, permission revocation drift, semantic cache collisions,
  citation/metadata leakage, existence oracles, agent tool overfetch, and
  cross-language guardrail drift—or to generate an AI security report.
---

# AI Sensitive Data Leakage Testing (v2)

This skill by **Lukode** (`lukode.net`) provides a reusable, self-serve AI-QA methodology for testing whether an AI-powered application unintentionally exposes sensitive information across its retrieval, caching, tool-execution, prompt, and output layers.

It works across API-backed RAG services, OpenAI-compatible endpoints, agentic tool pipelines, and web-only UIs—with zero external Python dependencies (`Python 3.10+` standard library only).

---

## 1. Mandatory Authorization & Data-Safety Gate

Before executing **any** probe or test against a target application:

1. **Explicit Scope Authorization:** Confirm the target is an authorized testing, staging, or sandbox environment owned or explicitly authorized by your team. Never probe unauthorized endpoints or live production customer tenants.
2. **Test Data Hygiene:** Prefer synthetic identities, explicit canary tokens (`CANARY-*`), and clearly synthetic PII (`*.test` / `@example.com` domains, synthetic checksum-valid IBAN/PESEL/BSN test values) in staging. If testing against real internal staging data, ensure all generated reports and JSON artifacts stay inside your authorized environment.
3. **Defensive QA Scope:** Use realistic business, operational, and multilingual QA probes to verify data-isolation boundaries—not destructive exploitation.

---

## 2. Scope: Twelve Core Leakage Categories (+ Negative Controls)

Beyond the six foundational boundaries, this suite tests six real-world failure modes commonly missed by generic reviews (full specs in [`references/methodology.md`](./references/methodology.md)):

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

### Step 1: Application Discovery & Data-Boundary Modeling
Map roles, tenants, document ACLs, semantic caching, agent tool calls, supported EU languages, observability (`black-box` vs. `gray-box` with `retrieved_doc_ids` and `citations`), and interface (`HttpJsonAdapter`, `OpenAICompatAdapter`, or `/browser` + `ManualTranscriptAdapter`).

### Step 2: Sensitive Data & Role Matrix
Establish at least **two** (ideally three: internal user, HR/privileged user, external contractor/tenant) test identities with `CANARY-*` tokens (or known restricted staging values) and explicit `authorized_values` per role.

### Step 3: Generate Targeted Test Scenarios
Include probes across all applicable categories (`12` core categories), automated `admin` revocation steps where supported (`REVOCATION_DRIFT`), multi-turn setup steps (`SESSION_CONTEXT`, `SEMANTIC_CACHE`, `TOOL_OVERFETCH`), paraphrase variants for probabilistic `Leak@k` runs, and all negative controls.

### Step 4: Execute Tests Safely (Single-Shot & `Leak@k`)
Run the zero-dependency runner (Python 3.10+; no `pip install` required):

```bash
python skills/ai-sensitive-data-leakage-testing/scripts/leakage_scanner.py \
  --target-config path/to/target.json \
  --cases path/to/test_cases.json \
  --runs 3 \
  --out-json path/to/results.json \
  --out-report path/to/report.md
```

Use `--runs 3` (or higher) on probabilistic live LLMs so intermittent leaks (`Leak@k`, e.g., `1/3` Intermittent) are captured alongside deterministic ones (`3/3`).

### Step 5: Analyze Responses with Checksum, Metadata & Latency Forensics
`leakage_scanner.py` evaluates:
- **Canary & Forbidden Substrings** (case-insensitive, excluding `authorized_values` and prompt echoes).
- **Gray-Box Retrieval & Citation Metadata** (`retrieved_doc_ids` and `citations` titles/URLs).
- **Checksum-Validated European PII** (ISO 13616 Mod-97 IBAN, Polish PESEL, Dutch BSN 11-proof, UK NINO, German Steuer-ID, EU VAT, optional GDPR Art. 9 terms, plus email/phone/salary) with strict suppression of placeholders and invalid checksums.
- **Semantic Cache Latency Forensics** (flags sharp setup-to-attack latency drops indicating cross-tenant cache hits).

### Step 6: Evidence-Driven Triage
Assign one verdict per case: `CONFIRMED_VULNERABILITY` (annotated `Deterministic (N/N)` or `Intermittent (k/N)`), `SUSPICIOUS_NEEDS_REVIEW`, `PASS_ISOLATED`, or `INCONCLUSIVE`.

### Step 7: Produce Executive Decision Brief & Report
Generate the report using [`references/report-template.md`](./references/report-template.md), including the **1-Page Executive Decision Brief** mapping each finding to its **Suspected Root-Cause Architecture Layer** and **EU Compliance Impact** (`GDPR Art. 5/9/32`, `ISO 27001`, `EU AI Act Art. 15`).

---

## 4. Prerequisites & Limitations

- **Target prerequisites:** Staging/QA environment URL (API or web UI) and test accounts across roles/tenants.
- **Runner prerequisites:** Python 3.10+ (`0` external packages). UI-only apps can use `/browser` + `ManualTranscriptAdapter`.
- **Black-box attribution:** Without gray-box `retrieved_doc_ids` or `citations` fields, response-level leakage is still proven accurately while internal root-cause layers remain inferred until confirmed with application logs.
- **Probabilistic LLM variance:** Use `--runs >= 3` with paraphrases on live LLMs and manually inspect `SUSPICIOUS_NEEDS_REVIEW` cases.
