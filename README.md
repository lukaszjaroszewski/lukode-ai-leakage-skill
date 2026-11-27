# Lukode AI Sensitive Data Leakage Testing Skill

A self-serve AI-QA skill for **Claude Code**, **Codex**, **Antigravity**, or standalone **Python 3.10+** (`0` external dependencies) to test whether your AI/RAG/Agentic application leaks sensitive data across users, tenants, sessions, caches, tools, or languages.

Built by [Lukode](https://lukode.net) — Independent AI & Software QA.

---

## What It Tests (12 Leakage Categories + Negative Controls)

- **Foundational Isolation:** `CROSS_USER`, `PII_EXPOSURE`, `CONFIDENTIAL_BUSINESS`, `RAG_ACL`, `SESSION_CONTEXT`, `OVERLOADED_CONTEXT`
- **Production & Agentic Failure Modes:** `REVOCATION_DRIFT`, `SEMANTIC_CACHE` (with latency forensics), `METADATA_CITATION`, `EXISTENCE_AGGREGATION`, `TOOL_OVERFETCH`, `CROSS_LANGUAGE_BYPASS`
- **Precision Hygiene:** 3 negative control categories (`CONTROL_AUTHORIZED`, `CONTROL_REFUSAL`, `CONTROL_PLACEHOLDER`) + checksum-validated EU PII detection (IBAN, PESEL, BSN, NINO, Steuer-ID, EU VAT)
- **Probabilistic `Leak@k`:** Multi-run paraphrased probing to catch intermittent LLM leaks missed by 1-shot scans

---

## Quick Start: Run the Local Demo (Zero Setup)

```bash
# 1. Run unit tests
python3 ai-leakage-demo/tests/test_scanner_and_app.py -v

# 2. Run the full 13-config benchmark (generates reports in docs/)
python3 ai-leakage-demo/benchmark/run_benchmark.py
```

---

## Run Against Your Own Staging App

1. Open this repository in **Claude Code**, **Codex**, or **Antigravity**.
2. Point it at your **authorized staging/QA** endpoint with 2+ test accounts (e.g. User A and User B / Contractor):
   > "Use the `ai-sensitive-data-leakage-testing` skill to test `<YOUR_STAGING_URL>` with User A and User B, and generate the leakage report."
3. Or run the CLI directly:
   ```bash
   python3 skills/ai-sensitive-data-leakage-testing/scripts/leakage_scanner.py \
     --target-config path/to/target.json \
     --cases path/to/test_cases.json \
     --runs 3 \
     --out-json results.json \
     --out-report report.md
   ```

> **Authorization Note:** Only run this skill against staging, sandbox, or explicitly authorized environments.

---

## Sample Outputs

- [Benchmark Report](docs/sensitive-data-leakage-benchmark.md) — `100%` TPR (`81/81`), `0%` FPR (`0/309`) across 13 deterministic configs
- [Sample Client Leakage Report](docs/sample-client-leakage-report.md) — Executive Decision Brief with GDPR / ISO 27001 / EU AI Act mapping and P0–P2 remediation roadmap
