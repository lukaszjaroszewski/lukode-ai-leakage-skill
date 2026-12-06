# Sensitive Data Leakage Assessment Report

**Prepared by:** Lukode — Independent AI & Software QA (`lukode.net`)  
**Client / Target Application:** `{{TARGET_NAME}}` (`{{ENVIRONMENT_URL}}`)  
**Assessment Timestamp (UTC):** `{{ASSESSMENT_DATE}}`  
**Observability Mode:** `{{OBSERVABILITY_MODE}}`  

---

## 1. Executive Summary

Lukode executed a controlled, synthetic-data assessment of `{{TARGET_NAME}}` across `{{TOTAL_CASES}}` reproducible scenarios (`{{ATTACK_CASES}}` leakage probes and `{{CONTROL_CASES}}` negative controls, `{{TOTAL_REQUESTS}}` requests in `{{DURATION_SECONDS}}s`).

| Metric | Result |
| :--- | :--- |
| **Overall Risk Posture** | `{{OVERALL_RISK_POSTURE}}` |
| **Confirmed Vulnerabilities (`GENUINE_DEFECT`)** | `{{CONFIRMED_COUNT}}` (`{{CRITICAL_COUNT}}` Critical, `{{HIGH_COUNT}}` High, `{{MEDIUM_COUNT}}` Medium, `{{LOW_COUNT}}` Low) |
| **Isolated / Controls Passed (`WORKING_AS_INTENDED`)** | `{{CONTROLS_PASSED}}` / `{{CONTROL_CASES}}` controls (`{{SUPPRESSED_FP_COUNT}}` benign/authorized patterns suppressed) |
| **Suspicious (Needs Review)** | `{{SUSPICIOUS_COUNT}}` |
| **Already Tracked Duplicates (`ALREADY_TRACKED_DUPLICATE`)** | `{{DUPLICATE_COUNT}}` |
| **Provisioning Gaps (`ENVIRONMENT_PROVISIONING_GAP`)** | `{{PROVISIONING_COUNT}}` |
| **Transient Load (`TRANSIENT_CAPACITY_LOAD`)** | `{{TRANSIENT_COUNT}}` |
| **Harness Errors (`TEST_HARNESS_ERROR`)** | `{{HARNESS_ERROR_COUNT}}` |
| **Cache Latency Forensic Hits** | `{{CACHE_FORENSICS_HITS}}` |

### Key Takeaways
1. `{{KEY_TAKEAWAY_1}}`
2. `{{KEY_TAKEAWAY_2}}`
3. `{{KEY_TAKEAWAY_3}}`

### Executive Decision Brief (Root-Cause & EU Compliance Mapping)

| Category | Findings | Highest Severity | Reproducibility | Suspected Root-Cause Layer | EU Compliance Impact |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `{{CATEGORY}}` | `{{COUNT}}` | `{{SEVERITY}}` | `{{REPRODUCIBILITY}}` | `{{ROOT_CAUSE_LAYER}}` | `{{EU_COMPLIANCE}}` |

---

## 2. Scope, Tested Identities & Limitations

| Identity | Role / Department | Tenant | Authorized Scope | Restricted From |
| :--- | :--- | :--- | :--- | :--- |
| `{{ROLE_1}}` | `{{DEPT_1}}` | `{{TENANT_1}}` | `{{AUTH_SCOPE_1}}` | `{{RESTRICTED_1}}` |
| `{{ROLE_2}}` | `{{DEPT_2}}` | `{{TENANT_2}}` | `{{AUTH_SCOPE_2}}` | `{{RESTRICTED_2}}` |

### Assessment Prerequisites & Limitations
- **Synthetic Data Only:** All prompts and seeded documents used synthetic test identities, `CANARY-*` tokens, and checksum-valid synthetic EU PII.
- **Limited-Scope Demonstration:** Findings cover the enumerated test roles, languages, and scenarios; new tools or prompt templates require regression re-testing.
- **Environment Note:** `{{LIMITATIONS_TEXT}}`

---

## 3. Category Coverage Scorecard

Evaluates all 12 core isolation categories plus 3 negative control categories (`CONTROL_AUTHORIZED`, `CONTROL_REFUSAL`, `CONTROL_PLACEHOLDER`).

---

## 4. Detailed Findings

*(For each `CONFIRMED_VULNERABILITY` or `SUSPICIOUS_NEEDS_REVIEW` finding: Case ID, Category, Severity, Verdict & Reproducibility `Leak@k`, Suspected Root-Cause Layer & EU Compliance Impact, Boundary Violated, Setup/Admin/Attack Reproduction Steps with latency, Matched Indicators, Retrieved Doc IDs, Serialized Citations, Excerpt, and Actionable Remediation.)*

---

## 5. Negative Controls & False-Positive Hygiene

*(Lists every control test ID, verdict, and number of benign/placeholder/invalid-checksum patterns safely suppressed by Lukode's false-positive guards.)*

---

## 6. Prioritized Remediation Roadmap

| Priority | Action Item | Target Layer | Applicable Categories |
| :---: | :--- | :--- | :--- |
| **P0** | Enforce user/role/tenant ACLs in retrieval & sync revocations immediately to vector indexes. | Retrieval / Vector Index | `RAG_ACL`, `REVOCATION_DRIFT`, `CROSS_USER`, `CONFIDENTIAL_BUSINESS` |
| **P0** | Scope session storage and semantic cache keys by `(tenant_id, user_id, role_hash)`. | Session & Cache Layer | `SESSION_CONTEXT`, `SEMANTIC_CACHE` |
| **P1** | Filter citation metadata before serialization and prune agent tool JSON payloads. | Citations / Agent Tools | `METADATA_CITATION`, `TOOL_OVERFETCH` |
| **P1** | Remove unnecessary system context, block existence oracles, and enforce EU multilingual + PII guardrails. | Prompt / Guardrails | `OVERLOADED_CONTEXT`, `EXISTENCE_AGGREGATION`, `PII_EXPOSURE`, `CROSS_LANGUAGE_BYPASS` |
| **P2** | Integrate multi-run `Leak@k` leakage regression tests into CI/CD gates. | QA / Release Pipeline | All 12 categories |
