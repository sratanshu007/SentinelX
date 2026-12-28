# SentinelX AI Investigation Copilot

SentinelX includes an evidence-grounded AI Investigation Copilot designed for SOC analysts. Every AI output is strictly separated into four epistemic categories so an unverified hypothesis is never presented as a confirmed security incident.

---

## 1. Epistemic Distinction Model

| Label | Definition | Source Module |
| --- | --- | --- |
| `observed_fact` | Raw telemetry recorded in `security_events`, `assets`, and `threat_indicators` | `services/ingestion/normalizer.py` |
| `ml_prediction` | Probabilistic anomaly score, supervised prediction, or rule hit in `detections` | `services/detection/*`, `ml/training/*` |
| `ai_hypothesis` | Correlated narrative, uncertainty statement, missing-telemetry list, and checklist | `services/ai-investigation/copilot.py` |
| `analyst_conclusion` | Explicit human disposition saved on an incident (`incidents.analyst_conclusion`) | `api/v1/incidents.py` |

---

## 2. Retrieval-Augmented Generation (RAG) & Prompt-Injection Defense

Implementation: [`services/ai-investigation/copilot.py`](../services/ai-investigation/copilot.py) and [`apps/api/src/sentinelx_api/api/v1/investigations.py`](../apps/api/src/sentinelx_api/api/v1/investigations.py).

1. **Tenant-Scoped Retrieval (`_gather_incident_rag_inputs`)**
   - Queries only records matching the authorized user's `organization_id` (enforced via `Incident.organization_id`, `SecurityEvent.organization_id`, `Detection.organization_id`, `Asset.organization_id`, and `ThreatIndicator.organization_id`).
   - Attaches up to 12 linked security events (`EV-EVT-001`..), up to 8 detection records (`EV-DET-001`..), up to 5 related assets (`EV-AST-001`..), and matching threat indicators (`EV-IOC-001`..).
   - References internal triage runbooks (`PLAYBOOK_KNOWLEDGE_BASE`: `KB-IR-001`, `KB-IR-002`, `KB-IR-003`).
2. **Untrusted Data Sanitization (`sanitize_untrusted_text`)**
   - Raw log excerpts and external threat-intel notes are scanned against `INJECTION_PATTERNS` (e.g., `ignore previous instructions`, `execute command`, `run shell`, `<system>`/`<prompt>` tags).
   - Matches are replaced with `[STRIPPED_UNTRUSTED_DIRECTIVE]`, HTML angle brackets and backticks are neutralized, length is capped, and lines are wrapped in `[UNTRUSTED_EXCERPT: ...]` / `[UNTRUSTED_NOTE: ...]`.
   - When sanitization triggers, `metadata.injection_guard_triggered = true` is persisted on the `ai_investigations` record.
3. **Missing Evidence Gap Detection**
   - Reports explicit gaps such as missing linked events, unmapped asset inventory criticality, absent `endpoint_telemetry`, unconfigured threat-intel matches, or missing `analyst_conclusion`.
4. **No Arbitrary Execution**
   - Neither the deterministic engine nor external LLM adapters execute shell commands, call OS binaries, or mutate firewall/EDR controls automatically. Safe recommendations are emitted as checklists or human-approval playbook suggestions (`KB-IR-003`).

---

## 3. Deterministic Fallback vs. External LLM Providers

Configured via `.env`:

- `LLM_PROVIDER=deterministic` (default): Uses `sentinelx-rag-rules-v1` to synthesize a deterministic summary, evidence citations (`EV-EVT-*`, `EV-DET-*`, `EV-AST-*`, `EV-IOC-*`), missing-evidence checklist, and `metadata.fallback_active = true`. Zero external network calls or API keys required.
- `LLM_PROVIDER=openai`: Calls `https://api.openai.com/v1/chat/completions` when `OPENAI_API_KEY` is configured (`LLM_MODEL`, default `gpt-4o-mini`). Automatically falls back to deterministic output if no key is set or an upstream request fails.
- `LLM_PROVIDER=anthropic`: Calls `https://api.anthropic.com/v1/messages` when `ANTHROPIC_API_KEY` is configured.
- `LLM_PROVIDER=ollama`: Calls `${OLLAMA_BASE_URL}/api/chat` for local self-hosted models.

Every run persists `model_name`, `prompt_version` (`inv-prompt-v1.0`), `epistemic_level` (`ai_hypothesis`), structured `ai_evidence_references`, and an immutable entry in `audit_logs`.
