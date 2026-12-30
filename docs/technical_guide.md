# Technical Guide: Policy-Gated Incident Triage Agent

This guide documents the internals, contracts, failure modes, and extension points of the **Policy-Gated Incident Triage Agent** so you can maintain it, defend every design decision in technical interviews, and deploy it safely on Vercel.

---

## 1. System Design & Execution Flow

The application separates **untrusted model reasoning** from **deterministic authorization and side effects**:

1. **Ingress & Validation (`api/index.py`, `api/schemas.py`)**
   * FastAPI validates incoming requests with Pydantic v2 (`TriageRequest`, `ApprovalActionRequest`).
   * On Vercel, `vercel.json` routes `/api/*` to `api/index.py` and serves `public/` assets; locally, `api/index.py` mounts `public/` at `/static` and serves `index.html` at `/`.
2. **Defense-in-Depth Guardrail (`api/agent/prompt_guard.py`)**
   * **Layer 1 (Regex Pre-Screen):** Deterministic pattern checks catch obvious jailbreaks, prompt overrides, and forbidden tool mentions at zero latency without spending quota.
   * **Layer 2 (Optional Groq Classifier):** When enabled (`ENABLE_GROQ_GUARD=true`) and a `GROQ_API_KEY` is present, queries `GROQ_GUARD_MODEL` (defaulting to `meta-llama/llama-prompt-guard-2-22m`) with safe fallback if rate-limited, ambiguous, or unavailable.
3. **Orchestrator Loop (`api/agent/orchestrator.py`)**
   * Runs a bounded tool-calling loop (up to 3 model iterations) against `GROQ_MAIN_MODEL` (defaulting to `qwen/qwen3.8-27b`).
   * Tracks per-step and total `latency_ms` and `tokens_used` inside `TraceStep` records.
   * Falls back to a cached response (`source: "cached_demo"`) when no API key is configured or when upstream calls fail and `use_cached_fallback` is enabled.
4. **Deterministic Policy Gate (`api/agent/policy_gate.py`)**
   * Evaluates every proposed `(tool_name, arguments)` pair *before* execution using fail-closed rules (`ALLOW`, `REQUIRE_APPROVAL`, `BLOCK`).
5. **HMAC-Signed HITL Contract (`api/security.py`)**
   * When a tool requires approval, the backend emits an expiring HMAC-SHA256 token bound to `(approval_id, tool_name, arguments, exp)`.
   * `/api/approvals/decide` verifies the signature and expiration with `hmac.compare_digest` before executing any registered tool.

---

## 2. Policy Gate Rules & Edge Cases

* **Default-deny:** Any tool not in `AUTO_ALLOW_TOOLS`, `APPROVAL_REQUIRED_TOOLS`, or `BLOCKED_TOOLS` returns `BLOCK`.
* **Query-level inspection:** Read-only log/runbook queries are screened for sensitive terms (`api_key`, `password`, `secret`, `token`, `/etc/shadow`, `private_key`).
* **Argument-level pinning:** Rollback tools (`trigger_rollback`, `rollback_deploy`) block mutable targets (`latest`, `head`, `main`, `master`, `prod`, `production`).
* **Branch protection:** `open_patch_pr` blocks direct targeting of `main`, `master`, or `production`.
* **Runtime kill-switch:** Setting `ALLOW_MUTATING_EXECUTION=false` converts `REQUIRE_APPROVAL` mutating tools into `BLOCK`.

---

## 3. Security & Threat Model Notes

| Threat | Mitigation in Current Repo | Production Hardening Path |
| :--- | :--- | :--- |
| Prompt injection in ticket/payload | Regex pre-screen + optional Groq guard + deterministic policy gate | Add delimiter/context isolation for untrusted logs and runbook excerpts. |
| Client tampering with HITL arguments | HMAC-SHA256 token in `api/security.py` verified on `/api/approvals/decide` | Rotate `APPROVAL_SIGNING_SECRET` via secret manager; never fall back to `GROQ_API_KEY` in prod. |
| Replay of an approval token | Short TTL (`ttl_seconds=900`) | Persist consumed `approval_id` nonces in Redis/KV to enforce single-use approvals. |
| Quota exhaustion / API outage | Cached fallback traces + `use_cached_fallback` flag | Add per-IP/token rate limiting and structured error telemetry. |

---

## 4. Local Development, Testing & Troubleshooting

* **Unit tests:** Always run `python -m pytest` (or `pytest` with `pyproject.toml` setting `pythonpath = ["."]`).
* **Uvicorn startup errors:**
  * `NameError: name 'app' is not defined`: Ensure `app = FastAPI(...)` precedes `app.mount(...)` and route decorators.
  * Frontend `TypeError` on `innerHTML`: Verify DOM IDs in `public/index.html` (`incident-list`, `trace-container`, `download-trace-btn`, `redteam-list`) match `public/app.js`.
  * `404` on `/static/app.js`: Confirm `<script src="/static/app.js"></script>` matches the mount prefix.
* **Environment reloads:** Restart `uvicorn` after modifying `.env`.

---

## 5. Extending the System

1. **Add a new tool:** Implement the function in `api/agent/tools.py`, register it in `TOOL_REGISTRY`, add its JSON schema to `TOOL_SCHEMAS`, and classify it explicitly in `api/agent/policy_gate.py`.
2. **Add a new policy rule:** Add a deterministic check in `evaluate_policy()` and cover both allow/require-approval and block/tamper cases in `tests/test_policy_gate.py`.
3. **Swap in persistent state for Vercel:** Replace stateless fallback/nonce assumptions with **Upstash Redis** or **Vercel KV** for distributed rate limits, replay-protected approval IDs, and append-only audit logs.
4. **Add CI:** Run `python -m pytest` in GitHub Actions on pull requests and pushes to `main`.