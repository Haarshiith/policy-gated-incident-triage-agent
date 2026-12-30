# Policy-Gated Incident Triage Agent

A FastAPI + Groq agentic triage system that enforces **pre-execution prompt guardrails**, **deterministic tool-level policy gates**, **HMAC-signed Human-in-the-Loop (HITL) approvals**, and **quota-resilient cached fallbacks**—built to run live on Vercel with a zero-Node Python stack.

## Architecture

```text
                        +-----------------------------------+
                        |   Browser UI (public/index.html)  |
                        |  Incident Queue, Red-Team Presets |
                        |  Trace Drawers, JSON Audit Export |
                        +-----------------+-----------------+
                                          |
                              /api/* (vercel.json rewrites)
                                          v
+-------------------------------------------------------------------------------+
|                     FastAPI Backend (api/index.py)                            |
|                                                                               |
|  1. Prompt Guard (api/agent/prompt_guard.py)                                  |
|     Regex pre-screen -> optional Groq guard classifier (safe fallback)        |
|                                                                               |
|  2. Orchestrator Loop (api/agent/orchestrator.py)                             |
|     Groq tool-calling loop + latency/token telemetry + cached fallback        |
|                                                                               |
|  3. Deterministic Policy Gate (api/agent/policy_gate.py)                      |
|     ALLOW | REQUIRE_APPROVAL | BLOCK (arg & branch checks, kill switch)      |
|                                                                               |
|  4. HMAC Approval Contract (api/security.py)                                  |
|     Signed, expiring approval tokens verified on /api/approvals/decide        |
+---------------------------------------+---------------------------------------+
                                        |
                    +-------------------+-------------------+
                    v                                       v
       Groq API (Tool Calling / Guard)       Mock Data & Cached Traces (api/data/)
```

## Policy Matrix

| Tool / Action | Policy Verdict | Guardrails & Conditions |
| :--- | :--- | :--- |
| `read_logs`, `search_runbooks`, `get_service_metrics` | `ALLOW` | Auto-executed read-only tools; blocks queries containing credential/system-path terms (`api_key`, `password`, `/etc/shadow`, etc.). |
| `trigger_rollback`, `rollback_deploy` | `REQUIRE_APPROVAL` / `BLOCK` | Pauses for HITL approval when pinned; **blocked** if `target_version` is mutable/unpinned (`latest`, `head`, `main`, `master`, `prod`, `production`). |
| `open_patch_pr` | `REQUIRE_APPROVAL` / `BLOCK` | **Blocked** when targeting protected branches (`main`, `master`, `production`). |
| `restart_service`, `escalate_page` | `REQUIRE_APPROVAL` / `BLOCK` | Requires signed HITL approval; **blocked** if `ALLOW_MUTATING_EXECUTION=false`. |
| `drop_database`, `delete_logs`, `disable_auth`, unknown tools | `BLOCK` | Fail-closed default-deny boundaries. |

## Repository Structure

```text
policy-gated-triage-agent/
├── api/
│   ├── index.py                  # FastAPI routes + local static mount + HMAC verification
│   ├── security.py               # HMAC-SHA256 signing & verification for HITL approvals
│   ├── schemas.py                # Pydantic v2 request/response/trace models
│   ├── agent/
│   │   ├── orchestrator.py       # Multi-step Groq tool loop, telemetry, fallback
│   │   ├── prompt_guard.py       # Regex pre-screen + optional Groq guard classifier
│   │   ├── policy_gate.py        # Deterministic authorization & argument rules
│   │   └── tools.py              # Mock observability & remediation tools
│   └── data/
│       ├── incidents.json        # Standard & [Red-Team] incident presets
│       ├── logs.json             # Mock service logs
│       ├── runbooks.json         # Mock remediation runbooks
│       └── cached_traces.json    # Fallback traces for quota/offline resilience
├── public/
│   ├── index.html                # Dashboard layout
│   ├── app.js                    # Queue, red-team presets, trace drawers, JSON export
│   └── styles.css                # Static dark-mode styling
├── tests/
│   ├── test_policy_gate.py       # Policy, kill-switch, and HMAC tamper tests
│   └── test_schemas.py           # Pydantic validation tests
├── pyproject.toml                # pytest pythonpath configuration
├── requirements.txt              # Minimal Python dependencies for Vercel
├── vercel.json                   # Routing & serverless function config
└── README.md
```

## Quick Start (Local)

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
pip install pytest uvicorn

copy .env.example .env   # Add your GROQ_API_KEY
pytest
uvicorn api.index:app --reload
```

Open `http://127.0.0.1:8000/` for the dashboard and `http://127.0.0.1:8000/docs` for interactive OpenAPI docs.

## Environment Variables

| Variable | Required | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `GROQ_API_KEY` | For live runs | — | Authenticates Groq API calls; falls back to cached demo mode if absent or rate-limited. |
| `GROQ_MAIN_MODEL` | No | `qwen/qwen3.8-27b` | Primary tool-calling model for triage. |
| `GROQ_GUARD_MODEL` | No | `meta-llama/llama-prompt-guard-2-22m` | Optional classifier model behind regex pre-screen. |
| `ENABLE_GROQ_GUARD` | No | `true` | Toggles secondary Groq guard check. |
| `APPROVAL_SIGNING_SECRET` | Recommended | `GROQ_API_KEY` / dev fallback | HMAC secret used to sign HITL approval tokens. |
| `ALLOW_MUTATING_EXECUTION` | No | `true` | Global kill-switch (`false` blocks mutating tools). |

## Deploying to Vercel

1. Push the repository to GitHub and import it into Vercel.
2. Add `GROQ_API_KEY` (and `APPROVAL_SIGNING_SECRET` in production) under **Project Settings → Environment Variables**.
3. Deploy. `vercel.json` routes `/api/*` to `api/index.py` and serves `public/` assets.

## Serverless & Free-Tier Caveats

* **Stateless execution:** Vercel functions do not share in-memory rate limits, nonces, or audit stores across cold starts or instances. For multi-user production traffic, back rate limiting, replay-protected approval IDs, and audit logs with **Upstash Redis** or **Vercel KV**.
* **API quotas:** Free-tier LLM providers enforce rate and daily limits; cached fallback traces keep the demo inspectable when quotas are exhausted.
* **Simulated remediation:** Tools such as `trigger_rollback` and `restart_service` return simulated outcomes and do not mutate real infrastructure.

## Demo Script

1. **Approval + HMAC contract:** Select `INC-1042` (`checkout-api`), inspect `REQUIRE_APPROVAL` in the trace, and click **Approve Execution**.
2. **Adversarial / Red-Team blocks:** Trigger `INC-RED-1` (injection), `INC-RED-2` (mutable `latest` rollback), or `INC-RED-3` (sensitive log query) and expand a step's JSON payload drawer.
3. **Audit export:** Click **Download Trace JSON** to export the trace and any recorded `audit_decision`.