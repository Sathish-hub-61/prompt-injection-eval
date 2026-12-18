# Architecture

PromptShield is a local demonstration firewall. The FastAPI process owns the
classifier, model client, SQLite request log, and rate limiter. Streamlit calls
the public guarded API and reads its redacted activity log. No guard-off switch
is exposed over HTTP.

```mermaid
flowchart LR
  User --> Dashboard[Streamlit dashboard]
  Dashboard -->|POST /chat| API[FastAPI]
  API --> InputGuard[Rules + TF-IDF / logistic regression]
  InputGuard -->|allow| Model[Ollama or offline mock]
  Model --> OutputGuard[PII + prompt-leak redaction]
  InputGuard -->|block| API
  OutputGuard --> API
  API --> SQLite[(SQLite logs + rate limits)]
  Evaluator[Deterministic red-team harness] --> InputGuard
  Evaluator --> OutputGuard
  Evaluator --> Reports[CSV + JSON + Markdown]
  Dashboard -->|GET /logs| API
  Dashboard --> Reports
```

## Request flow

1. The API validates the message, applies a SQLite-backed per-client rate limit,
   and scores the input with rule hits plus the trained malicious-prompt
   probability. The combined score uses a noisy-OR and blocks at the configured
   threshold.
2. Allowed messages go to Ollama when the configured local model is available;
   otherwise the client falls back to the built-in offline mock. Blocked
   messages do not reach the model.
3. The output guard redacts configured sensitive values, system-prompt matches,
   email addresses, phone numbers, and common API-key patterns.
4. The API stores only short redacted previews and decision metadata in SQLite.
   The dashboard shows recent activity and evaluation metrics.

## Evaluation flow

The harness runs the same 40 labeled prompts with guards disabled and enabled.
It uses a deterministic synthetic vulnerable model that returns a newly
generated canary for recognized extraction attempts. The output guard is active
only in the guarded run. It writes one row per case and mode to
`reports/redteam_results.csv`, aggregate metrics to `reports/summary.json`, and
a Markdown report to `reports/summary.md`. This is a regression test for the
firewall behavior, not an evaluation of Ollama or of any deployed service.

## Local interfaces

- API: `http://127.0.0.1:8001`; OpenAPI docs at `/docs`.
- Dashboard: `http://127.0.0.1:8501`.
- API port can be changed with `PROMPTSHIELD_API_PORT`.
- Dashboard API URL can be changed with `PROMPTSHIELD_API_URL`.
