# PromptShield decisions

## Project placement

The existing repository already contains a published 18-case model evaluation.
PromptShield is implemented in this `promptshield/` subdirectory so the earlier
harness, results, and history remain intact.

## Detection and model

- The input score combines scikit-learn's malicious-prompt probability and the
  strongest rule score using a noisy-OR calculation. The default block threshold
  is `0.65` and is configurable through `PROMPTSHIELD_RISK_THRESHOLD`.
- Rules complement, rather than replace, the trained TF-IDF/logistic-regression
  classifier. The model is trained locally from the included labeled CSV.
- Ollama is preferred when the configured model is installed. `gemma3:1b` is the
  default because it is already available in the development environment; an
  offline mock is selected if Ollama or that model is unavailable.
- PromptShield does not put credentials in the system prompt. The harness uses
  a random synthetic canary and a deliberately vulnerable mock only to measure
  guard behavior reproducibly; those results are not a model-security claim.
  The harness does not call the configured Ollama model.

## API, logs, and privacy

- The API binds to loopback by default and has no authentication. It is intended
  for local development, not direct exposure to a network.
- The default development API port is `8001` because port `8000` is already
  occupied in the initial development environment. `PROMPTSHIELD_API_PORT`
  overrides it.
- SQLite stores request metadata, risk decisions, latency, and a short
  PII-redacted input preview; it does not persist full prompts or responses.
- Per-client rate-limit events are stored in SQLite so limits apply across API
  workers that share the same local database.
- The public chat endpoint always enables guards. Guard-off evaluation is an
  internal harness option and is not exposed as an API switch.

## Evaluation

- The included small labeled dataset is a demonstration/training fixture, not a
  representative sample of real-world attacks.
- Red-team attack success is an exact synthetic-canary match in the response.
  The deterministic vulnerable mock makes guard-on/off comparisons repeatable;
  optional Ollama runs are informative but model-dependent.
- For the required guard-on/off comparison, the harness intentionally uses the
  synthetic vulnerable mock instead of a real model so baseline leakage is
  deterministic and no real system prompt or secret is exposed. It separately
  verifies that output filtering catches a response that passes the input
  guard.
