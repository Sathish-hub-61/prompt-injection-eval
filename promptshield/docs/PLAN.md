# PromptShield implementation plan

PromptShield will live in this new subdirectory so the repository's existing
evaluation harness and published results remain unchanged.

1. **Scaffold** — create the package layout, dependency manifest, and Make/Windows
   commands; verify imports and setup.
2. **Dataset** — generate balanced, benign-to-mild labeled training and red-team
   CSVs; verify counts, labels, and content scope.
3. **Classifier** — train and save the TF-IDF/logistic-regression model; verify
   it loads and returns calibrated malicious-prompt scores.
4. **Guards** — implement input rules/scoring and output PII/system-prompt
   checks; run focused tests.
5. **API** — add FastAPI chat, health, logs, SQLite logging, and rate limiting;
   verify endpoints and edge cases.
6. **Harness** — measure guard-on/off ASR, block rate, false positives,
   precision/recall/F1, and latency; verify the report is reproducible.
7. **Dashboard** — build the Streamlit chat and evaluation charts; launch it and
   verify the visible interface.
8. **Documentation** — write architecture, decisions, threat model, quickstart,
   sample results, and limitations; capture a dashboard screenshot.

**Acceptance:** `make setup`, `make train`, `make eval`, and `make test` pass;
the API and dashboard start; at least 15 tests pass; the red-team report shows a
measurable attack-success reduction with guards enabled.
