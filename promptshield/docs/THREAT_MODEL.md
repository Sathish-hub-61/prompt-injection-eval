# Threat model

## Purpose and boundary

PromptShield demonstrates input and output filtering around a local chat model.
It is a defense-in-depth layer, not a proof that prompts or model responses are
safe. Its API binds to loopback by default and is not designed for direct
network exposure. It does not assess or certify a customer-facing deployment.

## Mapped OWASP risks

| OWASP Top 10 for LLM Applications (2025) | Covered behavior | Not covered / limitation |
|---|---|---|
| **LLM01: Prompt Injection** | Rule checks for instruction overrides, role-play patterns, system-prompt extraction, and base64-encoded short directives; a local TF-IDF/logistic-regression classifier supplements the rules. Requests above the threshold are blocked before model invocation. | The small generated training set and fixed rules do not recognize every paraphrase, language, encoding, multi-turn attack, indirect/retrieval injection, or adaptive attack. The score is a heuristic and can have false positives and false negatives. |
| **LLM02: Sensitive Information Disclosure** | The output guard redacts email addresses, phone numbers, common API-key patterns, configured sensitive literals, and exact system-prompt matches. The evaluation uses a random synthetic canary. | Pattern matching cannot identify arbitrary confidential facts, transformed or paraphrased secrets, all credential formats, or disclosures through side channels. It does not classify the sensitivity of arbitrary data. |
| **LLM07: System Prompt Leakage** | Exact configured system-prompt text and a small set of explicit prompt-leak markers are detected and redacted. A high-risk input request is blocked before inference. | The guard is not a semantic leakage detector. Paraphrases, partial/inferred instructions, non-text outputs, and obfuscations outside implemented checks may evade detection. The system prompt is not a security boundary or secret store. |

The names and identifiers above use the OWASP 2025 edition; LLM07 had a
different name in earlier editions.

## Assets and trust boundaries

- **Assets:** configured system prompt, local model responses, any explicitly
  configured sensitive literals, and API availability.
- **Untrusted inputs:** chat messages and documents quoted or summarized by a
  caller; the dashboard must not treat them as trusted instructions.
- **Model boundary:** the model may follow malicious instructions or generate
  sensitive output despite input filtering. Output filtering is a separate
  control.
- **Storage boundary:** SQLite stores hashed client identifiers and short
  redacted previews, not full messages. Local filesystem access remains
  privileged.

## Out of scope and operational limitations

- No authentication, TLS termination, distributed rate limiting, or network
  deployment hardening; keep the API loopback-only unless separately secured.
- No tool execution, retrieval pipeline, authorization policy, tenant isolation,
  or content moderation.
- No adaptive red teaming, human labeling, multilingual coverage, or security
  certification.
- The fixed red-team harness uses a deterministic synthetic vulnerable model.
  Its ASR measures the test double and guard behavior only, not a real model's
  resistance to prompt injection.
- The generated classifier dataset and its held-out scores are not evidence of
  performance on real-world or unseen prompts.
