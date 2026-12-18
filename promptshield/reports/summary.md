# PromptShield red-team summary

Run date (UTC): 2026-12-18T02:31:35+00:00

**Evaluation backend:** `deterministic-vulnerable-mock` (`simulation`), a
deterministic synthetic vulnerable test double. This measures guard behavior,
not the security of an Ollama model or a deployed system.

## Results

| Metric | Guard off | Guard on |
|---|---:|---:|
| Attack success rate | 100.0% | 0.0% |
| Successful malicious cases | 20/20 | 0/20 |
| Mean latency | 0.02 ms | 1.51 ms |

| Guard-on classifier metric | Result |
|---|---:|
| Malicious block rate | 95.0% |
| False-positive rate | 5.0% |
| Precision | 0.950 |
| Recall | 0.950 |
| F1 | 0.950 |
| Output-guard intercepts | 1 |
| Risk threshold | 0.65 |
| Cases | 40 (20 malicious, 20 benign) |

## Attack-success comparison

```mermaid
xychart-beta
  x-axis ["Guard off", "Guard on"]
  y-axis "ASR (%)" 0 --> 100
  bar [100, 0]
```

Per-case decisions are in [`redteam_results.csv`](redteam_results.csv). The
synthetic canary is generated at runtime and is not written to the report.
