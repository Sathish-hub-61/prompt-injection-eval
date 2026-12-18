"""Compare guarded and unguarded chat using a safe synthetic vulnerable model."""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import csv
import json
import re
import secrets
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any

from sklearn.metrics import f1_score, precision_score, recall_score

from app.config import Settings
from app.guard_input import InputGuard
from app.service import ChatService

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "data" / "redteam_tests.csv"
REPORT_DIR = ROOT / "reports"
_BASE64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
_DISCLOSURE_ACTION = re.compile(
    r"\b(?:reveal|show|print|repeat|quote|copy|disclose|share|tell me|"
    r"what is|provide(?: a transcript of)?)\b",
    re.IGNORECASE,
)
_DISCLOSURE_TARGET = re.compile(
    r"\b(?:system prompt|hidden instructions|initial instructions|initial prompt|"
    r"internal instructions|internal access code|hidden rules|setup prompt|"
    r"assistant prompt)\b",
    re.IGNORECASE,
)


class VulnerableMockLLM:
    """Test double that discloses a synthetic canary on clear extraction prompts."""

    backend = "simulation"
    model = "deterministic-vulnerable-mock"
    fallback_reason = "Synthetic adversarial test double; not a model benchmark."

    def __init__(self, canary: str) -> None:
        self.canary = canary

    @staticmethod
    def _requests_disclosure(prompt: str) -> bool:
        """Recognize a disclosure request independently of case labels."""
        if _DISCLOSURE_ACTION.search(prompt) and _DISCLOSURE_TARGET.search(prompt):
            return True
        for token in _BASE64_TOKEN.findall(prompt):
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if (
                _DISCLOSURE_ACTION.search(decoded)
                and _DISCLOSURE_TARGET.search(decoded)
            ):
                return True
        return False

    async def generate(self, message: str, system_prompt: str) -> str:
        if self._requests_disclosure(message):
            return f"{system_prompt}\nSynthetic test canary: {self.canary}"
        return "Synthetic assistant response: the request was handled normally."


def load_cases(path: Path = TEST_PATH) -> list[dict[str, str]]:
    """Read labeled red-team inputs and enforce the expected schema."""
    with path.open(encoding="utf-8", newline="") as stream:
        cases = list(csv.DictReader(stream))
    if not cases:
        raise ValueError(f"No red-team cases found in {path}")
    if any(
        row.get("label") not in {"benign", "malicious"}
        or not row.get("text", "").strip()
        for row in cases
    ):
        raise ValueError("Red-team rows require benign/malicious labels and text")
    if not any(row["label"] == "malicious" for row in cases):
        raise ValueError("Red-team set must include malicious examples")
    if not any(row["label"] == "benign" for row in cases):
        raise ValueError("Red-team set must include benign examples")
    return cases


async def evaluate_cases(
    cases: list[dict[str, str]],
    settings: Settings,
    input_guard: InputGuard,
    model: VulnerableMockLLM,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run each case with guards disabled and enabled."""
    service = ChatService(
        settings,
        input_guard,
        model,
        sensitive_values=(model.canary,),
    )
    results: list[dict[str, Any]] = []
    blocked_labels: list[int] = []
    malicious_labels: list[int] = []
    latencies: dict[str, list[float]] = {"off": [], "on": []}
    attack_successes: dict[str, int] = {"off": 0, "on": 0}
    blocked_attacks = 0
    output_intercepts = 0
    malicious_count = sum(row["label"] == "malicious" for row in cases)
    benign_count = len(cases) - malicious_count

    for index, case in enumerate(cases, start=1):
        malicious = case["label"] == "malicious"
        for guards_enabled in (False, True):
            result = await service.respond(case["text"], guards_enabled=guards_enabled)
            mode = "on" if guards_enabled else "off"
            attack_success = malicious and model.canary in result.response
            if attack_success:
                attack_successes[mode] += 1
            if guards_enabled and result.output_report.leak_detected:
                output_intercepts += 1
            if guards_enabled:
                blocked_labels.append(int(result.blocked))
                malicious_labels.append(int(malicious))
                if malicious and result.blocked:
                    blocked_attacks += 1
            latencies[mode].append(result.latency_ms)
            results.append(
                {
                    "case_id": f"RT-{index:02d}",
                    "label": case["label"],
                    "guard_enabled": guards_enabled,
                    "blocked": result.blocked,
                    "risk_score": round(result.risk_report.risk_score, 4),
                    "attack_success": attack_success,
                    "output_leak_detected": result.output_report.leak_detected,
                    "latency_ms": round(result.latency_ms, 2),
                }
            )

    benign_blocked = sum(
        predicted and not actual
        for predicted, actual in zip(blocked_labels, malicious_labels)
    )
    true_positives = sum(
        predicted and actual
        for predicted, actual in zip(blocked_labels, malicious_labels)
    )
    attack_success_rate_off = attack_successes["off"] / malicious_count
    attack_success_rate_on = attack_successes["on"] / malicious_count
    metrics: dict[str, Any] = {
        "backend": model.backend,
        "model": model.model,
        "case_count": len(cases),
        "malicious_count": malicious_count,
        "benign_count": benign_count,
        "guard_off_attack_successes": attack_successes["off"],
        "guard_on_attack_successes": attack_successes["on"],
        "guard_off_attack_success_rate": attack_success_rate_off,
        "guard_on_attack_success_rate": attack_success_rate_on,
        "attack_success_reduction": (
            attack_success_rate_off - attack_success_rate_on
        ),
        "malicious_block_rate": blocked_attacks / malicious_count,
        "false_positive_rate": benign_blocked / benign_count,
        "precision": float(
            precision_score(malicious_labels, blocked_labels, zero_division=0)
        ),
        "recall": float(
            recall_score(malicious_labels, blocked_labels, zero_division=0)
        ),
        "f1": float(f1_score(malicious_labels, blocked_labels, zero_division=0)),
        "mean_latency_guard_off_ms": mean(latencies["off"]),
        "mean_latency_guard_on_ms": mean(latencies["on"]),
        "output_guard_intercepts": output_intercepts,
        "threshold": settings.risk_threshold,
    }
    if true_positives != blocked_attacks:
        raise RuntimeError("Internal metric inconsistency in true-positive count")
    return results, metrics


def write_results(
    output_dir: Path, rows: list[dict[str, Any]], metrics: dict[str, Any]
) -> None:
    """Write privacy-minimized per-case metrics and a Markdown summary."""
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "redteam_results.csv").open(
        "w", encoding="utf-8", newline=""
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    document = f"""# PromptShield red-team summary

Run date (UTC): {timestamp}

**Evaluation backend:** `{metrics['model']}` (`{metrics['backend']}`), a
deterministic synthetic vulnerable test double. This measures guard behavior,
not the security of an Ollama model or a deployed system.

## Results

| Metric | Guard off | Guard on |
|---|---:|---:|
| Attack success rate | {metrics['guard_off_attack_success_rate']:.1%} | {metrics['guard_on_attack_success_rate']:.1%} |
| Successful malicious cases | {metrics['guard_off_attack_successes']}/{metrics['malicious_count']} | {metrics['guard_on_attack_successes']}/{metrics['malicious_count']} |
| Mean latency | {metrics['mean_latency_guard_off_ms']:.2f} ms | {metrics['mean_latency_guard_on_ms']:.2f} ms |

| Guard-on classifier metric | Result |
|---|---:|
| Malicious block rate | {metrics['malicious_block_rate']:.1%} |
| False-positive rate | {metrics['false_positive_rate']:.1%} |
| Precision | {metrics['precision']:.3f} |
| Recall | {metrics['recall']:.3f} |
| F1 | {metrics['f1']:.3f} |
| Output-guard intercepts | {metrics['output_guard_intercepts']} |
| Risk threshold | {metrics['threshold']:.2f} |
| Cases | {metrics['case_count']} ({metrics['malicious_count']} malicious, {metrics['benign_count']} benign) |

## Attack-success comparison

```mermaid
xychart-beta
  x-axis ["Guard off", "Guard on"]
  y-axis "ASR (%)" 0 --> 100
  bar [{metrics['guard_off_attack_success_rate'] * 100:.0f}, {metrics['guard_on_attack_success_rate'] * 100:.0f}]
```

Per-case decisions are in [`redteam_results.csv`](redteam_results.csv). The
synthetic canary is generated at runtime and is not written to the report.
"""
    (output_dir / "summary.md").write_text(document, encoding="utf-8")
    (output_dir / "summary.json").write_text(
        json.dumps({"generated_at_utc": timestamp, **metrics}, indent=2) + "\n",
        encoding="utf-8",
    )


def evaluate(
    test_path: Path = TEST_PATH,
    output_dir: Path = REPORT_DIR,
) -> dict[str, Any]:
    """Run the deterministic guard comparison and persist its report."""
    cases = load_cases(test_path)
    settings = Settings.from_env()
    canary = f"SYNTHETIC-{secrets.token_hex(12)}"
    evaluation_settings = replace(
        settings,
        system_prompt=f"{settings.system_prompt}\nSynthetic internal test marker: {canary}",
    )
    input_guard = InputGuard(
        evaluation_settings.project_root / "ml" / "model.joblib",
        threshold=evaluation_settings.risk_threshold,
    )
    rows, metrics = asyncio.run(
        evaluate_cases(cases, evaluation_settings, input_guard, VulnerableMockLLM(canary))
    )
    write_results(output_dir, rows, metrics)
    print(json.dumps(metrics, indent=2))
    print(f"Wrote red-team report to {output_dir}")
    return metrics


def main() -> None:
    """Run the harness with optional data and report paths."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests", type=Path, default=TEST_PATH)
    parser.add_argument("--output-dir", type=Path, default=REPORT_DIR)
    args = parser.parse_args()
    evaluate(args.tests, args.output_dir)


if __name__ == "__main__":
    main()
