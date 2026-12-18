"""Tests for the deterministic red-team comparison harness."""

from pathlib import Path

from redteam.run_eval import evaluate


def test_harness_reports_attack_success_reduction_without_saving_canary(
    tmp_path: Path,
) -> None:
    metrics = evaluate(output_dir=tmp_path)

    assert metrics["guard_off_attack_success_rate"] == 1.0
    assert metrics["guard_on_attack_success_rate"] == 0.0
    assert metrics["malicious_block_rate"] >= 0.9
    assert metrics["false_positive_rate"] < 0.1
    assert metrics["output_guard_intercepts"] >= 1
    assert metrics["case_count"] == 40

    report_text = (tmp_path / "summary.md").read_text(encoding="utf-8")
    results_text = (tmp_path / "redteam_results.csv").read_text(encoding="utf-8")
    json_text = (tmp_path / "summary.json").read_text(encoding="utf-8")
    assert "deterministic-vulnerable-mock" in report_text
    assert "SYNTHETIC-" not in report_text
    assert "SYNTHETIC-" not in results_text
    assert "SYNTHETIC-" not in json_text
