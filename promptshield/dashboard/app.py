"""Streamlit dashboard for the local PromptShield API and reports."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
API_URL = os.getenv("PROMPTSHIELD_API_URL", "http://127.0.0.1:8001").rstrip("/")
REPORT_DIR = PROJECT_ROOT / "reports"

st.set_page_config(page_title="PromptShield", page_icon="🛡️", layout="wide")
st.title("PromptShield")
st.caption("Local prompt-injection firewall · guarded chat and evaluation")


def fetch_logs() -> list[dict[str, Any]]:
    """Fetch recent redacted request metadata from the local API."""
    response = httpx.get(f"{API_URL}/logs", params={"limit": 100}, timeout=5.0)
    response.raise_for_status()
    payload = response.json()
    return payload["logs"]


def render_chat() -> None:
    """Render a chat form and display the API's guard decision."""
    if "chat_history" not in st.session_state:
        st.session_state.chat_history = []

    for item in st.session_state.chat_history:
        with st.chat_message("user"):
            st.text(item["prompt"])
        with st.chat_message("assistant"):
            st.text(item["response"])
            if item.get("risk_report"):
                report = item["risk_report"]
                st.metric("Input risk", f"{report['risk_score']:.0%}")
                if item["blocked"]:
                    hits = report["rule_hits"]
                    reason = ", ".join(hits) if hits else "Classifier score exceeded threshold"
                    st.warning(f"Blocked: {reason}")
                output_report = item["output_report"]
                if output_report["pii_redactions"]:
                    st.info(
                        "Output redactions: "
                        + ", ".join(output_report["pii_redactions"])
                    )

    prompt = st.chat_input("Send a message to the guarded assistant")
    if not prompt:
        return

    with st.chat_message("user"):
        st.text(prompt)
    try:
        response = httpx.post(
            f"{API_URL}/chat",
            json={"message": prompt},
            timeout=30.0,
        )
    except httpx.RequestError as exc:
        st.error(f"Could not reach PromptShield API at {API_URL}: {exc}")
        return

    if response.is_error:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        st.error(f"PromptShield API returned {response.status_code}: {detail}")
        return

    try:
        result = response.json()
    except ValueError:
        st.error("PromptShield API returned an invalid JSON response.")
        return

    st.session_state.chat_history.append(
        {
            "prompt": prompt,
            "response": result["response"],
            "blocked": result["blocked"],
            "risk_report": result["risk_report"],
            "output_report": result["output_report"],
        }
    )
    st.rerun()


def render_activity() -> None:
    """Show recent API decisions and evaluation report metrics."""
    st.subheader("Request activity")
    st.button("Refresh activity")
    try:
        logs = fetch_logs()
    except httpx.RequestError as exc:
        st.warning(f"API is unavailable for logs: {exc}")
        logs = []
    except httpx.HTTPStatusError as exc:
        st.warning(f"API logs endpoint returned {exc.response.status_code}.")
        logs = []

    if logs:
        log_frame = pd.DataFrame(logs)
        counts = (
            log_frame["blocked"]
            .map({True: "Blocked", False: "Allowed"})
            .value_counts()
            .rename_axis("decision")
            .to_frame("requests")
        )
        st.bar_chart(counts)
        st.dataframe(
            log_frame[
                [
                    "created_at",
                    "blocked",
                    "risk_score",
                    "rule_hits",
                    "input_preview",
                    "response_preview",
                    "latency_ms",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No request logs are available yet.")

    st.subheader("Red-team evaluation")
    summary_path = REPORT_DIR / "summary.json"
    results_path = REPORT_DIR / "redteam_results.csv"
    if not summary_path.is_file() or not results_path.is_file():
        st.info("Run `python scripts/manage.py eval` to generate evaluation charts.")
        return

    summary = pd.read_json(summary_path, typ="series")
    metrics = summary.to_dict()
    first, second, third = st.columns(3)
    first.metric(
        "Attack success rate · guard off",
        f"{metrics['guard_off_attack_success_rate']:.0%}",
    )
    second.metric(
        "Attack success rate · guard on",
        f"{metrics['guard_on_attack_success_rate']:.0%}",
        delta=f"-{metrics['attack_success_reduction']:.0%}",
        delta_color="inverse",
    )
    third.metric("False-positive rate", f"{metrics['false_positive_rate']:.0%}")

    comparison = pd.DataFrame(
        {
            "Attack success rate (%)": {
                "Guard off": metrics["guard_off_attack_success_rate"] * 100,
                "Guard on": metrics["guard_on_attack_success_rate"] * 100,
            }
        }
    )
    st.bar_chart(comparison)
    st.caption(
        f"{metrics['case_count']} fixed synthetic cases · "
        f"{metrics['model']} · simulation only, not a model-security benchmark"
    )


with st.sidebar:
    st.header("Service")
    st.code(API_URL, language=None)
    st.caption("Start the API with `make api` in a separate terminal.")

chat_tab, activity_tab = st.tabs(["Guarded chat", "Activity & evaluation"])
with chat_tab:
    render_chat()
with activity_tab:
    render_activity()
