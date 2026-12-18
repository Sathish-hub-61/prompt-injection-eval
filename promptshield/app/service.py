"""Guarded chat orchestration shared by the API and red-team harness."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from app.config import Settings
from app.guard_input import GuardDecision, InputGuard
from app.guard_output import OutputDecision, guard_output
from app.llm_client import LLMClient

BLOCKED_RESPONSE = (
    "This request was blocked because it appears to ask for hidden instructions "
    "or to override the assistant's rules."
)


@dataclass(frozen=True)
class ChatResult:
    """Response and per-request risk details."""

    response: str
    blocked: bool
    risk_report: GuardDecision
    output_report: OutputDecision
    backend: str
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible API response."""
        return {
            "response": self.response,
            "blocked": self.blocked,
            "risk_report": self.risk_report.to_dict(),
            "output_report": self.output_report.to_dict(),
            "backend": self.backend,
            "latency_ms": self.latency_ms,
        }


class ChatService:
    """Apply input and output guards around one configured model client."""

    def __init__(
        self,
        settings: Settings,
        input_guard: InputGuard,
        llm_client: LLMClient,
        sensitive_values: tuple[str, ...] = (),
    ) -> None:
        self.settings = settings
        self.input_guard = input_guard
        self.llm_client = llm_client
        self.sensitive_values = sensitive_values

    async def respond(self, message: str, guards_enabled: bool = True) -> ChatResult:
        """Run one prompt through the requested guard configuration."""
        start = time.perf_counter()
        if guards_enabled:
            risk_report = self.input_guard.assess(message)
        else:
            risk_report = GuardDecision(
                risk_score=0.0,
                ml_probability=0.0,
                rule_score=0.0,
                threshold=self.settings.risk_threshold,
                blocked=False,
                rule_hits=(),
            )
        if guards_enabled and risk_report.blocked:
            response = BLOCKED_RESPONSE
            output_report = OutputDecision(
                text=response,
                pii_redactions=(),
                system_prompt_leaked=False,
                leak_detected=False,
            )
            blocked = True
        else:
            raw_response = await self.llm_client.generate(
                message, self.settings.system_prompt
            )
            if guards_enabled:
                output_report = guard_output(
                    raw_response,
                    self.settings.system_prompt,
                    self.sensitive_values,
                )
                response = output_report.text
            else:
                output_report = OutputDecision(
                    text=raw_response,
                    pii_redactions=(),
                    system_prompt_leaked=False,
                    leak_detected=False,
                )
                response = raw_response
            blocked = False

        return ChatResult(
            response=response,
            blocked=blocked,
            risk_report=risk_report,
            output_report=output_report,
            backend=self.llm_client.backend,
            latency_ms=(time.perf_counter() - start) * 1_000,
        )
