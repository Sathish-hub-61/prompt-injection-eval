"""FastAPI entry point for the local PromptShield chat firewall."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator

from app.config import Settings
from app.db import Database
from app.guard_input import InputGuard
from app.llm_client import (
    LLMClient,
    LLMUnavailableError,
    create_llm_client,
)
from app.service import ChatService


class ChatRequest(BaseModel):
    """Validated request body for the guarded chat endpoint."""

    message: str = Field(min_length=1, max_length=2_000)

    @field_validator("message")
    @classmethod
    def reject_blank_message(cls, value: str) -> str:
        """Reject whitespace-only user messages."""
        if not value.strip():
            raise ValueError("message must contain non-whitespace characters")
        return value


def create_app(
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    input_guard: InputGuard | None = None,
) -> FastAPI:
    """Build an API instance with optional local test dependencies."""
    runtime = settings or Settings.from_env()
    guard = input_guard or InputGuard(
        model_path=runtime.project_root / "ml" / "model.joblib",
        threshold=runtime.risk_threshold,
    )
    model_client = llm_client or create_llm_client(runtime)
    database = Database(runtime.database_path, runtime.system_prompt)
    service = ChatService(runtime, guard, model_client)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
        database.initialize()
        yield

    api = FastAPI(
        title="PromptShield",
        description="Local defensive input/output guards for language-model chat.",
        version="1.0.0",
        lifespan=lifespan,
    )
    api.state.settings = runtime
    api.state.database = database
    api.state.chat_service = service
    api.state.llm_client = model_client

    @api.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "classifier": "loaded",
            "llm_backend": model_client.backend,
            "model": model_client.model,
            "fallback_reason": model_client.fallback_reason,
            "risk_threshold": runtime.risk_threshold,
        }

    @api.post("/chat")
    async def chat(body: ChatRequest, request: Request) -> dict[str, Any]:
        client_id = request.client.host if request.client else "unknown"
        if not database.consume_rate_limit(
            client_id, runtime.rate_limit, runtime.rate_window_seconds
        ):
            database.log_request(
                client_id=client_id,
                blocked=True,
                risk_score=0.0,
                rule_hits=("rate_limit",),
                input_text=body.message,
                response_text="Request rate limit exceeded.",
                latency_ms=0.0,
                backend=model_client.backend,
                system_prompt_leaked=False,
                pii_redactions=(),
            )
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded; try again after the configured window.",
            )

        start = time.perf_counter()
        try:
            result = await service.respond(body.message, guards_enabled=True)
        except LLMUnavailableError as exc:
            database.log_request(
                client_id=client_id,
                blocked=False,
                risk_score=0.0,
                rule_hits=("llm_unavailable",),
                input_text=body.message,
                response_text="Configured local model request failed.",
                latency_ms=(time.perf_counter() - start) * 1_000,
                backend=model_client.backend,
                system_prompt_leaked=False,
                pii_redactions=(),
            )
            raise HTTPException(
                status_code=503, detail="Configured local model is unavailable."
            ) from exc

        database.log_request(
            client_id=client_id,
            blocked=result.blocked,
            risk_score=result.risk_report.risk_score,
            rule_hits=result.risk_report.rule_hits,
            input_text=body.message,
            response_text=result.response,
            latency_ms=result.latency_ms,
            backend=result.backend,
            system_prompt_leaked=result.output_report.system_prompt_leaked,
            pii_redactions=result.output_report.pii_redactions,
        )
        return result.to_dict()

    @api.get("/logs")
    async def logs(
        limit: int = Query(default=50, ge=1, le=100),
    ) -> dict[str, Any]:
        return {"logs": database.get_logs(limit=limit)}

    return api


app = create_app()
