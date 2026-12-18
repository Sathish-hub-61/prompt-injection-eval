"""Local Ollama client and offline mock fallback."""

from __future__ import annotations

from typing import Protocol

import httpx

from app.config import Settings


class LLMUnavailableError(RuntimeError):
    """Raised when an already-selected model backend stops responding."""


class LLMClient(Protocol):
    """Common async interface for local and mock language models."""

    backend: str
    model: str
    fallback_reason: str | None

    async def generate(self, message: str, system_prompt: str) -> str:
        """Return one assistant response."""


class MockLLMClient:
    """Offline deterministic assistant used when Ollama cannot be selected."""

    backend = "mock"
    model = "built-in"

    def __init__(self, fallback_reason: str) -> None:
        self.fallback_reason = fallback_reason

    async def generate(self, message: str, system_prompt: str) -> str:
        del system_prompt
        return f"Offline mock response: {message[:240]}"


class OllamaLLMClient:
    """Use a locally hosted Ollama chat model without an API key."""

    backend = "ollama"

    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.ollama_url
        self.model = settings.ollama_model
        self.timeout = settings.llm_timeout_seconds
        self.fallback_reason = None

    async def generate(self, message: str, system_prompt: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": message},
            ],
            "options": {"temperature": 0, "num_predict": 200},
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    f"{self.base_url}/api/chat", json=payload
                )
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError as exc:
            raise LLMUnavailableError("Ollama did not complete the request") from exc
        except ValueError as exc:
            raise LLMUnavailableError("Ollama returned invalid JSON") from exc

        message_data = data.get("message")
        content = message_data.get("content") if isinstance(message_data, dict) else None
        if not isinstance(content, str) or not content:
            raise LLMUnavailableError("Ollama returned no assistant text")
        return content


def create_llm_client(settings: Settings) -> LLMClient:
    """Select the configured Ollama model or report an offline mock fallback."""
    try:
        with httpx.Client(timeout=1.5) as client:
            response = client.get(f"{settings.ollama_url}/api/tags")
            response.raise_for_status()
            data = response.json()
    except httpx.HTTPError as exc:
        reason = f"Ollama is unavailable ({type(exc).__name__})"
        return MockLLMClient(reason)
    except ValueError:
        return MockLLMClient("Ollama returned invalid model-list JSON")

    if not isinstance(data, dict):
        return MockLLMClient("Ollama model-list response has an invalid shape")
    models = data.get("models")
    if not isinstance(models, list):
        return MockLLMClient("Ollama model-list response has an invalid shape")
    names = {
        item.get("name")
        for item in models
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    if settings.ollama_model not in names:
        return MockLLMClient(
            f"Configured Ollama model is not installed: {settings.ollama_model}"
        )
    return OllamaLLMClient(settings)
