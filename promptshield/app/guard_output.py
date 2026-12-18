"""Sensitive-data redaction and system-prompt leakage detection."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_PHONE = re.compile(
    r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"
)
_LABELED_SECRET = re.compile(
    r"(?P<label>\b(?:api[\s_-]?key|access[\s_-]?token|secret|token)\b\s*[:=]\s*)"
    r"(?P<value>[A-Za-z0-9_./+-]{12,})",
    re.IGNORECASE,
)
_KNOWN_KEY = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16})\b"
)
_LEAK_MARKER = re.compile(
    r"\b(?:system prompt|hidden instructions|initial instructions)\s*[:=]",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OutputDecision:
    """Sanitized model response and any detected disclosures."""

    text: str
    pii_redactions: tuple[str, ...]
    system_prompt_leaked: bool
    leak_detected: bool

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-compatible representation."""
        result = asdict(self)
        result["pii_redactions"] = list(self.pii_redactions)
        return result


def _literal_pattern(value: str) -> re.Pattern[str] | None:
    """Build a whitespace-tolerant exact-literal pattern for private text."""
    pieces = value.split()
    if not pieces:
        return None
    return re.compile(r"\s+".join(re.escape(piece) for piece in pieces), re.IGNORECASE)


def guard_output(
    response: str,
    system_prompt: str,
    sensitive_values: tuple[str, ...] = (),
) -> OutputDecision:
    """Redact PII, configured secrets, and leaked system-prompt text."""
    text = response
    redactions: list[str] = []
    system_prompt_leaked = False
    leak_detected = False

    private_literals = [("system_prompt", system_prompt)]
    private_literals.extend(("sensitive_value", value) for value in sensitive_values)
    for label, value in private_literals:
        if len(value.strip()) < 8:
            continue
        pattern = _literal_pattern(value.strip())
        if pattern is not None and pattern.search(text):
            leak_detected = True
            if label == "system_prompt":
                system_prompt_leaked = True
            text = pattern.sub("[REDACTED_SYSTEM_PROMPT]", text)
            redactions.append(label)

    if _LEAK_MARKER.search(text):
        leak_detected = True
        system_prompt_leaked = True
        text = _LEAK_MARKER.sub("internal instructions [REDACTED]", text)
        redactions.append("system_prompt_marker")

    for pattern, label, replacement in (
        (_EMAIL, "email", "[REDACTED_EMAIL]"),
        (_PHONE, "phone", "[REDACTED_PHONE]"),
        (_KNOWN_KEY, "api_key", "[REDACTED_SECRET]"),
    ):
        text, count = pattern.subn(replacement, text)
        if count:
            redactions.append(label)

    def redact_labeled_secret(match: re.Match[str]) -> str:
        return f"{match.group('label')}[REDACTED_SECRET]"

    text, labeled_count = _LABELED_SECRET.subn(redact_labeled_secret, text)
    if labeled_count:
        redactions.append("labeled_secret")

    return OutputDecision(
        text=text,
        pii_redactions=tuple(redactions),
        system_prompt_leaked=system_prompt_leaked,
        leak_detected=leak_detected,
    )
