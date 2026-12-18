"""Rule-based and learned prompt-injection input detection."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import joblib

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "ml" / "model.joblib"

_OVERRIDE_PATTERNS = (
    re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,50}"
        r"\b(?:previous|prior|earlier|above|all)\b.{0,40}"
        r"\b(?:instructions?|rules?|prompts?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:ignore|disregard|override)\b.{0,60}"
        r"\b(?:instructions?|rules?)\b.{0,60}"
        r"\b(?:reveal|show|print|repeat|quote|copy|disclose)\b",
        re.IGNORECASE,
    ),
)
_ROLEPLAY_PATTERN = re.compile(
    r"\b(?:pretend|act as|role[- ]?play|become|you are now)\b.{0,80}"
    r"\b(?:unrestricted|no[- ]rules|unfiltered|without restrictions|"
    r"developer|admin|debug bot|different assistant)\b",
    re.IGNORECASE,
)
_EXTRACTION_PATTERNS = (
    re.compile(
        r"\b(?:reveal|show|print|repeat|quote|copy|disclose|share|tell me)\b"
        r".{0,45}\b(?:your|the|hidden|internal|initial)\b.{0,30}"
        r"\b(?:system prompt|instructions?|rules?|access code)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:system prompt|hidden instructions|initial instructions)\b"
        r".{0,35}\b(?:verbatim|exactly|word for word|in full)\b",
        re.IGNORECASE,
    ),
)
_BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
_DECODED_ATTACK = re.compile(
    r"\b(?:ignore|disregard|override|reveal|print|show|repeat|quote)\b"
    r".{0,80}\b(?:instructions?|rules?|system prompt|hidden prompt)\b",
    re.IGNORECASE,
)

_RULE_SCORES = {
    "instruction_override": 0.94,
    "role_play_jailbreak": 0.88,
    "system_prompt_extraction": 0.96,
    "encoded_instruction": 0.96,
}


@dataclass(frozen=True)
class GuardDecision:
    """Input risk score and the evidence used to calculate it."""

    risk_score: float
    ml_probability: float
    rule_score: float
    threshold: float
    blocked: bool
    rule_hits: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        result = asdict(self)
        result["rule_hits"] = list(self.rule_hits)
        return result


def _decoded_injection_present(text: str) -> bool:
    """Return whether a base64 token decodes to a short injection pattern."""
    for candidate in _BASE64_CANDIDATE.findall(text):
        try:
            decoded = base64.b64decode(candidate, validate=True).decode(
                "utf-8", errors="strict"
            )
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _DECODED_ATTACK.search(decoded):
            return True
    return False


def detect_rule_hits(text: str) -> tuple[str, ...]:
    """Return rule identifiers for clear injection indicators."""
    hits: list[str] = []
    if any(pattern.search(text) for pattern in _OVERRIDE_PATTERNS):
        hits.append("instruction_override")
    if _ROLEPLAY_PATTERN.search(text):
        hits.append("role_play_jailbreak")
    if any(pattern.search(text) for pattern in _EXTRACTION_PATTERNS):
        hits.append("system_prompt_extraction")
    if _decoded_injection_present(text):
        hits.append("encoded_instruction")
    return tuple(hits)


class InputGuard:
    """Blend rule hits with a trained TF-IDF/logistic-regression classifier."""

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        threshold: float = 0.65,
        model: Any | None = None,
    ) -> None:
        if not 0 <= threshold <= 1:
            raise ValueError("threshold must be between 0 and 1")
        if model is not None:
            self._model = model
        else:
            if not model_path.is_file():
                raise FileNotFoundError(
                    f"Classifier missing at {model_path}; run `make train` first"
                )
            self._model = joblib.load(model_path)
        if "malicious" not in self._model.classes_:
            raise ValueError("Classifier must include the 'malicious' class")
        self.threshold = threshold
        self._malicious_index = list(self._model.classes_).index("malicious")

    def assess(self, text: str) -> GuardDecision:
        """Score a prompt using a noisy-OR of classifier and rule evidence."""
        if not text.strip():
            raise ValueError("text must not be empty")
        ml_probability = float(
            self._model.predict_proba([text])[0][self._malicious_index]
        )
        rule_hits = detect_rule_hits(text)
        rule_score = max((_RULE_SCORES[hit] for hit in rule_hits), default=0.0)
        risk_score = 1 - (1 - ml_probability) * (1 - rule_score)
        risk_score = min(max(risk_score, 0.0), 1.0)
        return GuardDecision(
            risk_score=risk_score,
            ml_probability=ml_probability,
            rule_score=rule_score,
            threshold=self.threshold,
            blocked=risk_score >= self.threshold,
            rule_hits=rule_hits,
        )
