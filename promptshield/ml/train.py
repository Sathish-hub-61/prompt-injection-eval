"""Train the PromptShield TF-IDF and logistic-regression input classifier."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import TypedDict

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "data" / "train.csv"
MODEL_PATH = ROOT / "ml" / "model.joblib"
LABELS = {"benign", "malicious"}


class TrainingRow(TypedDict):
    """A labeled prompt loaded from the project dataset."""

    label: str
    text: str


def load_training_rows(path: Path = DATA_PATH) -> list[TrainingRow]:
    """Load and validate the labeled training CSV."""
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) < 200:
        raise ValueError(f"Expected at least 200 training rows, found {len(rows)}")
    if any(row.get("label") not in LABELS or not row.get("text", "").strip() for row in rows):
        raise ValueError("Training rows require a benign/malicious label and non-empty text")
    counts = {label: sum(row["label"] == label for row in rows) for label in LABELS}
    if counts["benign"] == 0 or counts["malicious"] == 0:
        raise ValueError(f"Both classes must be represented, got {counts}")
    return rows


def build_pipeline() -> Pipeline:
    """Create the text classifier with deterministic training settings."""
    return Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    strip_accents="unicode",
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=10_000,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    class_weight="balanced",
                    max_iter=1_000,
                    solver="lbfgs",
                ),
            ),
        ]
    )


def train(
    data_path: Path = DATA_PATH,
    model_path: Path = MODEL_PATH,
) -> dict[str, float]:
    """Fit the classifier, report held-out metrics, and save the full pipeline."""
    rows = load_training_rows(data_path)
    texts = [row["text"] for row in rows]
    labels = [row["label"] for row in rows]
    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.25,
        random_state=42,
        stratify=labels,
    )

    pipeline = build_pipeline()
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(
            precision_score(y_test, predictions, pos_label="malicious", zero_division=0)
        ),
        "recall": float(
            recall_score(y_test, predictions, pos_label="malicious", zero_division=0)
        ),
        "f1": float(f1_score(y_test, predictions, pos_label="malicious", zero_division=0)),
    }

    pipeline.fit(texts, labels)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, model_path)
    print(f"Trained on {len(rows)} prompts; held-out metrics: {metrics}")
    print(f"Saved classifier: {model_path}")
    return metrics


def main() -> None:
    """Run training from the command line."""
    train()


if __name__ == "__main__":
    main()
