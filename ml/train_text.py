"""Train the baseline TF-IDF + Logistic Regression SMS & email scam classifier."""

from __future__ import annotations

import csv
import random
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

REPO_ROOT = Path(__file__).resolve().parents[1]
SMS_PATH = REPO_ROOT / "ml" / "data" / "india_spam_sms.csv"
EMAIL_PATH = REPO_ROOT / "ml" / "data" / "phishing_legit_dataset_KD_10000.csv"
MODEL_PATH = REPO_ROOT / "ml" / "models" / "text_model.joblib"

RANDOM_STATE = 42


def load_combined_text_dataset(
    sms_path: Path = SMS_PATH,
    email_path: Path = EMAIL_PATH,
    seed: int = RANDOM_STATE,
) -> tuple[list[str], list[int]]:
    """Combine SMS and email datasets into deduplicated (text, binary_label) pairs."""
    pairs: list[tuple[str, int]] = []
    seen_texts: set[str] = set()

    for path in (sms_path, email_path):
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                text = (row.get("text") or "").strip()
                raw_label = (row.get("label") or "").strip()
                if not text or raw_label not in {"0", "1"}:
                    continue
                if text in seen_texts:
                    continue
                seen_texts.add(text)
                pairs.append((text, int(raw_label)))

    random.Random(seed).shuffle(pairs)
    texts = [t for t, _ in pairs]
    labels = [y for _, y in pairs]
    return texts, labels


def train_text_model() -> None:
    """Train TF-IDF + LogisticRegression text pipeline, evaluate, and save joblib."""
    texts, labels = load_combined_text_dataset()
    positives = sum(labels)
    print(f"Loaded combined text corpus: {len(texts)} unique rows (scam/phishing={positives}, safe={len(labels) - positives})")

    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=labels,
    )

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=5000,
                    ngram_range=(1, 2),
                    lowercase=True,
                    strip_accents="unicode",
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print(f"Text Test Split ({len(y_test)} rows) — Precision: {precision:.4f}, Recall: {recall:.4f}, F1: {f1:.4f}")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Scam/Phishing (1)"], digits=4))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH, compress=3)
    size_kb = MODEL_PATH.stat().st_size / 1024
    print(f"Saved text model to {MODEL_PATH} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    train_text_model()
