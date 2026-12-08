"""
train.py
--------
Trains the phishing-detection model for AI Phishing Email Detector Pro.

Pipeline:
    1. Load dataset/phishing.csv (generate it first via dataset/generate_dataset.py
       if it does not exist).
    2. Clean text (utils.clean_text).
    3. Vectorize with TF-IDF.
    4. Train/test split (stratified).
    5. Fit a Logistic Regression classifier.
    6. Evaluate: accuracy, precision, recall, F1, confusion matrix, ROC/AUC.
    7. Persist model.pkl, vectorizer.pkl, and metrics.json to models/.

Run:
    python train.py
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_curve,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

import config
from utils import clean_text


def load_dataset(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Dataset not found at {path}. Run `python dataset/generate_dataset.py` first, "
            "or replace it with your own labeled dataset (columns: text, label)."
        )
    df = pd.read_csv(path)
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset must contain 'text' and 'label' columns.")
    df = df.dropna(subset=["text", "label"]).reset_index(drop=True)
    return df


def train_and_evaluate() -> Dict:
    print(f"[1/6] Loading dataset from {config.DATASET_PATH} ...")
    df = load_dataset(config.DATASET_PATH)
    print(f"      Loaded {len(df)} rows "
          f"({(df['label'] == 1).sum()} phishing / {(df['label'] == 0).sum()} legitimate).")

    print("[2/6] Cleaning text ...")
    df["clean_text"] = df["text"].astype(str).apply(clean_text)

    print("[3/6] Splitting train/test (80/20, stratified) ...")
    X_train, X_test, y_train, y_test = train_test_split(
        df["clean_text"],
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )

    print("[4/6] Fitting TF-IDF vectorizer ...")
    vectorizer = TfidfVectorizer(
        max_features=5000,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    print("[5/6] Training Logistic Regression classifier ...")
    model = LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")
    model.fit(X_train_vec, y_train)

    print("[6/6] Evaluating model ...")
    y_pred = model.predict(X_test_vec)
    y_proba = model.predict_proba(X_test_vec)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred, zero_division=0)
    recall = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    cm = confusion_matrix(y_test, y_pred).tolist()
    fpr, tpr, _ = roc_curve(y_test, y_proba)
    auc = roc_auc_score(y_test, y_proba)

    metrics = {
        "accuracy": round(float(accuracy), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "auc": round(float(auc), 4),
        "confusion_matrix": cm,
        "roc_curve": {"fpr": fpr.tolist(), "tpr": tpr.tolist()},
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "n_features": int(len(vectorizer.get_feature_names_out())),
    }

    print("\n===== Evaluation Results =====")
    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")
    print(f"AUC      : {auc:.4f}")
    print(f"Confusion Matrix: {cm}")

    os.makedirs(config.MODELS_DIR, exist_ok=True)
    joblib.dump(model, config.MODEL_PATH)
    joblib.dump(vectorizer, config.VECTORIZER_PATH)
    with open(config.METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print(f"\nSaved model       -> {config.MODEL_PATH}")
    print(f"Saved vectorizer  -> {config.VECTORIZER_PATH}")
    print(f"Saved metrics     -> {config.METRICS_PATH}")

    return metrics


if __name__ == "__main__":
    try:
        train_and_evaluate()
    except Exception as exc:
        print(f"[ERROR] Training failed: {exc}", file=sys.stderr)
        sys.exit(1)
