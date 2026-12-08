"""
predict.py
----------
Inference layer for AI Phishing Email Detector Pro.

Loads the trained model + vectorizer once and exposes a single
`analyze_email()` entry point that ties together:
    - ML prediction (phishing probability)
    - Header analysis
    - URL analysis
    - Attachment analysis
    - Weighted risk scoring
    - Explainability (top contributing words + rule-based reasons)

This is the function both app.py and predict-from-CLI usage should call.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import joblib
import numpy as np

import config
import utils
from utils import ParsedEmail, RiskBreakdown


@dataclass
class AnalysisResult:
    parsed: ParsedEmail
    prediction_label: str          # "Phishing" or "Legitimate"
    probability: float             # model probability of phishing, 0-1
    confidence: float              # confidence in the predicted class, 0-1
    risk: RiskBreakdown
    header_analysis: Dict
    url_analyses: List[Dict]
    attachment_analysis: Dict
    top_indicator_words: List[str]
    suspicious_keywords: List[str]
    highlighted_body_html: str


class PhishingDetector:
    """Loads model artifacts once and reuses them for all predictions."""

    def __init__(self, model_path: str = config.MODEL_PATH, vectorizer_path: str = config.VECTORIZER_PATH):
        self.model_path = model_path
        self.vectorizer_path = vectorizer_path
        self.model = None
        self.vectorizer = None
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.model_path) or not os.path.exists(self.vectorizer_path):
            raise FileNotFoundError(
                "Model artifacts not found. Run `python train.py` first to train and "
                "save models/model.pkl and models/vectorizer.pkl."
            )
        try:
            self.model = joblib.load(self.model_path)
            self.vectorizer = joblib.load(self.vectorizer_path)
        except Exception as exc:
            raise RuntimeError(f"Failed to load model artifacts (possibly corrupted): {exc}") from exc

    def is_ready(self) -> bool:
        return self.model is not None and self.vectorizer is not None

    def predict_text(self, text: str) -> Dict[str, float]:
        """Return raw ML prediction for a cleaned text string."""
        if not text or not text.strip():
            return {"label": "Legitimate", "probability": 0.0, "confidence": 1.0}

        cleaned = utils.clean_text(text)
        vec = self.vectorizer.transform([cleaned])
        proba = self.model.predict_proba(vec)[0]
        phishing_proba = float(proba[list(self.model.classes_).index(1)]) if 1 in self.model.classes_ else float(proba[-1])
        label = "Phishing" if phishing_proba >= 0.5 else "Legitimate"
        confidence = phishing_proba if label == "Phishing" else (1 - phishing_proba)
        return {"label": label, "probability": phishing_proba, "confidence": confidence}

    def top_indicator_words(self, text: str, top_n: int = 8) -> List[str]:
        """
        Simple explainability: surface the vocabulary terms present in the
        email that carry the largest positive (phishing-leaning) model
        coefficients, i.e. the words most responsible for the prediction.
        """
        try:
            cleaned = utils.clean_text(text)
            vec = self.vectorizer.transform([cleaned])
            feature_names = np.array(self.vectorizer.get_feature_names_out())
            coefs = self.model.coef_[0]
            nonzero_idx = vec.nonzero()[1]
            if len(nonzero_idx) == 0:
                return []
            contributions = coefs[nonzero_idx] * vec[0, nonzero_idx].toarray().flatten()
            order = np.argsort(contributions)[::-1]
            words = feature_names[nonzero_idx][order]
            top_words = [w for w in words[:top_n] if contributions[order[list(words).index(w)]] > 0]
            return list(dict.fromkeys(top_words))[:top_n]
        except Exception:
            return []


def analyze_email(
    detector: PhishingDetector,
    raw_text: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
) -> AnalysisResult:
    """
    Full pipeline: parse -> ML predict -> header/url/attachment analysis
    -> risk scoring -> explainability -> AnalysisResult.

    Exactly one of raw_text / raw_bytes should be provided.
    """
    if raw_bytes is not None:
        parsed = utils.parse_email_bytes(raw_bytes)
    elif raw_text is not None:
        parsed = utils.parse_email_text(raw_text)
    else:
        raise ValueError("Either raw_text or raw_bytes must be provided.")

    full_text = f"{parsed.subject}\n{parsed.body}"

    ml_result = detector.predict_text(full_text)
    header_analysis = utils.analyze_headers(parsed)
    url_analyses = utils.analyze_urls(parsed.urls)
    attachment_analysis = utils.analyze_attachments(parsed.attachments)
    risk = utils.compute_risk_score(parsed, header_analysis, url_analyses, attachment_analysis)

    suspicious_keywords = utils.find_suspicious_keywords(full_text)
    top_words = detector.top_indicator_words(full_text)
    highlighted_html = utils.highlight_keywords_html(parsed.body or full_text, suspicious_keywords)

    return AnalysisResult(
        parsed=parsed,
        prediction_label=ml_result["label"],
        probability=ml_result["probability"],
        confidence=ml_result["confidence"],
        risk=risk,
        header_analysis=header_analysis,
        url_analyses=url_analyses,
        attachment_analysis=attachment_analysis,
        top_indicator_words=top_words,
        suspicious_keywords=suspicious_keywords,
        highlighted_body_html=highlighted_html,
    )


def generate_recommendations(result: AnalysisResult) -> List[str]:
    """Produce human-readable recommendations based on the analysis result."""
    recs: List[str] = []
    if result.prediction_label == "Phishing" or result.risk.level in ("High", "Critical"):
        recs.append("Do not click any links or open attachments in this email.")
        recs.append("Do not reply with personal, financial, or login information.")
        recs.append("Report this email to your IT/security team or email provider as phishing.")
        recs.append("Verify the sender's identity through an official channel (not by replying).")
        if result.attachment_analysis.get("has_dangerous"):
            recs.append("Do not open the attached file(s); scan them with antivirus software if already downloaded.")
        if result.header_analysis.get("is_likely_spoofed"):
            recs.append("The sender address appears spoofed or impersonated — block the sender.")
    elif result.risk.level == "Medium":
        recs.append("Treat this email with caution and verify the sender before acting on it.")
        recs.append("Avoid clicking embedded links directly; navigate to the official website manually instead.")
    else:
        recs.append("No significant threats detected, but always stay cautious with unexpected emails.")
        recs.append("Continue to verify unfamiliar senders before sharing sensitive information.")
    return recs


# Convenience singleton loader used by the Streamlit app
_detector_singleton: Optional[PhishingDetector] = None


def get_detector() -> PhishingDetector:
    global _detector_singleton
    if _detector_singleton is None:
        _detector_singleton = PhishingDetector()
    return _detector_singleton
