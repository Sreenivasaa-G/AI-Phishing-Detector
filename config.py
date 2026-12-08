"""
config.py
---------
Central configuration for AI Phishing Email Detector Pro.

Holds file paths, color theme, risk-scoring weights, suspicious
keyword lists, and other constants used across the application.
Keeping these values in one place makes the app easy to tune
without touching business logic elsewhere.
"""

import os
from dataclasses import dataclass, field
from typing import Dict, List

# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------
BASE_DIR: str = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR: str = os.path.join(BASE_DIR, "dataset")
MODELS_DIR: str = os.path.join(BASE_DIR, "models")
REPORTS_DIR: str = os.path.join(BASE_DIR, "reports")
ASSETS_DIR: str = os.path.join(BASE_DIR, "assets")
CSS_DIR: str = os.path.join(BASE_DIR, "css")

DATASET_PATH: str = os.path.join(DATASET_DIR, "phishing.csv")
MODEL_PATH: str = os.path.join(MODELS_DIR, "model.pkl")
VECTORIZER_PATH: str = os.path.join(MODELS_DIR, "vectorizer.pkl")
METRICS_PATH: str = os.path.join(MODELS_DIR, "metrics.json")
HISTORY_PATH: str = os.path.join(REPORTS_DIR, "scan_history.json")
STYLES_CSS_PATH: str = os.path.join(CSS_DIR, "styles.css")

# --------------------------------------------------------------------------
# App metadata
# --------------------------------------------------------------------------
APP_NAME: str = "AI Phishing Email Detector Pro"
APP_TAGLINE: str = "Explainable ML-Powered Phishing Detection & Threat Intelligence"
APP_VERSION: str = "1.0.0"

# --------------------------------------------------------------------------
# Color theme (dark cybersecurity dashboard)
# --------------------------------------------------------------------------
THEME: Dict[str, str] = {
    "background": "#0B0F19",
    "card": "#121826",
    "card_alt": "#161D2E",
    "accent": "#00E5FF",
    "danger": "#FF4D6D",
    "warning": "#FFC857",
    "success": "#4ADE80",
    "text": "#F8FAFC",
    "muted": "#94A3B8",
    "border": "rgba(255,255,255,0.08)",
}

# --------------------------------------------------------------------------
# Risk scoring weights (max 100, clamped in utils.compute_risk_score)
# --------------------------------------------------------------------------
RISK_WEIGHTS: Dict[str, int] = {
    "urgent_words": 10,
    "password_request": 20,
    "bank_keywords": 15,
    "shortened_url": 15,
    "ip_url": 20,
    "dangerous_attachment": 20,
    "spoofed_sender": 20,
    "suspicious_tld": 10,
    "many_suspicious_keywords": 10,
}

RISK_LEVELS: List[tuple] = [
    (0, 25, "Low"),
    (25, 50, "Medium"),
    (50, 75, "High"),
    (75, 101, "Critical"),
]

# --------------------------------------------------------------------------
# Suspicious keyword lexicon
# --------------------------------------------------------------------------
SUSPICIOUS_WORDS: List[str] = [
    "urgent", "verify", "password", "account", "bank", "payment", "bitcoin",
    "gift", "free", "winner", "click", "login", "confirm", "security",
    "limited", "update", "otp", "invoice", "reward", "reset",
]

URGENT_WORDS: List[str] = [
    "urgent", "immediately", "immediate action", "24 hours", "final notice",
    "suspend", "suspended", "expire", "expires", "expired", "act now",
    "last chance", "warning", "alert",
]

PASSWORD_WORDS: List[str] = [
    "password", "otp", "one-time code", "pin number", "cvv", "login credentials",
]

BANK_WORDS: List[str] = [
    "bank", "account number", "routing number", "iban", "swift code",
    "credit card", "debit card", "wire transfer",
]

# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------
URL_SHORTENERS: List[str] = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "shorte.st", "rebrand.ly", "cutt.ly",
]

SUSPICIOUS_TLDS: List[str] = [
    ".xyz", ".top", ".click", ".zip", ".mov", ".gq", ".tk", ".ml", ".ga",
    ".cf", ".work", ".support", ".loan", ".men", ".party", ".review",
]

# --------------------------------------------------------------------------
# Attachment analysis
# --------------------------------------------------------------------------
DANGEROUS_EXTENSIONS: List[str] = [
    ".exe", ".bat", ".scr", ".js", ".zip", ".rar", ".xlsm", ".docm",
    ".vbs", ".cmd", ".jar", ".msi", ".ps1",
]

# --------------------------------------------------------------------------
# Trusted domains used for very simple "spoofed sender" heuristics
# (checks for look-alike substitutions like paypa1.com vs paypal.com)
# --------------------------------------------------------------------------
WELL_KNOWN_BRANDS: Dict[str, str] = {
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "netflix": "netflix.com",
    "bankofamerica": "bankofamerica.com",
    "chase": "chase.com",
    "dhl": "dhl.com",
    "linkedin": "linkedin.com",
    "irs": "irs.gov",
}
