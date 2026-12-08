"""
utils.py
--------
Core analysis utilities for AI Phishing Email Detector Pro:

- Email parsing (.eml, raw text, pasted text)
- Text cleaning / NLP preprocessing
- URL extraction & risk analysis
- Email header analysis (SPF/DKIM/spoofing heuristics)
- Attachment analysis
- Weighted risk-scoring engine
- Suspicious keyword highlighting

All functions are pure and side-effect free unless explicitly noted,
which keeps them easy to unit test and reuse across app.py and the
components/ package.
"""

from __future__ import annotations

import re
import json
import os
import email
from email import policy
from email.parser import BytesParser, Parser
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import tldextract

import config

# Use tldextract fully offline (bundled snapshot only). Without this, tldextract
# tries to fetch the live Public Suffix List over the network on first use,
# which fails/hangs in sandboxed or offline deployment environments.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------

@dataclass
class ParsedEmail:
    """Normalized representation of an email regardless of input format."""
    raw_text: str
    subject: str = ""
    sender: str = ""
    reply_to: str = ""
    return_path: str = ""
    message_id: str = ""
    spf: str = "Not Found"
    dkim: str = "Not Found"
    body: str = ""
    attachments: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)


@dataclass
class RiskBreakdown:
    """Holds the individual contributions to the final risk score."""
    reasons: List[str] = field(default_factory=list)
    score: int = 0
    level: str = "Low"


# --------------------------------------------------------------------------
# Email parsing
# --------------------------------------------------------------------------

def parse_email_bytes(data: bytes) -> ParsedEmail:
    """Parse a raw .eml file (bytes) into a ParsedEmail object."""
    msg = BytesParser(policy=policy.default).parsebytes(data)
    return _parsed_from_message(msg)


def parse_email_text(text: str) -> ParsedEmail:
    """
    Parse plain pasted/raw text into a ParsedEmail object.
    Supports both full RFC-822 style headers (From:, Subject:, etc.)
    and plain free-form pasted content with no headers at all.
    """
    try:
        msg = Parser(policy=policy.default).parsestr(text)
        parsed = _parsed_from_message(msg)
        # If parsing produced no usable body, fall back to raw text as body.
        if not parsed.body.strip():
            parsed.body = text
        if not parsed.subject and not parsed.sender:
            parsed.body = text
        return parsed
    except Exception:
        pe = ParsedEmail(raw_text=text, body=text)
        pe.urls = extract_urls(text)
        return pe


def _parsed_from_message(msg: "email.message.EmailMessage") -> ParsedEmail:
    pe = ParsedEmail(raw_text=str(msg))
    pe.subject = msg.get("Subject", "") or ""
    pe.sender = msg.get("From", "") or ""
    pe.reply_to = msg.get("Reply-To", "") or ""
    pe.return_path = msg.get("Return-Path", "") or ""
    pe.message_id = msg.get("Message-ID", "") or ""

    auth_results = msg.get("Authentication-Results", "") or ""
    received_spf = msg.get("Received-SPF", "") or ""
    combined_auth = f"{auth_results} {received_spf}"

    pe.spf = _extract_auth_result(combined_auth, "spf")
    pe.dkim = _extract_auth_result(combined_auth, "dkim")

    body_parts: List[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()
            if filename:
                pe.attachments.append(filename)
                continue
            if part.get_content_type() == "text/plain":
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    pass
            elif part.get_content_type() == "text/html" and not body_parts:
                try:
                    body_parts.append(_strip_html(part.get_content()))
                except Exception:
                    pass
    else:
        try:
            content = msg.get_content()
            if msg.get_content_type() == "text/html":
                content = _strip_html(content)
            body_parts.append(content)
        except Exception:
            body_parts.append(pe.raw_text)

    pe.body = "\n".join(body_parts).strip()
    pe.urls = extract_urls(pe.body + " " + pe.raw_text)
    return pe


def _extract_auth_result(text: str, mechanism: str) -> str:
    match = re.search(rf"{mechanism}\s*=\s*(\w+)", text, re.IGNORECASE)
    if match:
        return match.group(1).capitalize()
    return "Not Found"


def _strip_html(html: str) -> str:
    """Very small, dependency-free HTML tag stripper for email bodies."""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# --------------------------------------------------------------------------
# Text cleaning (for the ML model)
# --------------------------------------------------------------------------

def clean_text(text: str) -> str:
    """Lowercase, strip URLs/emails/punctuation noise for TF-IDF input."""
    text = text.lower()
    text = re.sub(r"http\S+|www\.\S+", " URLTOKEN ", text)
    text = re.sub(r"\S+@\S+", " EMAILTOKEN ", text)
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


# --------------------------------------------------------------------------
# URL extraction & analysis
# --------------------------------------------------------------------------

URL_REGEX = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.IGNORECASE)
IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}")


def extract_urls(text: str) -> List[str]:
    urls = URL_REGEX.findall(text)
    # de-dupe while preserving order
    seen = set()
    result = []
    for u in urls:
        u = u.rstrip(".,)")
        if u not in seen:
            seen.add(u)
            result.append(u)
    return result


def analyze_url(url: str) -> Dict[str, object]:
    """
    Analyze a single URL and return a dict with risk classification
    and the specific signals detected.
    """
    signals: List[str] = []
    risk_points = 0

    stripped = url.replace("http://", "").replace("https://", "")
    host = stripped.split("/")[0]

    if IP_REGEX.match(host):
        signals.append("Uses raw IP address instead of domain name")
        risk_points += config.RISK_WEIGHTS["ip_url"]

    if any(shortener in host for shortener in config.URL_SHORTENERS):
        signals.append("Uses a known URL-shortening service")
        risk_points += config.RISK_WEIGHTS["shortened_url"]

    ext = _TLD_EXTRACTOR(url)
    tld = f".{ext.suffix}" if ext.suffix else ""
    if any(tld == bad_tld or tld.endswith(bad_tld) for bad_tld in config.SUSPICIOUS_TLDS):
        signals.append(f"Suspicious top-level domain ({tld})")
        risk_points += config.RISK_WEIGHTS["suspicious_tld"]

    if len(url) > 75:
        signals.append("Unusually long URL (possible obfuscation)")
        risk_points += 5

    if url.count("-") >= 3:
        signals.append("Multiple hyphens in domain (common in look-alike domains)")
        risk_points += 5

    if not url.startswith("https"):
        signals.append("Not using HTTPS")
        risk_points += 5

    if risk_points >= 30:
        classification = "High Risk"
    elif risk_points >= 10:
        classification = "Medium"
    else:
        classification = "Safe"

    return {
        "url": url,
        "host": host,
        "classification": classification,
        "risk_points": risk_points,
        "signals": signals,
    }


def analyze_urls(urls: List[str]) -> List[Dict[str, object]]:
    return [analyze_url(u) for u in urls]


# --------------------------------------------------------------------------
# Header / spoofing analysis
# --------------------------------------------------------------------------

def analyze_headers(parsed: ParsedEmail) -> Dict[str, object]:
    """Analyze From / Reply-To / Return-Path / SPF / DKIM for spoofing signs."""
    findings: List[str] = []
    spoof_score = 0

    sender_email = _extract_email_address(parsed.sender)
    reply_email = _extract_email_address(parsed.reply_to)
    return_email = _extract_email_address(parsed.return_path)

    if reply_email and sender_email and reply_email != sender_email:
        findings.append(
            f"Reply-To ({reply_email}) differs from From ({sender_email}) — "
            "replies would go somewhere other than the visible sender"
        )
        spoof_score += 10

    if return_email and sender_email and _domain_of(return_email) != _domain_of(sender_email):
        findings.append(
            f"Return-Path domain ({_domain_of(return_email)}) differs from From domain "
            f"({_domain_of(sender_email)})"
        )
        spoof_score += 10

    brand_hit = detect_brand_impersonation(sender_email)
    if brand_hit:
        findings.append(
            f"Sender domain resembles brand '{brand_hit}' but does not match its official domain"
        )
        spoof_score += config.RISK_WEIGHTS["spoofed_sender"]

    if parsed.spf.lower() in {"fail", "softfail"}:
        findings.append(f"SPF check result: {parsed.spf}")
        spoof_score += 10
    if parsed.dkim.lower() in {"fail"}:
        findings.append(f"DKIM check result: {parsed.dkim}")
        spoof_score += 10

    if not findings:
        findings.append("No obvious spoofing indicators found in headers")

    return {
        "sender_email": sender_email,
        "reply_to_email": reply_email,
        "return_path_email": return_email,
        "spf": parsed.spf,
        "dkim": parsed.dkim,
        "message_id": parsed.message_id,
        "findings": findings,
        "spoof_score": min(spoof_score, config.RISK_WEIGHTS["spoofed_sender"]),
        "is_likely_spoofed": spoof_score > 0,
    }


def _extract_email_address(field_value: str) -> str:
    if not field_value:
        return ""
    match = re.search(r"[\w\.\-+]+@[\w\.\-]+", field_value)
    return match.group(0).lower() if match else ""


def _domain_of(address: str) -> str:
    return address.split("@")[-1] if "@" in address else ""


def detect_brand_impersonation(sender_email: str) -> Optional[str]:
    """
    Very lightweight look-alike domain detector: if the sender's domain
    *contains* a known brand name but is NOT that brand's official domain,
    flag it as likely impersonation (e.g. paypa1-support.com, amaz0n-verify.com).
    """
    if not sender_email:
        return None
    domain = _domain_of(sender_email)
    normalized = domain.replace("0", "o").replace("1", "l").replace("3", "e")
    for brand, official_domain in config.WELL_KNOWN_BRANDS.items():
        if brand in normalized and domain != official_domain and not domain.endswith("." + official_domain):
            return brand
    return None


# --------------------------------------------------------------------------
# Attachment analysis
# --------------------------------------------------------------------------

def analyze_attachments(filenames: List[str]) -> Dict[str, object]:
    dangerous = []
    for fname in filenames:
        _, ext = os.path.splitext(fname.lower())
        if ext in config.DANGEROUS_EXTENSIONS:
            dangerous.append({"filename": fname, "extension": ext})
    return {
        "all_attachments": filenames,
        "dangerous_attachments": dangerous,
        "has_dangerous": len(dangerous) > 0,
    }


# --------------------------------------------------------------------------
# Keyword detection & highlighting
# --------------------------------------------------------------------------

def find_suspicious_keywords(text: str) -> List[str]:
    text_lower = text.lower()
    found = []
    for word in config.SUSPICIOUS_WORDS:
        if re.search(rf"\b{re.escape(word)}\b", text_lower):
            found.append(word)
    return found


def highlight_keywords_html(text: str, keywords: List[str], color: str = None) -> str:
    """Return HTML with suspicious keywords wrapped in a <mark> tag for display."""
    color = color or config.THEME["danger"]
    escaped = text
    for word in sorted(set(keywords), key=len, reverse=True):
        pattern = re.compile(rf"\b({re.escape(word)})\b", re.IGNORECASE)
        escaped = pattern.sub(
            rf'<mark style="background:{color}33;color:{color};border-radius:4px;padding:1px 4px;font-weight:600;">\1</mark>',
            escaped,
        )
    return escaped


# --------------------------------------------------------------------------
# Risk scoring engine
# --------------------------------------------------------------------------

def compute_risk_score(
    parsed: ParsedEmail,
    header_analysis: Dict[str, object],
    url_analyses: List[Dict[str, object]],
    attachment_analysis: Dict[str, object],
) -> RiskBreakdown:
    """
    Combine all signals into a single weighted risk score (0-100) and
    a human-readable severity level, with a list of explanatory reasons
    (used for explainable AI output).
    """
    text = f"{parsed.subject}\n{parsed.body}".lower()
    reasons: List[str] = []
    score = 0

    if any(re.search(rf"\b{re.escape(w)}\b", text) for w in config.URGENT_WORDS):
        score += config.RISK_WEIGHTS["urgent_words"]
        reasons.append("Contains urgency/pressure language typical of phishing")

    if any(re.search(rf"\b{re.escape(w)}\b", text) for w in config.PASSWORD_WORDS):
        score += config.RISK_WEIGHTS["password_request"]
        reasons.append("Requests password, OTP, or other credentials")

    if any(re.search(rf"\b{re.escape(w)}\b", text) for w in config.BANK_WORDS):
        score += config.RISK_WEIGHTS["bank_keywords"]
        reasons.append("References banking/financial account details")

    keywords_found = find_suspicious_keywords(text)
    if len(keywords_found) >= 5:
        score += config.RISK_WEIGHTS["many_suspicious_keywords"]
        reasons.append(f"High density of suspicious keywords ({len(keywords_found)} found)")

    if any(u["classification"] == "High Risk" for u in url_analyses):
        risky = next(u for u in url_analyses if u["classification"] == "High Risk")
        if "raw IP" in " ".join(risky["signals"]):
            score += config.RISK_WEIGHTS["ip_url"]
            reasons.append("Contains a link pointing to a raw IP address")
        if any("shortening" in s for s in risky["signals"]):
            score += config.RISK_WEIGHTS["shortened_url"]
            reasons.append("Contains a shortened/obfuscated URL")
    elif any(u["classification"] == "Medium" for u in url_analyses):
        score += config.RISK_WEIGHTS["suspicious_tld"]
        reasons.append("Contains a URL with medium-risk characteristics")

    if attachment_analysis.get("has_dangerous"):
        score += config.RISK_WEIGHTS["dangerous_attachment"]
        exts = ", ".join(a["extension"] for a in attachment_analysis["dangerous_attachments"])
        reasons.append(f"Contains potentially dangerous attachment type(s): {exts}")

    if header_analysis.get("is_likely_spoofed"):
        score += header_analysis.get("spoof_score", 0)
        reasons.append("Sender header shows signs of spoofing or brand impersonation")

    score = max(0, min(100, score))
    level = score_to_level(score)

    if not reasons:
        reasons.append("No strong phishing indicators detected in structured analysis")

    return RiskBreakdown(reasons=reasons, score=score, level=level)


def score_to_level(score: int) -> str:
    for low, high, level in config.RISK_LEVELS:
        if low <= score < high:
            return level
    return "Critical"


# --------------------------------------------------------------------------
# Scan history persistence (simple JSON-backed store)
# --------------------------------------------------------------------------

def load_history() -> List[Dict]:
    if not os.path.exists(config.HISTORY_PATH):
        return []
    try:
        with open(config.HISTORY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save_history_entry(entry: Dict) -> None:
    os.makedirs(config.REPORTS_DIR, exist_ok=True)
    history = load_history()
    history.insert(0, entry)
    history = history[:200]  # cap history size
    with open(config.HISTORY_PATH, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2, default=str)


def new_history_entry(
    parsed: ParsedEmail,
    prediction_label: str,
    probability: float,
    risk: RiskBreakdown,
) -> Dict:
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "subject": parsed.subject or "(no subject)",
        "sender": parsed.sender or "(unknown sender)",
        "prediction": prediction_label,
        "probability": round(probability * 100, 2),
        "risk_score": risk.score,
        "risk_level": risk.level,
    }
