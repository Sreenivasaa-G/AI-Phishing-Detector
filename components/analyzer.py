"""
components/analyzer.py
------------------------
Renders the main "Analyzer" page: email input (upload / paste), triggers
analysis, and displays the full results — prediction, confidence, risk
meter, keyword highlighting, header/URL/attachment analysis, explainable
AI reasons, recommendations, and the PDF download button.
"""

from __future__ import annotations

import os
from typing import Optional

import streamlit as st

import config
import utils
from predict import PhishingDetector, AnalysisResult, analyze_email, generate_recommendations
from components import charts
from components.pdf_generator import build_pdf_report

LEVEL_BADGE_CLASS = {
    "Low": "badge-low", "Medium": "badge-medium", "High": "badge-high", "Critical": "badge-critical",
}


def _badge(text: str, css_class: str) -> str:
    return f'<span class="badge {css_class}">{text}</span>'


def render_analyzer(detector: PhishingDetector) -> None:
    st.markdown('<div class="brand-title">🔍 Email Analyzer</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="brand-tagline">Upload, paste, or drag in an email to run a full threat analysis.</div>',
        unsafe_allow_html=True,
    )

    tab_paste, tab_upload = st.tabs(["✍️ Paste Email", "📎 Upload File (.eml / .txt)"])

    raw_text: Optional[str] = None
    raw_bytes: Optional[bytes] = None

    with tab_paste:
        raw_text = st.text_area(
            "Paste the full email (headers + body work best for header/spoofing analysis)",
            height=240,
            placeholder="From: security@paypa1-support.com\nSubject: URGENT: Verify Your Account\n\nDear Customer, your account will be suspended...",
        )
        analyze_paste = st.button("🚀 Analyze Pasted Email", width='stretch', key="analyze_paste")

    with tab_upload:
        uploaded = st.file_uploader("Upload a .eml or .txt file", type=["eml", "txt"])
        analyze_upload = st.button("🚀 Analyze Uploaded File", width='stretch', key="analyze_upload")

    triggered = False
    if analyze_paste and raw_text and raw_text.strip():
        triggered = True
    elif analyze_upload and uploaded is not None:
        file_bytes = uploaded.read()
        if uploaded.name.lower().endswith(".eml"):
            raw_bytes = file_bytes
        else:
            raw_text = file_bytes.decode("utf-8", errors="ignore")
        triggered = True
    elif (analyze_paste and not (raw_text and raw_text.strip())):
        st.warning("Please paste an email before analyzing.")
    elif (analyze_upload and uploaded is None):
        st.warning("Please upload a file before analyzing.")

    if not triggered:
        _render_placeholder()
        return

    if not detector.is_ready():
        st.error(
            "The model is not loaded. Run `python train.py` to train and generate "
            "`models/model.pkl` and `models/vectorizer.pkl`, then restart the app."
        )
        return

    with st.spinner("Analyzing email — running ML inference, header, URL, and attachment checks..."):
        try:
            result = analyze_email(detector, raw_text=raw_text, raw_bytes=raw_bytes)
        except Exception as exc:
            st.error(f"Failed to analyze this email: {exc}")
            return

    recommendations = generate_recommendations(result)

    # Save to history
    entry = utils.new_history_entry(result.parsed, result.prediction_label, result.probability, result.risk)
    utils.save_history_entry(entry)

    _render_results(result, recommendations)


def _render_placeholder() -> None:
    st.markdown(
        f"""
        <div class="glass-card" style="text-align:center;padding:3rem 1.5rem;">
            <div style="font-size:2.4rem;">📭</div>
            <div style="color:{config.THEME['muted']};margin-top:0.5rem;">
                No email analyzed yet. Paste an email or upload a file above to get started.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_results(result: AnalysisResult, recommendations: list) -> None:
    st.markdown('<hr class="section-divider">', unsafe_allow_html=True)

    # ---- Verdict header ----
    pred_class = "badge-phishing" if result.prediction_label == "Phishing" else "badge-legit"
    level_class = LEVEL_BADGE_CLASS.get(result.risk.level, "badge-low")

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        icon = "🚨" if result.prediction_label == "Phishing" else "✅"
        st.markdown(
            f"""
            <div class="glass-card">
                <div style="font-size:0.85rem;color:{config.THEME['muted']};margin-bottom:6px;">VERDICT</div>
                <div style="font-size:1.6rem;font-weight:800;">{icon} {result.prediction_label}</div>
                <div style="margin-top:10px;">
                    {_badge(result.risk.level + ' Risk', level_class)}
                    {_badge(f'{result.probability*100:.1f}% Phishing Probability', pred_class)}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Confidence</div>
                <div class="metric-value" style="color:{config.THEME['accent']};">{result.confidence*100:.1f}%</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Risk Score</div>
                <div class="metric-value" style="color:{config.THEME['danger'] if result.risk.score >= 50 else config.THEME['success']};">{result.risk.score}/100</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # ---- Risk gauge + confidence bar ----
    g1, g2 = st.columns([1, 1])
    with g1:
        st.markdown("**Threat Meter**")
        st.plotly_chart(charts.risk_gauge(result.risk.score, result.risk.level), width='stretch',
                         config={"displayModeBar": False})
    with g2:
        st.markdown("**Model Confidence Breakdown**")
        st.plotly_chart(charts.confidence_bar(result.prediction_label, result.probability), width='stretch',
                         config={"displayModeBar": False})
        st.markdown("**Suspicious Keyword Frequency**")
        st.plotly_chart(charts.keyword_frequency_chart(result.suspicious_keywords), width='stretch',
                         config={"displayModeBar": False})

    # ---- Explainable AI ----
    st.markdown("### 🧠 Explainable AI — Why This Verdict")
    with st.container():
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        for reason in result.risk.reasons:
            st.markdown(f"- {reason}")
        if result.top_indicator_words:
            st.markdown(
                f"**Top model-weighted indicator terms:** `{'`, `'.join(result.top_indicator_words)}`"
            )
        st.markdown("</div>", unsafe_allow_html=True)

    # ---- Highlighted body ----
    with st.expander("📄 Email Body with Suspicious Terms Highlighted", expanded=True):
        st.markdown(
            f'<div class="glass-card" style="line-height:1.7;white-space:pre-wrap;">{result.highlighted_body_html}</div>',
            unsafe_allow_html=True,
        )

    # ---- Header analysis ----
    with st.expander("📬 Sender & Header Analysis", expanded=False):
        h = result.header_analysis
        c1, c2 = st.columns(2)
        c1.markdown(f"**From:** `{h.get('sender_email') or result.parsed.sender or 'N/A'}`")
        c1.markdown(f"**Reply-To:** `{h.get('reply_to_email') or 'N/A'}`")
        c1.markdown(f"**Return-Path:** `{h.get('return_path_email') or 'N/A'}`")
        c2.markdown(f"**SPF:** `{h.get('spf')}`")
        c2.markdown(f"**DKIM:** `{h.get('dkim')}`")
        c2.markdown(f"**Message-ID:** `{h.get('message_id') or 'N/A'}`")
        st.markdown("**Findings:**")
        for f in h.get("findings", []):
            st.markdown(f"- {f}")

    # ---- URL analysis ----
    with st.expander(f"🔗 URL Analysis ({len(result.url_analyses)} found)", expanded=False):
        if result.url_analyses:
            for u in result.url_analyses:
                risk_class = {"Safe": "badge-low", "Medium": "badge-medium", "High Risk": "badge-high"}.get(
                    u["classification"], "badge-low"
                )
                st.markdown(
                    f"""
                    <div class="glass-card" style="margin-bottom:8px;padding:0.9rem 1.1rem;">
                        <div style="display:flex;justify-content:space-between;align-items:center;">
                            <code style="color:{config.THEME['text']};font-size:0.85rem;">{u['url']}</code>
                            {_badge(u['classification'], risk_class)}
                        </div>
                        <div style="color:{config.THEME['muted']};font-size:0.82rem;margin-top:6px;">
                            {'; '.join(u['signals']) if u['signals'] else 'No suspicious signals detected'}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.markdown("No URLs found in this email.")

    # ---- Attachment analysis ----
    with st.expander(f"📎 Attachment Analysis ({len(result.attachment_analysis.get('all_attachments', []))} found)", expanded=False):
        attachments = result.attachment_analysis.get("all_attachments", [])
        dangerous = {a["filename"] for a in result.attachment_analysis.get("dangerous_attachments", [])}
        if attachments:
            for fname in attachments:
                is_bad = fname in dangerous
                badge = _badge("DANGEROUS", "badge-high") if is_bad else _badge("OK", "badge-low")
                st.markdown(f"{badge} &nbsp; `{fname}`", unsafe_allow_html=True)
        else:
            st.markdown("No attachments found in this email.")

    # ---- Recommendations ----
    st.markdown("### 💡 Recommendations")
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    for rec in recommendations:
        st.markdown(f"- {rec}")
    st.markdown("</div>", unsafe_allow_html=True)

    # ---- PDF report download ----
    st.markdown("<br>", unsafe_allow_html=True)
    try:
        logo_path = os.path.join(config.ASSETS_DIR, "logo.png")
        pdf_bytes = build_pdf_report(result, recommendations, logo_path=logo_path)
        st.download_button(
            "📥 Download Full PDF Report",
            data=pdf_bytes,
            file_name=f"phishing_report_{result.parsed.subject[:30] or 'email'}.pdf".replace(" ", "_"),
            mime="application/pdf",
            width='stretch',
        )
    except Exception as exc:
        st.warning(f"Could not generate PDF report: {exc}")
