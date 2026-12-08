"""
app.py
------
Main Streamlit entrypoint for AI Phishing Email Detector Pro.

Wires together the sidebar navigation and the Analyzer / Dashboard /
Scan History / About pages, loads the custom dark theme, and handles
model-loading errors gracefully.

Run:
    streamlit run app.py
"""

from __future__ import annotations

import json
import os
import time

import pandas as pd
import streamlit as st

import config
import utils
from predict import PhishingDetector
from components.sidebar import render_sidebar
from components.analyzer import render_analyzer
from components.dashboard import render_dashboard


st.set_page_config(
    page_title=config.APP_NAME,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def load_css() -> None:
    """Inject the custom dark cybersecurity theme."""
    try:
        with open(config.STYLES_CSS_PATH, "r", encoding="utf-8") as f:
            st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)
    except FileNotFoundError:
        st.warning("Custom theme file not found (css/styles.css). Using default Streamlit styling.")


@st.cache_resource(show_spinner=False)
def load_detector() -> PhishingDetector | None:
    """Load the trained model once per server process."""
    try:
        return PhishingDetector()
    except FileNotFoundError:
        return None
    except Exception as exc:
        st.session_state["_model_load_error"] = str(exc)
        return None


def load_metrics() -> dict | None:
    if not os.path.exists(config.METRICS_PATH):
        return None
    try:
        with open(config.METRICS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def render_boot_screen() -> None:
    """A brief animated loading screen shown once per session."""
    if st.session_state.get("_booted"):
        return
    placeholder = st.empty()
    frames = ["🛡️ Initializing secure environment", "🔍 Loading ML model", "📡 Warming up threat intelligence"]
    for frame in frames:
        placeholder.markdown(
            f"""
            <div style="display:flex;align-items:center;justify-content:center;height:40vh;flex-direction:column;">
                <div style="font-size:2.5rem;">{frame.split(' ')[0]}</div>
                <div style="color:{config.THEME['muted']};margin-top:10px;font-family:'JetBrains Mono',monospace;">
                    {frame[frame.index(' ')+1:]}...
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        time.sleep(0.28)
    placeholder.empty()
    st.session_state["_booted"] = True


def render_about() -> None:
    st.markdown('<div class="brand-title">ℹ️ About</div>', unsafe_allow_html=True)
    st.markdown('<div class="brand-tagline">How this tool works, and its limitations.</div>', unsafe_allow_html=True)

    st.markdown(
        f"""
        <div class="glass-card">
        <p><b>{config.APP_NAME}</b> combines a TF-IDF + Logistic Regression machine learning
        classifier with rule-based security heuristics (URL analysis, header/spoofing checks,
        attachment inspection, and keyword detection) to flag likely phishing emails and explain
        <i>why</i> a verdict was reached.</p>

        <p><b>Pipeline:</b> Email parsing → text cleaning → TF-IDF vectorization → Logistic
        Regression prediction → rule-based risk scoring → explainability (top model-weighted
        terms + human-readable reasons) → PDF report generation.</p>

        <p><b>Limitations:</b> the bundled model is trained on a small synthetic dataset for
        demonstration purposes. For production use, retrain <code>train.py</code> on a larger,
        real-world labeled corpus (e.g. a merged Enron + phishing corpus) and validate
        performance on held-out, out-of-distribution data before relying on it operationally.
        This tool is a decision-support aid, not a replacement for enterprise email security
        gateways or human judgement.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### 🧩 Tech Stack")
    st.markdown(
        """
        - **ML:** scikit-learn (Logistic Regression, TF-IDF), Joblib
        - **NLP:** Regex-based cleaning & tokenization
        - **Security analysis:** custom URL, header/SPF/DKIM, and attachment analyzers, `tldextract`
        - **Visualization:** Plotly
        - **PDF Reports:** ReportLab
        - **Frontend:** Streamlit with a fully custom dark glassmorphism theme
        """
    )


def render_history_page() -> None:
    st.markdown('<div class="brand-title">🕓 Scan History</div>', unsafe_allow_html=True)
    st.markdown('<div class="brand-tagline">All past scans in this session/environment.</div>', unsafe_allow_html=True)

    history = utils.load_history()
    if not history:
        st.info("No scans yet. Head to the Analyzer tab to run your first scan.")
        return

    df = pd.DataFrame(history)
    df = df.rename(columns={
        "timestamp": "Timestamp", "subject": "Subject", "sender": "Sender",
        "prediction": "Prediction", "probability": "Probability (%)",
        "risk_score": "Risk Score", "risk_level": "Risk Level",
    })

    search = st.text_input("🔎 Search by subject or sender")
    if search:
        mask = df["Subject"].str.contains(search, case=False, na=False) | \
               df["Sender"].str.contains(search, case=False, na=False)
        df = df[mask]

    st.dataframe(df, width='stretch', hide_index=True)

    c1, c2 = st.columns(2)
    with c1:
        st.download_button(
            "⬇️ Export CSV", data=df.to_csv(index=False).encode("utf-8"),
            file_name="scan_history.csv", mime="text/csv", width='stretch',
        )
    with c2:
        st.download_button(
            "⬇️ Export JSON", data=json.dumps(history, indent=2).encode("utf-8"),
            file_name="scan_history.json", mime="application/json", width='stretch',
        )


def main() -> None:
    load_css()
    render_boot_screen()

    detector = load_detector()
    metrics = load_metrics()

    page = render_sidebar(model_ready=detector is not None and detector.is_ready(), metrics=metrics)

    if page == "🔍 Analyzer":
        if detector is None:
            st.error(
                "⚠️ Model artifacts not found or failed to load. Run `python train.py` first "
                "to generate `models/model.pkl` and `models/vectorizer.pkl`."
            )
            err = st.session_state.get("_model_load_error")
            if err:
                st.code(err)
            return
        render_analyzer(detector)
    elif page == "📊 Dashboard":
        render_dashboard()
    elif page == "🕓 Scan History":
        render_history_page()
    elif page == "ℹ️ About":
        render_about()

    st.markdown(
        f'<div class="app-footer">{config.APP_NAME} v{config.APP_VERSION} · '
        f'Built for security research & education</div>',
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
