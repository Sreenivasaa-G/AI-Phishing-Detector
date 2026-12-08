"""
components/dashboard.py
-------------------------
Renders the "Dashboard" page: model performance (accuracy, precision,
recall, F1, ROC curve, confusion matrix) and an aggregate threat overview
built from scan history (pie chart, timeline).
"""

from __future__ import annotations

import json
import os
from typing import Dict, Optional

import streamlit as st

import config
import utils
from components import charts


def _load_metrics() -> Optional[Dict]:
    if not os.path.exists(config.METRICS_PATH):
        return None
    try:
        with open(config.METRICS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def render_dashboard() -> None:
    st.markdown('<div class="brand-title">📊 Dashboard</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="brand-tagline">Model performance and aggregate threat intelligence.</div>',
        unsafe_allow_html=True,
    )

    metrics = _load_metrics()

    if metrics is None:
        st.warning(
            "No model metrics found. Run `python train.py` to train the model and generate "
            "evaluation metrics."
        )
    else:
        st.markdown("### 🧪 Model Performance")
        c1, c2, c3, c4, c5 = st.columns(5)
        for col, label, key, color in [
            (c1, "Accuracy", "accuracy", config.THEME["success"]),
            (c2, "Precision", "precision", config.THEME["accent"]),
            (c3, "Recall", "recall", config.THEME["accent"]),
            (c4, "F1 Score", "f1_score", config.THEME["warning"]),
            (c5, "AUC", "auc", config.THEME["danger"]),
        ]:
            value = metrics.get(key, 0) * 100
            col.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value" style="color:{color};">{value:.1f}%</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("<br>", unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**ROC Curve**")
            roc = metrics.get("roc_curve", {})
            if roc.get("fpr") and roc.get("tpr"):
                st.plotly_chart(
                    charts.roc_curve_chart(roc["fpr"], roc["tpr"], metrics.get("auc", 0)),
                    width='stretch', config={"displayModeBar": False},
                )
        with c2:
            st.markdown("**Confusion Matrix**")
            cm = metrics.get("confusion_matrix")
            if cm:
                st.plotly_chart(charts.confusion_matrix_chart(cm), width='stretch',
                                 config={"displayModeBar": False})

        st.caption(
            f"Trained on {metrics.get('n_train', '?')} samples · Evaluated on {metrics.get('n_test', '?')} samples "
            f"· {metrics.get('n_features', '?')} TF-IDF features"
        )

    st.markdown('<hr class="section-divider">', unsafe_allow_html=True)

    st.markdown("### 🌐 Threat Overview")
    history = utils.load_history()
    if not history:
        st.info("No scans yet. Analyze an email in the Analyzer tab to populate this dashboard.")
        return

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Risk Level Distribution**")
        st.plotly_chart(charts.threat_pie_chart(history), width='stretch', config={"displayModeBar": False})
    with c2:
        st.markdown("**Risk Score Timeline**")
        st.plotly_chart(charts.threat_timeline_chart(history), width='stretch', config={"displayModeBar": False})

    total = len(history)
    phishing = sum(1 for h in history if h.get("prediction") == "Phishing")
    critical = sum(1 for h in history if h.get("risk_level") == "Critical")
    avg_score = sum(h.get("risk_score", 0) for h in history) / total if total else 0

    c1, c2, c3, c4 = st.columns(4)
    for col, label, value, color in [
        (c1, "Total Scans", str(total), config.THEME["accent"]),
        (c2, "Flagged Phishing", str(phishing), config.THEME["danger"]),
        (c3, "Critical Alerts", str(critical), "#B0003A"),
        (c4, "Avg Risk Score", f"{avg_score:.0f}/100", config.THEME["warning"]),
    ]:
        col.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">{label}</div>
                <div class="metric-value" style="color:{color};">{value}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
