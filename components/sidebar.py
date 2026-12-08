"""
components/sidebar.py
----------------------
Renders the application sidebar: branding, navigation, live model status,
and quick aggregate stats pulled from scan history.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional

import streamlit as st

import config
import utils


def render_sidebar(model_ready: bool, metrics: Optional[Dict] = None) -> str:
    """Render the sidebar and return the selected navigation page name."""
    with st.sidebar:
        logo_path = os.path.join(config.ASSETS_DIR, "logo.png")
        if os.path.exists(logo_path):
            st.image(logo_path, width=64)
        st.markdown(
            f"""
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:0.2rem;">
                <div style="font-size:1.8rem;">🛡️</div>
                <div>
                    <div style="font-weight:800;font-size:1.15rem;color:{config.THEME['text']};line-height:1.1;">
                        {config.APP_NAME}
                    </div>
                    <div style="font-size:0.72rem;color:{config.THEME['muted']};">v{config.APP_VERSION}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown('<hr class="section-divider">', unsafe_allow_html=True)

        page = st.radio(
            "Navigate",
            ["🔍 Analyzer", "📊 Dashboard", "🕓 Scan History", "ℹ️ About"],
            label_visibility="collapsed",
        )

        st.markdown('<hr class="section-divider">', unsafe_allow_html=True)

        status_color = config.THEME["success"] if model_ready else config.THEME["danger"]
        status_text = "Model Online" if model_ready else "Model Not Loaded"
        st.markdown(
            f"""
            <div style="display:flex;align-items:center;gap:8px;font-size:0.85rem;">
                <span style="width:9px;height:9px;border-radius:50%;background:{status_color};
                display:inline-block;box-shadow:0 0 8px {status_color};"></span>
                <span style="color:{config.THEME['muted']};">{status_text}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if metrics:
            st.markdown("<br>", unsafe_allow_html=True)
            st.caption("Model Performance")
            c1, c2 = st.columns(2)
            c1.metric("Accuracy", f"{metrics.get('accuracy', 0) * 100:.1f}%")
            c2.metric("F1 Score", f"{metrics.get('f1_score', 0) * 100:.1f}%")

        history = utils.load_history()
        if history:
            st.markdown("<br>", unsafe_allow_html=True)
            st.caption("Quick Stats")
            total = len(history)
            phishing_count = sum(1 for h in history if h.get("prediction") == "Phishing")
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">Total Scans</div>
                    <div class="metric-value" style="color:{config.THEME['accent']};">{total}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown(
                f"""
                <div class="metric-card" style="margin-top:8px;">
                    <div class="metric-label">Flagged Phishing</div>
                    <div class="metric-value" style="color:{config.THEME['danger']};">{phishing_count}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown('<hr class="section-divider">', unsafe_allow_html=True)
        st.caption("Built for security research & education. Not a substitute for enterprise email security.")

    return page
