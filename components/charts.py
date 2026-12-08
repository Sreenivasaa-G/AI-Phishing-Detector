"""
components/charts.py
---------------------
Plotly chart builders used throughout the dashboard:

- Risk gauge (0-100)
- Threat classification pie chart (from scan history)
- Keyword frequency bar chart
- Threat timeline (scans over time)
- Prediction confidence bar
- ROC curve / confusion matrix (model evaluation, used in the dashboard tab)
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List

import pandas as pd
import plotly.graph_objects as go

import config

THEME = config.THEME


def _base_layout(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=THEME["text"], family="Inter, sans-serif"),
        margin=dict(l=20, r=20, t=40, b=20),
        height=height,
    )
    return fig


def risk_gauge(score: int, level: str) -> go.Figure:
    color_map = {
        "Low": THEME["success"],
        "Medium": THEME["warning"],
        "High": THEME["danger"],
        "Critical": "#B0003A",
    }
    bar_color = color_map.get(level, THEME["accent"])

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 34, "color": THEME["text"]}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": THEME["muted"], "tickwidth": 1},
                "bar": {"color": bar_color, "thickness": 0.35},
                "bgcolor": THEME["card_alt"],
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 25], "color": "rgba(74,222,128,0.18)"},
                    {"range": [25, 50], "color": "rgba(255,200,87,0.18)"},
                    {"range": [50, 75], "color": "rgba(255,77,109,0.18)"},
                    {"range": [75, 100], "color": "rgba(176,0,58,0.25)"},
                ],
                "threshold": {
                    "line": {"color": THEME["accent"], "width": 3},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        )
    )
    return _base_layout(fig, height=260)


def confidence_bar(label: str, probability: float) -> go.Figure:
    phishing_pct = probability * 100
    legit_pct = 100 - phishing_pct

    fig = go.Figure()
    fig.add_trace(go.Bar(
        y=["Prediction"], x=[legit_pct], name="Legitimate", orientation="h",
        marker=dict(color=THEME["success"]), hovertemplate="Legitimate: %{x:.1f}%<extra></extra>",
    ))
    fig.add_trace(go.Bar(
        y=["Prediction"], x=[phishing_pct], name="Phishing", orientation="h",
        marker=dict(color=THEME["danger"]), hovertemplate="Phishing: %{x:.1f}%<extra></extra>",
    ))
    fig.update_layout(barmode="stack", showlegend=True, xaxis=dict(range=[0, 100], showgrid=False, ticksuffix="%"),
                       yaxis=dict(showticklabels=False), legend=dict(orientation="h", y=-0.3))
    return _base_layout(fig, height=140)


def keyword_frequency_chart(keywords: List[str]) -> go.Figure:
    if not keywords:
        fig = go.Figure()
        fig.add_annotation(text="No suspicious keywords detected", showarrow=False,
                            font=dict(color=THEME["muted"], size=14))
        return _base_layout(fig, height=260)

    counts = Counter(keywords)
    items = counts.most_common()
    words = [w for w, _ in items]
    freqs = [c for _, c in items]

    fig = go.Figure(go.Bar(
        x=freqs, y=words, orientation="h",
        marker=dict(color=THEME["accent"]),
    ))
    fig.update_layout(
        yaxis=dict(autorange="reversed", showgrid=False),
        xaxis=dict(showgrid=True, gridcolor="rgba(255,255,255,0.06)"),
    )
    return _base_layout(fig, height=max(200, 30 * len(words)))


def threat_pie_chart(history: List[Dict]) -> go.Figure:
    if not history:
        fig = go.Figure()
        fig.add_annotation(text="No scans yet", showarrow=False, font=dict(color=THEME["muted"], size=14))
        return _base_layout(fig, height=280)

    level_counts = Counter(h.get("risk_level", "Low") for h in history)
    colors = {"Low": THEME["success"], "Medium": THEME["warning"],
              "High": THEME["danger"], "Critical": "#B0003A"}
    labels = list(level_counts.keys())
    values = list(level_counts.values())

    fig = go.Figure(go.Pie(
        labels=labels, values=values, hole=0.55,
        marker=dict(colors=[colors.get(l, THEME["accent"]) for l in labels]),
        textfont=dict(color=THEME["text"]),
    ))
    return _base_layout(fig, height=280)


def threat_timeline_chart(history: List[Dict]) -> go.Figure:
    if not history:
        fig = go.Figure()
        fig.add_annotation(text="No scans yet", showarrow=False, font=dict(color=THEME["muted"], size=14))
        return _base_layout(fig, height=280)

    df = pd.DataFrame(history)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp")

    fig = go.Figure(go.Scatter(
        x=df["timestamp"], y=df["risk_score"], mode="lines+markers",
        line=dict(color=THEME["accent"], width=2),
        marker=dict(size=7, color=df["risk_score"], colorscale=[[0, THEME["success"]], [1, THEME["danger"]]]),
    ))
    fig.update_layout(
        xaxis=dict(showgrid=False), yaxis=dict(range=[0, 100], showgrid=True, gridcolor="rgba(255,255,255,0.06)",
                                                 title="Risk Score"),
    )
    return _base_layout(fig, height=280)


def roc_curve_chart(fpr: List[float], tpr: List[float], auc: float) -> go.Figure:
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=fpr, y=tpr, mode="lines", name=f"ROC (AUC = {auc:.3f})",
                              line=dict(color=THEME["accent"], width=3)))
    fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", name="Random",
                              line=dict(color=THEME["muted"], width=1, dash="dash")))
    fig.update_layout(xaxis_title="False Positive Rate", yaxis_title="True Positive Rate",
                       legend=dict(orientation="h", y=-0.25))
    return _base_layout(fig, height=320)


def confusion_matrix_chart(cm: List[List[int]]) -> go.Figure:
    labels = ["Legitimate", "Phishing"]
    fig = go.Figure(data=go.Heatmap(
        z=cm, x=labels, y=labels, colorscale=[[0, THEME["card_alt"]], [1, THEME["accent"]]],
        showscale=False, text=cm, texttemplate="%{text}", textfont=dict(size=18, color=THEME["text"]),
    ))
    fig.update_layout(xaxis_title="Predicted", yaxis_title="Actual", yaxis=dict(autorange="reversed"))
    return _base_layout(fig, height=320)
