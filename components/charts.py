import plotly.graph_objects as go
import plotly.express as px
from typing import List, Dict, Any

def render_classification_donut(
    safe_cnt: int,
    spam_cnt: int
) -> go.Figure:
    """
    Creates a clean, modern SaaS donut chart for binary ML email classifications (Safe vs Spam).
    """
    total = safe_cnt + spam_cnt

    if total == 0:
        labels = ["No scans yet"]
        values = [1]
        colors = ["#E2E8F0"]
        center_text = "<span style='font-size:12px; color:#94A3B8;'>0 Scans</span>"
    else:
        labels = ["Safe", "Spam"]
        values = [safe_cnt, spam_cnt]
        colors = ["#10B981", "#EF4444"]
        center_text = f"<b>{total}</b><br><span style='font-size:11px; color:#64748B;'>Total Scans</span>"

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.68,
        marker=dict(colors=colors, line=dict(color="#FFFFFF", width=2)),
        textinfo="percent" if total > 0 else "none",
        hoverinfo="label+value+percent" if total > 0 else "none",
        textfont=dict(size=12, family="Inter"),
        showlegend=True
    )])

    fig.update_layout(
        annotations=[dict(
            text=center_text,
            x=0.5, y=0.5,
            font_size=20,
            font_family="Inter",
            font_color="#F8FAFC",
            showarrow=False
        )],
        margin=dict(t=10, b=10, l=10, r=10),
        height=240,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.2,
            xanchor="center",
            x=0.5,
            font=dict(size=12, color="#CBD5E1")
        )
    )
    return fig

def render_threat_distribution_chart(low_cnt: int, med_cnt: int, high_cnt: int, crit_cnt: int) -> go.Figure:
    """
    Creates a distribution chart for Threat Intelligence levels (Low, Medium, High, Critical).
    """
    labels = ["Low Risk", "Medium", "High Risk", "Critical"]
    values = [low_cnt, med_cnt, high_cnt, crit_cnt]
    colors = ["#10B981", "#F59E0B", "#EA580C", "#DC2626"]
    total = sum(values)

    if total == 0:
        labels = ["No threats analyzed yet"]
        values = [1]
        colors = ["rgba(255,255,255,0.1)"]

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.68,
        marker=dict(colors=colors, line=dict(color="#0D0A1A", width=2)),
        textinfo="percent" if total > 0 else "none",
        hoverinfo="label+value+percent" if total > 0 else "none",
        textfont=dict(size=12, family="Inter", color="#FFFFFF"),
        showlegend=True
    )])

    center_text = f"<b>{total}</b><br><span style='font-size:11px; color:#94A3B8;'>Threats</span>" if total > 0 else "<span style='font-size:12px; color:#94A3B8;'>0 Analyzed</span>"

    fig.update_layout(
        annotations=[dict(
            text=center_text,
            x=0.5, y=0.5,
            font_size=20,
            font_family="Inter",
            font_color="#F8FAFC",
            showarrow=False
        )],
        margin=dict(t=10, b=10, l=10, r=10),
        height=240,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.2,
            xanchor="center",
            x=0.5,
            font=dict(size=12, color="#CBD5E1")
        )
    )
    return fig

def render_trend_line_chart(trend_data: List[Dict[str, Any]]) -> go.Figure:
    """
    Renders time-series trends of analyzed emails (Total, Safe, Spam).
    """
    if not trend_data:
        # Empty placeholder figure
        fig = go.Figure()
        fig.update_layout(
            height=260,
            annotations=[dict(text="No trend data recorded yet", x=0.5, y=0.5, showarrow=False, font=dict(color="#94A3B8", size=13))],
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            xaxis=dict(showgrid=False, showticklabels=False),
            yaxis=dict(showgrid=False, showticklabels=False)
        )
        return fig

    dates = [row["scan_date"] for row in trend_data]
    totals = [row["total_scans"] for row in trend_data]
    spams = [row.get("spam_scans", 0) for row in trend_data]
    safes = [row.get("safe_scans", 0) for row in trend_data]

    fig = go.Figure()

    fig.add_trace(go.Scatter(
        x=dates, y=totals,
        mode="lines+markers",
        name="Total",
        line=dict(color="#A855F7", width=2.5),
        marker=dict(size=6)
    ))
    fig.add_trace(go.Scatter(
        x=dates, y=spams,
        mode="lines+markers",
        name="Spam",
        line=dict(color="#EF4444", width=2, dash="dot"),
        marker=dict(size=5)
    ))
    fig.add_trace(go.Scatter(
        x=dates, y=safes,
        mode="lines+markers",
        name="Safe",
        line=dict(color="#10B981", width=2),
        marker=dict(size=5)
    ))

    fig.update_layout(
        margin=dict(t=20, b=20, l=30, r=20),
        height=260,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        hovermode="x unified",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, font=dict(size=11, color="#CBD5E1")),
        xaxis=dict(showgrid=True, gridcolor="rgba(168, 85, 247, 0.12)", tickfont=dict(size=11, color="#94A3B8")),
        yaxis=dict(showgrid=True, gridcolor="rgba(168, 85, 247, 0.12)", tickfont=dict(size=11, color="#94A3B8"), rangemode="tozero")
    )
    return fig

def render_threat_bars(category_counts: Dict[str, int]) -> go.Figure:
    """
    Renders a clean horizontal bar chart for detected threat categories.
    """
    labels = list(category_counts.keys())
    values = list(category_counts.values())

    fig = go.Figure(go.Bar(
        x=values,
        y=labels,
        orientation="h",
        marker=dict(
            color=["#A855F7", "#F59E0B", "#EA580C", "#38BDF8", "#EF4444"][:len(labels)],
            line=dict(width=0)
        ),
        text=values,
        textposition="auto",
        textfont=dict(color="#FFFFFF")
    ))

    fig.update_layout(
        margin=dict(t=10, b=10, l=10, r=20),
        height=240,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=True, gridcolor="rgba(168, 85, 247, 0.12)", tickfont=dict(size=11, color="#94A3B8")),
        yaxis=dict(autorange="reversed", tickfont=dict(size=11, color="#CBD5E1"))
    )
    return fig

def render_confusion_matrix_chart(cm: List[List[int]], model_name: str) -> go.Figure:
    """
    Visualizes the genuine confusion matrix for a trained model.
    """
    z = cm
    x = ["Predicted Safe", "Predicted Spam"]
    y = ["Actual Safe", "Actual Spam"]

    annotations = []
    for i, row in enumerate(z):
        for j, val in enumerate(row):
            annotations.append(dict(
                x=x[j], y=y[i],
                text=str(val),
                font=dict(color="#FFFFFF", size=18, family="Inter"),
                showarrow=False
            ))

    fig = go.Figure(data=go.Heatmap(
        z=z, x=x, y=y,
        colorscale=[[0, "#16122E"], [1, "#7C3AED"]],
        showscale=False
    ))

    fig.update_layout(
        annotations=annotations,
        margin=dict(t=20, b=20, l=20, r=20),
        height=220,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(tickfont=dict(size=12, color="#CBD5E1")),
        yaxis=dict(tickfont=dict(size=12, color="#CBD5E1"), autorange="reversed")
    )
    return fig
