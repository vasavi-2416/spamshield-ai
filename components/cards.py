import streamlit as st
from typing import Any, Optional

def render_stat_card(
    title: str,
    value: Any,
    subtitle: str = "",
    icon: str = "📊",
    icon_bg: str = "rgba(124, 58, 237, 0.2)",
    icon_color: str = "#C084FC",
    trend_text: str = "",
    trend_color: str = "#34D399"
):
    """
    Renders an enterprise dark cybersecurity metric card strictly matching VLAN NEXUS:
    - Top row: Uppercase tracking label on left, rounded icon chip on right
    - Middle: Bold prominent stat value (28-32px)
    - Bottom: Supporting trend / classification detail
    - Equal height, crisp border, dark surface background
    """
    trend_html = ""
    if trend_text:
        trend_html = f"""
        <div style="font-size: 11px; color: {trend_color}; font-weight: 600; display: inline-flex; align-items: center; gap: 4px;">
            <span>{trend_text}</span>
        </div>
        """
    elif subtitle:
        trend_html = f"""
        <div style="font-size: 11.5px; color: #64748B; font-weight: 500;">
            {subtitle}
        </div>
        """

    card_html = f"""
    <div class="vn-metric-card">
        <div class="vn-metric-header">
            <span class="vn-metric-title">{title}</span>
            <div class="vn-metric-icon" style="background: {icon_bg}; color: {icon_color};">
                {icon}
            </div>
        </div>
        <div class="vn-metric-value">{value}</div>
        <div class="vn-metric-footer">{trend_html}</div>
    </div>
    """
    st.html(card_html)


def render_threat_badge(threat_level: str) -> str:
    """Returns HTML for a standardized dark cybersecurity threat level badge matching VLAN NEXUS tags."""
    lvl = (threat_level or "LOW").upper()
    if lvl == "CRITICAL":
        bg, fg, border, dot = "rgba(239, 68, 68, 0.15)", "#F87171", "rgba(239, 68, 68, 0.35)", "#EF4444"
    elif lvl == "HIGH":
        bg, fg, border, dot = "rgba(249, 115, 22, 0.15)", "#FB923C", "rgba(249, 115, 22, 0.35)", "#F97316"
    elif lvl in ("MEDIUM", "SUSPICIOUS"):
        bg, fg, border, dot = "rgba(245, 158, 11, 0.15)", "#FBBF24", "rgba(245, 158, 11, 0.35)", "#F59E0B"
    else:
        bg, fg, border, dot = "rgba(16, 185, 129, 0.15)", "#34D399", "rgba(16, 185, 129, 0.35)", "#10B981"

    return f'<span style="display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:700; background:{bg}; color:{fg}; border:1px solid {border}; letter-spacing:0.04em;"><span style="width:6px; height:6px; border-radius:50%; background:{dot};"></span>{lvl}</span>'


def render_result_badge(prediction: str) -> str:
    """Returns HTML for a standardized prediction badge matching VLAN NEXUS status pills."""
    p_clean = (prediction or "SAFE").strip().upper()
    if "SPAM" in p_clean and "NOT" not in p_clean:
        return '<span style="display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:700; background:rgba(239, 68, 68, 0.15); color:#F87171; border:1px solid rgba(239, 68, 68, 0.35);"><span style="width:6px; height:6px; border-radius:50%; background:#EF4444;"></span>SPAM</span>'
    elif "PHISH" in p_clean:
        return '<span style="display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:700; background:rgba(124, 58, 237, 0.18); color:#C084FC; border:1px solid rgba(168, 85, 247, 0.4);"><span style="width:6px; height:6px; border-radius:50%; background:#A855F7;"></span>PHISHING</span>'
    elif "SUSP" in p_clean:
        return '<span style="display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:700; background:rgba(245, 158, 11, 0.15); color:#FBBF24; border:1px solid rgba(245, 158, 11, 0.35);"><span style="width:6px; height:6px; border-radius:50%; background:#F59E0B;"></span>SUSPICIOUS</span>'
    else:
        return '<span style="display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:700; background:rgba(16, 185, 129, 0.15); color:#34D399; border:1px solid rgba(16, 185, 129, 0.35);"><span style="width:6px; height:6px; border-radius:50%; background:#10B981;"></span>SAFE</span>'
