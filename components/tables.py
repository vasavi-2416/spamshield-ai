import streamlit as st
import html
import pandas as pd
from typing import List, Dict, Any


def render_email_table(
    records: List[Dict[str, Any]],
    empty_message: str = "No email records found.",
    show_actions: bool = False
):
    """
    Renders the email records audit table using st.dataframe() for guaranteed
    rendering (no HTML sanitization issues) plus color-coded badge columns.
    Falls back gracefully on empty data.
    """
    if not records:
        st.info(f"📬 {empty_message} — Analyze a message or scan your inbox to generate security records.")
        return

    # Build a clean DataFrame from records
    rows = []
    for r in records:
        sender_raw = r.get("sender") or ""
        if not sender_raw.strip() or sender_raw.strip() == "Error parsing message":
            sender_disp = "Unknown / Unspecified"
        else:
            sender_disp = sender_raw[:60]

        subj_raw = r.get("subject") or (r.get("message", "")[:40] + "…" if r.get("message") else "(No Subject)")
        if "Error parsing message" in subj_raw:
            subj_disp = "(Parsing unavailable)"
        else:
            subj_disp = subj_raw[:70]

        pred_val = str(r.get("ml_prediction") or r.get("prediction", "SAFE")).strip().upper()
        # Normalise to SPAM or SAFE
        if "SPAM" in pred_val and "NOT" not in pred_val:
            result_disp = "SPAM"
        else:
            result_disp = "SAFE"

        conf_val = f"{float(r.get('ml_confidence') or r.get('confidence', 0)):.1f}%"
        risk_num = float(r.get("risk_score", 0))
        risk_val = f"{risk_num:.0f}/100"
        threat_val = (r.get("threat_level") or "LOW").upper()
        time_val = str(r.get("received_at") or r.get("timestamp") or r.get("date", ""))[:16]

        rows.append({
            "Date": time_val,
            "Sender": sender_disp,
            "Subject": subj_disp,
            "Result": result_disp,
            "Confidence": conf_val,
            "Risk Score": risk_val,
            "Threat Level": threat_val,
        })

    df = pd.DataFrame(rows)

    # Style the dataframe
    def style_result(val):
        if val == "SPAM":
            return "color: #F87171; font-weight: 700;"
        return "color: #34D399; font-weight: 700;"

    def style_threat(val):
        colors = {
            "CRITICAL": "color: #F87171; font-weight: 700;",
            "HIGH": "color: #FB923C; font-weight: 700;",
            "MEDIUM": "color: #FBBF24; font-weight: 700;",
            "SUSPICIOUS": "color: #FBBF24; font-weight: 700;",
        }
        return colors.get(val, "color: #34D399; font-weight: 700;")

    def style_risk(val):
        try:
            num = float(val.replace("/100", ""))
        except Exception:
            num = 0
        if num >= 80:
            return "color: #F87171; font-weight: 700;"
        elif num >= 60:
            return "color: #FB923C; font-weight: 700;"
        elif num >= 30:
            return "color: #FBBF24; font-weight: 700;"
        return "color: #34D399; font-weight: 700;"

    def style_sender(val):
        if val in ("Unknown / Unspecified", "Unknown", ""):
            return "color: #64748B; font-style: italic;"
        return "color: #E2E8F0;"

    def style_subject(val):
        if "(Parsing unavailable)" in val or "Error" in val:
            return "color: #64748B; font-style: italic;"
        return "color: #CBD5E1;"

    styler = df.style
    if hasattr(styler, "map"):
        styled = (
            styler
            .map(style_result, subset=["Result"])
            .map(style_threat, subset=["Threat Level"])
            .map(style_risk, subset=["Risk Score"])
            .map(style_sender, subset=["Sender"])
            .map(style_subject, subset=["Subject"])
        )
    else:
        styled = (
            styler
            .applymap(style_result, subset=["Result"])
            .applymap(style_threat, subset=["Threat Level"])
            .applymap(style_risk, subset=["Risk Score"])
            .applymap(style_sender, subset=["Sender"])
            .applymap(style_subject, subset=["Subject"])
        )
    styled = (
        styled
        .set_properties(**{
            "font-size": "13px",
            "font-family": "Inter, sans-serif",
        })
        .set_table_styles([
            {"selector": "thead th", "props": [
                ("background-color", "#090D18"),
                ("color", "#64748B"),
                ("font-size", "11px"),
                ("font-weight", "700"),
                ("text-transform", "uppercase"),
                ("letter-spacing", "0.08em"),
                ("padding", "10px 14px"),
                ("border-bottom", "1px solid rgba(148,163,184,0.15)"),
            ]},
            {"selector": "tbody tr", "props": [
                ("border-bottom", "1px solid rgba(148,163,184,0.06)"),
                ("background-color", "#0E1424"),
            ]},
            {"selector": "tbody tr:hover", "props": [
                ("background-color", "rgba(255,255,255,0.025)"),
            ]},
            {"selector": "td", "props": [
                ("padding", "10px 14px"),
                ("color", "#CBD5E1"),
                ("background-color", "transparent"),
                ("border", "none"),
            ]},
            {"selector": "table", "props": [
                ("border-collapse", "collapse"),
                ("width", "100%"),
                ("border-radius", "12px"),
                ("overflow", "hidden"),
            ]},
        ])
        .hide(axis="index")
    )

    st.dataframe(
        styled,
        use_container_width=True,
        hide_index=True,
        height=min(400, 48 + 44 * len(df)),
    )


def render_detections_table(
    records: List[Dict[str, Any]],
    empty_message: str = "No recent high-risk detections."
):
    """
    Renders up to 5 prioritized detections (SPAM, HIGH RISK, CRITICAL)
    with columns: Date, Sender, Subject, Result, Risk, Threat Level.
    """
    if not records:
        st.info(f"🛡️ {empty_message}")
        return

    rows = []
    for r in records:
        sender_raw = r.get("sender") or ""
        if not sender_raw.strip() or sender_raw.strip() == "Error parsing message":
            sender_disp = "Unknown / Unspecified"
        else:
            sender_disp = sender_raw[:60]

        subj_raw = r.get("subject") or (r.get("message", "")[:40] + "…" if r.get("message") else "(No Subject)")
        if "Error parsing message" in subj_raw:
            subj_disp = "(Parsing unavailable)"
        else:
            subj_disp = subj_raw[:70]

        pred_val = str(r.get("ml_prediction") or r.get("prediction", "SAFE")).strip().upper()
        if "SPAM" in pred_val and "NOT" not in pred_val:
            result_disp = "SPAM"
        else:
            result_disp = "SAFE"

        risk_num = float(r.get("risk_score", 0))
        risk_val = f"{risk_num:.0f}/100"
        threat_val = (r.get("threat_level") or "LOW").upper()
        time_val = str(r.get("received_at") or r.get("timestamp") or r.get("date", ""))[:16]

        rows.append({
            "Date": time_val,
            "Sender": sender_disp,
            "Subject": subj_disp,
            "Result": result_disp,
            "Risk": risk_val,
            "Threat Level": threat_val,
        })

    df = pd.DataFrame(rows)

    def style_result(val):
        if val == "SPAM":
            return "color: #F87171; font-weight: 700;"
        return "color: #34D399; font-weight: 700;"

    def style_threat(val):
        colors = {
            "CRITICAL": "color: #F87171; font-weight: 700;",
            "HIGH": "color: #FB923C; font-weight: 700;",
            "MEDIUM": "color: #FBBF24; font-weight: 700;",
            "SUSPICIOUS": "color: #FBBF24; font-weight: 700;",
        }
        return colors.get(val, "color: #34D399; font-weight: 700;")

    def style_risk(val):
        try:
            num = float(val.replace("/100", ""))
        except Exception:
            num = 0
        if num >= 80:
            return "color: #F87171; font-weight: 700;"
        elif num >= 60:
            return "color: #FB923C; font-weight: 700;"
        elif num >= 30:
            return "color: #FBBF24; font-weight: 700;"
        return "color: #34D399; font-weight: 700;"

    def style_sender(val):
        if val in ("Unknown / Unspecified", "Unknown", ""):
            return "color: #64748B; font-style: italic;"
        return "color: #E2E8F0;"

    def style_subject(val):
        if "(Parsing unavailable)" in val or "Error" in val:
            return "color: #64748B; font-style: italic;"
        return "color: #CBD5E1;"

    styler = df.style
    if hasattr(styler, "map"):
        styled = (
            styler
            .map(style_result, subset=["Result"])
            .map(style_threat, subset=["Threat Level"])
            .map(style_risk, subset=["Risk"])
            .map(style_sender, subset=["Sender"])
            .map(style_subject, subset=["Subject"])
        )
    else:
        styled = (
            styler
            .applymap(style_result, subset=["Result"])
            .applymap(style_threat, subset=["Threat Level"])
            .applymap(style_risk, subset=["Risk"])
            .applymap(style_sender, subset=["Sender"])
            .applymap(style_subject, subset=["Subject"])
        )

    styled = (
        styled
        .set_properties(**{
            "font-size": "13px",
            "font-family": "Inter, sans-serif",
        })
        .set_table_styles([
            {"selector": "thead th", "props": [
                ("background-color", "#090D18"),
                ("color", "#64748B"),
                ("font-size", "11px"),
                ("font-weight", "700"),
                ("text-transform", "uppercase"),
                ("letter-spacing", "0.08em"),
                ("padding", "10px 14px"),
                ("border-bottom", "1px solid rgba(148,163,184,0.15)"),
            ]},
            {"selector": "tbody tr", "props": [
                ("border-bottom", "1px solid rgba(148,163,184,0.06)"),
                ("background-color", "#0E1424"),
            ]},
            {"selector": "tbody tr:hover", "props": [
                ("background-color", "rgba(255,255,255,0.025)"),
            ]},
            {"selector": "td", "props": [
                ("padding", "10px 14px"),
                ("color", "#CBD5E1"),
                ("background-color", "transparent"),
                ("border", "none"),
            ]},
            {"selector": "table", "props": [
                ("border-collapse", "collapse"),
                ("width", "100%"),
                ("border-radius", "12px"),
                ("overflow", "hidden"),
            ]},
        ])
        .hide(axis="index")
    )

    st.dataframe(
        styled,
        use_container_width=True,
        hide_index=True,
        height=min(320, 48 + 44 * len(df)),
    )

