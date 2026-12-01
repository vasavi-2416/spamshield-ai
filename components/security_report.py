import streamlit as st
import html
from typing import Dict, Any

def render_email_security_report(email_data: Dict[str, Any], show_back_button: bool = True):
    """
    Renders the complete, detailed Email Security Report for an analyzed email:
    - Sender, Recipient, Subject, Date, Labels, Model
    - AI Classification: SAFE / SPAM, Confidence %, Model
    - Threat Intelligence: LOW / MEDIUM / HIGH / CRITICAL, Risk Score /100
    - Threat Indicators: Keywords, URLs, Urgency, Phishing, Sender Analysis
    - Detected URLs & Domain Analysis
    - Actionable recommendations derived from actual indicators
    """
    subject = email_data.get("subject") or "(No Subject)"
    sender = email_data.get("sender") or "Unknown Sender"
    recipient = email_data.get("recipient") or ""
    date_val = str(email_data.get("received_at") or email_data.get("scanned_at") or email_data.get("timestamp") or "")[:16]
    labels = email_data.get("labels", [])
    if isinstance(labels, str):
        import json
        try:
            labels = json.loads(labels)
        except Exception:
            labels = []

    pred = (email_data.get("ml_prediction") or email_data.get("prediction") or "SAFE").upper()
    is_spam = "SPAM" in pred and "NOT" not in pred
    conf = float(email_data.get("ml_confidence") or email_data.get("confidence") or 0.0)
    model_name = email_data.get("model_used", "Naive Bayes")
    risk_score = float(email_data.get("risk_score", 0.0))
    threat_level = (email_data.get("threat_level") or "LOW").upper()

    urls = email_data.get("suspicious_urls") or email_data.get("urls") or []
    keywords = email_data.get("suspicious_keywords") or []
    urgency = email_data.get("urgency_indicators") or []
    phishing = email_data.get("phishing_indicators") or email_data.get("indicators") or []
    recommendations = email_data.get("recommendations") or []
    body_preview = email_data.get("body_text") or email_data.get("snippet") or email_data.get("message") or ""

    # 1. Verdict Banner
    if is_spam:
        st.html(f"""
<div style="background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.35); border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between;">
    <div style="display: flex; align-items: center; gap: 10px;">
        <span style="font-size: 20px;">🚨</span>
        <div>
            <div style="font-size: 14.5px; font-weight: 700; color: #FCA5A5;">SPAM / THREAT DETECTED</div>
            <div style="font-size: 12.5px; color: #E2E8F0;">This message exhibits unsolicited spam or deceptive phishing traits.</div>
        </div>
    </div>
    <div style="background: rgba(239, 68, 68, 0.22); border: 1px solid rgba(239, 68, 68, 0.4); padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: 700; color: #F87171;">
        {conf:.1f}% Certainty
    </div>
</div>
""")
    else:
        st.html(f"""
<div style="background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.35); border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between;">
    <div style="display: flex; align-items: center; gap: 10px;">
        <span style="font-size: 20px;">✅</span>
        <div>
            <div style="font-size: 14.5px; font-weight: 700; color: #6EE7B7;">SAFE & LEGITIMATE</div>
            <div style="font-size: 12.5px; color: #E2E8F0;">This message does not exhibit significant spam or threat indicators.</div>
        </div>
    </div>
    <div style="background: rgba(16, 185, 129, 0.22); border: 1px solid rgba(16, 185, 129, 0.4); padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: 700; color: #34D399;">
        {conf:.1f}% Certainty
    </div>
</div>
""")

    # 2. 4 Metric Cards (Clean, compact)
    m_color = "#F87171" if is_spam else "#34D399"
    risk_color = "#F87171" if risk_score >= 60 else ("#FBBF24" if risk_score >= 30 else "#34D399")

    st.html(f"""
<div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px;">
    <div style="background: rgba(13, 10, 26, 0.85); border: 1px solid rgba(168, 85, 247, 0.2); border-radius: 10px; padding: 12px; text-align: center;">
        <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94A3B8; font-weight: 700; margin-bottom: 4px;">Classification</div>
        <div style="font-size: 18px; font-weight: 800; color: {m_color};">{'SPAM' if is_spam else 'SAFE'}</div>
        <div style="font-size: 11.5px; color: #64748B; margin-top: 2px;">{html.escape(model_name)}</div>
    </div>
    <div style="background: rgba(13, 10, 26, 0.85); border: 1px solid rgba(168, 85, 247, 0.2); border-radius: 10px; padding: 12px; text-align: center;">
        <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94A3B8; font-weight: 700; margin-bottom: 4px;">Certainty</div>
        <div style="font-size: 18px; font-weight: 800; color: #F8FAFC;">{conf:.1f}%</div>
        <div style="font-size: 11.5px; color: #64748B; margin-top: 2px;">Probability</div>
    </div>
    <div style="background: rgba(13, 10, 26, 0.85); border: 1px solid rgba(168, 85, 247, 0.2); border-radius: 10px; padding: 12px; text-align: center;">
        <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94A3B8; font-weight: 700; margin-bottom: 4px;">Threat Risk</div>
        <div style="font-size: 18px; font-weight: 800; color: {risk_color};">{risk_score:.0f}/100</div>
        <div style="font-size: 11.5px; color: #64748B; margin-top: 2px;">9-Vector Score</div>
    </div>
    <div style="background: rgba(13, 10, 26, 0.85); border: 1px solid rgba(168, 85, 247, 0.2); border-radius: 10px; padding: 12px; text-align: center;">
        <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94A3B8; font-weight: 700; margin-bottom: 4px;">Severity Tier</div>
        <div style="font-size: 18px; font-weight: 800; color: {risk_color};">{html.escape(threat_level)}</div>
        <div style="font-size: 11.5px; color: #64748B; margin-top: 2px;">Severity</div>
    </div>
</div>
""")

    # 3. Two Columns: Message Overview (Left) vs Threat Intelligence (Right)
    col_l, col_r = st.columns([1.2, 1.1], gap="medium")

    with col_l:
        st.html('<div style="font-size: 15px; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">✉️ Message Overview</div>')
        st.write(f"**Subject:** {subject}")
        st.write(f"**From:** `{sender}`")
        if recipient:
            st.write(f"**To:** `{recipient}`")
        st.write(f"**Received:** {date_val}")
        if labels:
            st.write(f"**Labels:** {', '.join([f'`{lbl}`' for lbl in labels])}")
        st.write(f"**Model Used:** {model_name}")

        st.write("**Message Body Content:**")
        st.text_area("Body", value=body_preview, height=130, disabled=True, label_visibility="collapsed")

        st.write("")
        st.html('<div style="font-size: 15px; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">🛡️ Recommendations</div>')
        if recommendations:
            for rec in recommendations:
                st.write(f"• {rec}")
        else:
            if is_spam or risk_score >= 50:
                st.write("• Do not click any links or download attachments.")
                st.write("• Do not reply or provide personal, login, or financial information.")
                st.write("• Mark this message as Spam or Phishing in your mail client.")
            else:
                st.write("• Message appears legitimate. Exercise standard caution with unknown senders.")

    with col_r:
        st.html('<div style="font-size: 15px; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">🔍 Threat Intelligence</div>')
        all_inds = []
        if phishing:
            all_inds.extend(phishing)
        if urgency:
            all_inds.extend(urgency)

        if not all_inds:
            st.html("""
<div style="background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.25); border-radius: 8px; padding: 10px 14px; font-size: 13px; color: #6EE7B7;">
    ✓ No suspicious threat indicators triggered.
</div>
""")
        else:
            for ind in all_inds:
                st.html(f"""
<div style="background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.25); border-radius: 8px; padding: 8px 12px; margin-bottom: 8px; font-size: 12.5px; color: #FDE68A;">
    ⚠️ {html.escape(str(ind))}
</div>
""")

        st.write("")
        st.html('<div style="font-size: 15px; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">🔗 Hyperlinks & Domain Inspection</div>')
        if urls:
            st.write("**Extracted URLs:**")
            for u in urls:
                link_str = u if isinstance(u, str) else u.get("url", "")
                st.code(link_str, language=None)
        else:
            st.caption("• No external hyperlinks detected in message body.")

        if keywords:
            st.write(f"**Keywords:** {', '.join([str(k) for k in keywords])}")
