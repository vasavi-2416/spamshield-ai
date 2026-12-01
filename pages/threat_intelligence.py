import streamlit as st
import pandas as pd
import html
import textwrap
from typing import Dict, Any, List
from config.settings import DEFAULT_USER
from threat.threat_analyzer import analyze_threat
from database.database import (
    get_gmail_scans,
    get_user_prediction_history
)
from gmail.gmail_client import get_gmail_profile_email
from gmail.oauth import credentials_from_dict

# -----------------------------------------------------------------------------
# REALISTIC TEST SAMPLES FOR DETERMINISTIC HEURISTIC TESTING
# -----------------------------------------------------------------------------
SAMPLE_PHISH_SENDER = "support@paypal-security-alert.com"
SAMPLE_PHISH_SUBJECT = "Urgent: Your account has been temporarily restricted"
SAMPLE_PHISH_BODY = """Dear customer,
We detected suspicious unauthorized login attempts on your PayPal account.
To restore full access, verify your identity immediately by visiting:
https://paypal-identity-check.com/login?ref=verify
If you do not verify within 24 hours, your account will be permanently closed.
Immediate action is required.
Security Team"""

SAMPLE_CEO_SENDER = "ceo@corporate-exec-office.com"
SAMPLE_CEO_SUBJECT = "Quick wire transfer needed for vendor"
SAMPLE_CEO_BODY = """Hi,
I'm currently in a confidential client meeting and unable to take calls.
We need an urgent wire transfer of $14,500 sent to our new supplier today to secure the contract.
Please confirm immediately once processed. Keep this confidential until the announcement.
Thanks,
Executive Director"""

SAMPLE_SAFE_SENDER = "sarah.chen@innovatech.io"
SAMPLE_SAFE_SUBJECT = "Project review meeting slides for Thursday"
SAMPLE_SAFE_BODY = """Hi team,
Attached are the finalized slides and agenda for our quarterly project sync this Thursday at 10:00 AM PST.
Please review and send any comments before tomorrow afternoon. Looking forward to the discussion.
Best regards,
Sarah Chen"""


# -----------------------------------------------------------------------------
# SCOPED CSS FOR THREAT INTELLIGENCE
# -----------------------------------------------------------------------------
def inject_threat_intelligence_css():
    """Injects scoped typography, spacing, and glassmorphism styling for Threat Intelligence."""
    css = textwrap.dedent("""
    <style>
        /* Page Header */
        .ti-header-wrap {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 8px;
            flex-wrap: wrap;
            gap: 12px;
        }
        .ti-divider {
            height: 1px;
            background: linear-gradient(90deg, rgba(124, 58, 237, 0.28) 0%, rgba(168, 85, 247, 0.06) 100%);
            margin: 14px 0 22px 0;
            border: none;
        }
        .ti-header-left {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .ti-page-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 !important;
            line-height: 1.2 !important;
        }
        .ti-page-desc {
            font-size: 14px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            line-height: 1.5 !important;
            font-weight: 400 !important;
        }
        .ti-badge-active {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.35);
            color: #34D399;
            padding: 6px 14px;
            border-radius: 9999px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
        }
        .ti-pulse-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background-color: #10B981;
            box-shadow: 0 0 8px #10B981;
        }

        /* Section Headings */
        .ti-section-header {
            margin-top: 28px;
            margin-bottom: 12px;
        }
        .ti-section-title {
            font-size: 19px !important;
            font-weight: 700 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.01em !important;
            margin: 0 0 4px 0 !important;
        }
        .ti-section-desc {
            font-size: 13.5px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            line-height: 1.45 !important;
        }

        /* 4 Metric Cards (Equal Height) */
        .ti-metric-box {
            background: rgba(18, 14, 34, 0.75);
            border: 1px solid rgba(168, 85, 247, 0.22);
            border-radius: 12px;
            padding: 16px 14px;
            height: 108px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.3);
            transition: all 0.2s ease;
        }
        .ti-metric-box:hover {
            border-color: rgba(168, 85, 247, 0.45);
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.4), 0 0 12px rgba(124, 58, 237, 0.12);
        }
        .ti-metric-label {
            font-size: 11.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
        }
        .ti-metric-val {
            font-size: 28px;
            font-weight: 800;
            color: #F8FAFC;
            line-height: 1.1;
            letter-spacing: -0.02em;
        }
        .ti-metric-desc {
            font-size: 12px;
            font-weight: 500;
            color: #64748B;
        }

        /* Indicator Items */
        .ti-indicator-item {
            background: rgba(245, 158, 11, 0.08);
            border: 1px solid rgba(245, 158, 11, 0.28);
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 8px;
            font-size: 13px;
            color: #FDE68A;
            line-height: 1.45;
            display: flex;
            align-items: flex-start;
            gap: 8px;
        }
        .ti-empty-state {
            background: rgba(16, 185, 129, 0.08);
            border: 1px solid rgba(16, 185, 129, 0.25);
            border-radius: 8px;
            padding: 12px 16px;
            font-size: 13px;
            color: #6EE7B7;
            line-height: 1.45;
        }

        /* URL Card Item */
        .ti-url-item {
            background: rgba(13, 10, 26, 0.85);
            border: 1px solid rgba(168, 85, 247, 0.22);
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 8px;
        }
        .ti-url-text {
            font-family: monospace;
            font-size: 12.5px;
            color: #F8FAFC;
            word-break: break-all;
            margin-bottom: 6px;
        }
        .ti-url-badges {
            display: flex;
            gap: 6px;
            flex-wrap: wrap;
        }
        .ti-badge-short {
            background: rgba(245, 158, 11, 0.15);
            color: #FBBF24;
            border: 1px solid rgba(245, 158, 11, 0.35);
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }
        .ti-badge-ip {
            background: rgba(220, 38, 38, 0.18);
            color: #F87171;
            border: 1px solid rgba(220, 38, 38, 0.35);
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }
        .ti-badge-tld {
            background: rgba(249, 115, 22, 0.15);
            color: #FB923C;
            border: 1px solid rgba(249, 115, 22, 0.35);
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }
        .ti-badge-normal {
            background: rgba(16, 185, 129, 0.12);
            color: #34D399;
            border: 1px solid rgba(16, 185, 129, 0.25);
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
        }

        /* Keyword Chips */
        .ti-kw-category {
            margin-bottom: 12px;
        }
        .ti-kw-cat-title {
            font-size: 12px;
            font-weight: 700;
            color: #C084FC;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            margin-bottom: 6px;
        }
        .ti-kw-chips {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
        }
        .ti-kw-chip {
            background: rgba(124, 58, 237, 0.14);
            border: 1px solid rgba(168, 85, 247, 0.3);
            color: #E2E8F0;
            padding: 2px 8px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 500;
        }

        /* Inputs & Buttons */
        div[data-testid="stTextInput"] input,
        div[data-testid="stTextArea"] textarea {
            background: rgba(13, 10, 26, 0.92) !important;
            border: 1px solid rgba(168, 85, 247, 0.35) !important;
            border-radius: 8px !important;
            color: #F8FAFC !important;
            font-size: 13.5px !important;
        }
        div[data-testid="stButton"] > button[kind="primary"] {
            background: linear-gradient(135deg, #7C3AED 0%, #9333EA 50%, #A855F7 100%) !important;
            color: #FFFFFF !important;
            border: 1px solid rgba(192, 132, 252, 0.4) !important;
            border-radius: 10px !important;
            font-weight: 700 !important;
            font-size: 15px !important;
            letter-spacing: 0.03em !important;
            padding: 12px 24px !important;
            box-shadow: 0 4px 18px rgba(124, 58, 237, 0.35) !important;
            transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1) !important;
            cursor: pointer !important;
        }
        div[data-testid="stButton"] > button[kind="primary"]:hover {
            background: linear-gradient(135deg, #6D28D9 0%, #7E22CE 50%, #9333EA 100%) !important;
            box-shadow: 0 6px 24px rgba(168, 85, 247, 0.55), 0 0 16px rgba(124, 58, 237, 0.3) !important;
            transform: translateY(-2px) !important;
        }
        div[data-testid="stButton"] > button:not([kind="primary"]) {
            background: rgba(13, 10, 26, 0.85) !important;
            border: 1px solid rgba(168, 85, 247, 0.3) !important;
            color: #E2E8F0 !important;
            border-radius: 8px !important;
            transition: all 0.2s ease !important;
        }
        div[data-testid="stButton"] > button:not([kind="primary"]):hover {
            border-color: rgba(168, 85, 247, 0.6) !important;
            background: rgba(24, 18, 48, 0.95) !important;
            transform: translateY(-1px) !important;
        }
    </style>
    """).strip()
    st.html(css)


def render_threat_intelligence_page():
    inject_threat_intelligence_css()

    user = st.session_state.get("user", DEFAULT_USER)
    user_email = user.get("email", DEFAULT_USER.get("email", "analyst@spamshield.ai"))

    # 1. Page Header
    st.html("""
<div class="ti-header-wrap">
    <div class="ti-header-left">
        <h1 class="ti-page-title">Threat Intelligence</h1>
        <p class="ti-page-desc">
            Deep heuristic inspection for phishing indicators, malicious links, domain spoofing, and social engineering.
        </p>
    </div>
    <div class="ti-badge-active">
        <span class="ti-pulse-dot"></span>
        HEURISTIC ENGINE ACTIVE
    </div>
</div>
<div class="ti-divider"></div>
""")

    # 2. Security Overview Card (Factual, local engine explanation)
    st.html("""
<div class="ti-section-header">
    <div class="ti-section-title">Threat Intelligence Status</div>
    <div class="ti-section-desc">Local 9-Vector Heuristic Analysis Engine</div>
</div>
""")

    with st.container(border=True):
        st.html("""
<div style="display: flex; align-items: flex-start; gap: 14px;">
    <div style="font-size: 24px; padding: 8px 12px; background: rgba(124, 58, 237, 0.18); border: 1px solid rgba(168, 85, 247, 0.35); border-radius: 10px; flex-shrink: 0;">
        🛡️
    </div>
    <div>
        <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 4px;">
            Deterministic Local Heuristic Inspection
        </div>
        <div style="font-size: 13px; color: #94A3B8; line-height: 1.5; margin-bottom: 10px;">
            SpamShield AI evaluates 9 deterministic security vectors directly from message text and header metadata:
            suspicious keyword categories, urgency signals, known phishing patterns, link shorteners, high-risk TLDs,
            direct IP links, sender domain reputation, brand impersonation, and social engineering pretexting.
        </div>
        <div style="font-size: 12px; color: #64748B;">
            🔒 Analysis is computed entirely on-premises by the local heuristic engine. No message contents are sent to external threat feeds.
        </div>
    </div>
</div>
""")

    # 3. Message Inspection & Test Bench
    st.html("""
<div class="ti-section-header">
    <div class="ti-section-title">Inspect Email Message</div>
    <div class="ti-section-desc">Run deep heuristic analysis on custom email text, quick-load samples, or scanned Gmail messages.</div>
</div>
""")

    with st.container(border=True):
        # Quick-load sample buttons
        col_btn1, col_btn2, col_btn3 = st.columns(3)
        with col_btn1:
            if st.button("Load Phishing Sample 📥", use_container_width=True):
                st.session_state["ti_sender"] = SAMPLE_PHISH_SENDER
                st.session_state["ti_subject"] = SAMPLE_PHISH_SUBJECT
                st.session_state["ti_body"] = SAMPLE_PHISH_BODY
                st.rerun()
        with col_btn2:
            if st.button("Load Wire Fraud Sample 📥", use_container_width=True):
                st.session_state["ti_sender"] = SAMPLE_CEO_SENDER
                st.session_state["ti_subject"] = SAMPLE_CEO_SUBJECT
                st.session_state["ti_body"] = SAMPLE_CEO_BODY
                st.rerun()
        with col_btn3:
            if st.button("Load Safe Email Sample 📥", use_container_width=True):
                st.session_state["ti_sender"] = SAMPLE_SAFE_SENDER
                st.session_state["ti_subject"] = SAMPLE_SAFE_SUBJECT
                st.session_state["ti_body"] = SAMPLE_SAFE_BODY
                st.rerun()

        # Optional: Load from real connected Gmail scans if available
        creds_dict = st.session_state.get("gmail_credentials")
        if creds_dict:
            try:
                creds = credentials_from_dict(creds_dict)
                connected_email = get_gmail_profile_email(creds)
                if connected_email:
                    scans = get_gmail_scans(account_email=connected_email, limit=20)
                    if scans:
                        st.write("")
                        scan_map = {
                            f"#{s['id']} — {s.get('subject', '(No Subject)')[:40]} ({s.get('sender', '')[:25]})": s
                            for s in scans
                        }
                        chosen_scan = st.selectbox(
                            "Or select a scanned Gmail message to inspect:",
                            ["-- Select an email from your Gmail mailbox --"] + list(scan_map.keys()),
                            index=0
                        )
                        if chosen_scan and chosen_scan != "-- Select an email from your Gmail mailbox --":
                            target = scan_map[chosen_scan]
                            if st.button("Load Selected Gmail Message ✉️"):
                                st.session_state["ti_sender"] = target.get("sender", "")
                                st.session_state["ti_subject"] = target.get("subject", "")
                                st.session_state["ti_body"] = target.get("body_text", "") or target.get("snippet", "")
                                st.rerun()
            except Exception:
                pass

        st.write("")
        sender_val = st.session_state.get("ti_sender", SAMPLE_PHISH_SENDER)
        subject_val = st.session_state.get("ti_subject", SAMPLE_PHISH_SUBJECT)
        body_val = st.session_state.get("ti_body", SAMPLE_PHISH_BODY)

        inp_sender = str(st.text_input("Sender Address", value=sender_val) or "")
        inp_subject = str(st.text_input("Subject Line", value=subject_val) or "")
        inp_body = str(st.text_area("Email Content", value=body_val, height=130) or "")

        st.write("")
        if st.button("🛡️  RUN THREAT INSPECTION", type="primary", use_container_width=True):
            res = analyze_threat(inp_body, sender=inp_sender, subject=inp_subject)
            st.session_state["current_threat_report"] = {
                "sender": inp_sender,
                "subject": inp_subject,
                "body": inp_body,
                "result": res
            }
            st.rerun()

    # Determine current threat report
    active_report = st.session_state.get("current_threat_report")
    if not active_report:
        pack = st.session_state.get("analysis_pack")
        if pack:
            active_report = {
                "sender": "Direct Input",
                "subject": pack.get("subject", ""),
                "body": pack.get("message", ""),
                "result": pack.get("threat", {})
            }
        else:
            default_res = analyze_threat(SAMPLE_PHISH_BODY, sender=SAMPLE_PHISH_SENDER, subject=SAMPLE_PHISH_SUBJECT)
            active_report = {
                "sender": SAMPLE_PHISH_SENDER,
                "subject": SAMPLE_PHISH_SUBJECT,
                "body": SAMPLE_PHISH_BODY,
                "result": default_res
            }

    sender = active_report.get("sender", "")
    subject = active_report.get("subject", "")
    body_text = active_report.get("body", "")
    threat = active_report.get("result", {})

    risk_score = float(threat.get("risk_score", 0.0))
    threat_level = str(threat.get("threat_level", "LOW")).upper()
    indicators = threat.get("indicators", [])
    recommendations = threat.get("recommendations", [])
    keywords = threat.get("keyword_matches", {})
    urls = threat.get("urls", [])

    # Semantic color definition
    if threat_level == "CRITICAL":
        risk_color = "#F87171"
    elif threat_level == "HIGH":
        risk_color = "#FB923C"
    elif threat_level == "MEDIUM":
        risk_color = "#FBBF24"
    else:
        risk_color = "#34D399"

    # 4. SECTION D: Threat Assessment Summary (Four equal-height metric cards)
    st.html("""
<div class="ti-section-header">
    <div class="ti-section-title">Threat Assessment Summary</div>
    <div class="ti-section-desc">Deterministic 0–100 risk score and categorical severity tier.</div>
</div>
""")

    sc1, sc2, sc3, sc4 = st.columns(4)

    with sc1:
        st.html(f"""
<div class="ti-metric-box">
    <div class="ti-metric-label">Overall Risk Score</div>
    <div class="ti-metric-val" style="color: {risk_color};">{risk_score:.0f} / 100</div>
    <div class="ti-metric-desc">0–100 Heuristic Index</div>
</div>
""")

    with sc2:
        st.html(f"""
<div class="ti-metric-box">
    <div class="ti-metric-label">Threat Severity Level</div>
    <div class="ti-metric-val" style="color: {risk_color};">{threat_level}</div>
    <div class="ti-metric-desc">Severity Tier</div>
</div>
""")

    with sc3:
        st.html(f"""
<div class="ti-metric-box">
    <div class="ti-metric-label">Detected Indicators</div>
    <div class="ti-metric-val">{len(indicators)}</div>
    <div class="ti-metric-desc">Triggered Heuristics</div>
</div>
""")

    with sc4:
        st.html(f"""
<div class="ti-metric-box">
    <div class="ti-metric-label">Extracted URLs</div>
    <div class="ti-metric-val" style="color: #C084FC;">{len(urls)}</div>
    <div class="ti-metric-desc">Hyperlinks in Message</div>
</div>
""")

    # 5. SECTION E: Two-Column Detailed Analysis Breakdown
    st.write("")
    col_left, col_right = st.columns([1.15, 1.25], gap="large")

    with col_left:
        # Inspected Message Context
        st.html("""
<div class="ti-section-header" style="margin-top: 14px;">
    <div class="ti-section-title">Inspected Message Context</div>
</div>
""")
        with st.container(border=True):
            st.write(f"**From:** `{sender}`")
            st.write(f"**To:** `{user_email}`")
            st.write(f"**Subject:** {subject or '(No Subject)'}")
            st.write("**Body Content:**")
            st.text_area("Inspected Body", value=body_text, height=130, disabled=True, label_visibility="collapsed")

        # Security Recommendations
        st.html("""
<div class="ti-section-header" style="margin-top: 24px;">
    <div class="ti-section-title">Security Recommendations</div>
    <div class="ti-section-desc">Dynamic guidance generated from detected threat indicators.</div>
</div>
""")
        with st.container(border=True):
            if not recommendations:
                st.html("""
<div class="ti-empty-state">
    ✅ No significant risks detected. Exercise routine security caution.
</div>
""")
            else:
                for r in recommendations:
                    st.write(f"• {r}")

    with col_right:
        # Threat Indicators
        st.html(f"""
<div class="ti-section-header" style="margin-top: 14px;">
    <div class="ti-section-title">Threat Indicators ({len(indicators)})</div>
    <div class="ti-section-desc">Specific security signals triggered by the 9-vector heuristic analyzer.</div>
</div>
""")
        with st.container(border=True):
            if not indicators:
                st.html("""
<div class="ti-empty-state">
    ✓ No significant threat indicators detected.
</div>
""")
            else:
                for ind in indicators:
                    st.html(f"""
<div class="ti-indicator-item">
    <span>⚠️</span>
    <span>{html.escape(str(ind))}</span>
</div>
""")

        # URL Analysis
        st.html(f"""
<div class="ti-section-header" style="margin-top: 24px;">
    <div class="ti-section-title">URL Analysis ({len(urls)})</div>
    <div class="ti-section-desc">Extraction and structural evaluation of hyperlinks detected in the message.</div>
</div>
""")
        with st.container(border=True):
            if not urls:
                st.caption("• No URLs detected in this message.")
            else:
                for u in urls:
                    link_url = u.get("url", "") if isinstance(u, dict) else str(u)
                    domain = u.get("domain", "") if isinstance(u, dict) else ""
                    is_short = u.get("is_shortened", False) if isinstance(u, dict) else False
                    is_ip = u.get("is_ip", False) if isinstance(u, dict) else False
                    is_tld = u.get("is_suspicious_tld", False) if isinstance(u, dict) else False

                    badges_html = []
                    if is_short:
                        badges_html.append('<span class="ti-badge-short">Obfuscated / Shortener</span>')
                    if is_ip:
                        badges_html.append('<span class="ti-badge-ip">Direct IP Host</span>')
                    if is_tld:
                        badges_html.append('<span class="ti-badge-tld">High-Risk TLD</span>')
                    if not (is_short or is_ip or is_tld):
                        badges_html.append('<span class="ti-badge-normal">Standard Link</span>')

                    st.html(f"""
<div class="ti-url-item">
    <div class="ti-url-text">{html.escape(link_url)}</div>
    <div class="ti-url-badges">
        {' '.join(badges_html)}
        <span style="font-size: 11px; color: #94A3B8; margin-left: 6px;">Domain: {html.escape(domain)}</span>
    </div>
</div>
""")

        # Suspicious Keywords
        st.html("""
<div class="ti-section-header" style="margin-top: 24px;">
    <div class="ti-section-title">Suspicious Keywords</div>
    <div class="ti-section-desc">Lexical flags categorized by social engineering intent.</div>
</div>
""")
        with st.container(border=True):
            if not keywords:
                st.caption("• No suspicious keywords detected.")
            else:
                for cat, kw_list in keywords.items():
                    chips_html = "".join([f'<span class="ti-kw-chip">{html.escape(k)}</span>' for k in kw_list])
                    st.html(f"""
<div class="ti-kw-category">
    <div class="ti-kw-cat-title">{html.escape(cat)} ({len(kw_list)})</div>
    <div class="ti-kw-chips">{chips_html}</div>
</div>
""")

    # 6. SECTION F: Recent Threat Analyses Audit Log (Native dataframe, zero HTML leaks)
    st.html("""
<div class="ti-section-header" style="margin-top: 36px;">
    <div class="ti-section-title">Recent Threat Inspections</div>
    <div class="ti-section-desc">Audit Log — Historical threat analyses recorded in database.</div>
</div>
""")

    user_id = user.get("id", 2)
    recent_history = get_user_prediction_history(user_id=user_id, limit=10)

    if not recent_history:
        st.html("""
<div style="padding: 24px; text-align: center; background: rgba(11, 8, 22, 0.4); border-radius: 10px; border: 1px dashed rgba(168, 85, 247, 0.25); color: #94A3B8; font-size: 13px;">
    No threat history recorded yet. Run a threat inspection above or scan your mailbox to generate records.
</div>
""")
    else:
        table_rows = []
        for r in recent_history:
            table_rows.append({
                "Date": str(r.get("timestamp", ""))[:16],
                "Sender": str(r.get("sender", ""))[:32] or "Manual Input",
                "Subject": str(r.get("subject", ""))[:40] or "(No Subject)",
                "Risk Score": f"{float(r.get('risk_score', 0.0)):.0f}/100",
                "Threat Level": str(r.get("threat_level", "LOW")).upper(),
                "Source": str(r.get("source", "Manual Analysis"))
            })

        df_recent = pd.DataFrame(table_rows)
        st.dataframe(
            df_recent,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Date": st.column_config.TextColumn("Date", width="small"),
                "Sender": st.column_config.TextColumn("Sender", width="medium"),
                "Subject": st.column_config.TextColumn("Subject", width="large"),
                "Risk Score": st.column_config.TextColumn("Risk Score", width="small"),
                "Threat Level": st.column_config.TextColumn("Threat Level", width="small"),
                "Source": st.column_config.TextColumn("Source", width="small"),
            }
        )
