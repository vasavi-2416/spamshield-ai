"""
SpamShield AI — Analysis Result
Premium cybersecurity SaaS UI: scoped CSS, verdict banner, KPI cards,
detailed message breakdown, indicators, URLs, keywords, and recommendations.
Functionality: UNCHANGED.
"""

import streamlit as st
import textwrap
from config.settings import DEFAULT_USER
from database.database import get_user_prediction_history


# ── SCOPED CSS ─────────────────────────────────────────────────────────────────
def _inject_result_css():
    css = textwrap.dedent("""
    <style>
        /* Page heading */
        .ar-title {
            font-size: 26px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.02em !important;
            margin: 0 0 4px 0 !important;
        }
        .ar-subtitle {
            font-size: 13px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            font-weight: 400 !important;
        }
        .ar-divider {
            height: 1px;
            background: linear-gradient(90deg, rgba(124,58,237,0.25) 0%, rgba(168,85,247,0.08) 100%);
            margin: 18px 0;
            border: none;
        }

        /* Verdict banners */
        .ar-verdict-spam {
            background: rgba(239,68,68,0.10);
            border: 1px solid rgba(239,68,68,0.35);
            border-radius: 12px;
            padding: 16px 20px;
            color: #FCA5A5;
            font-size: 15px;
            font-weight: 700;
            margin-bottom: 20px;
        }
        .ar-verdict-safe {
            background: rgba(16,185,129,0.10);
            border: 1px solid rgba(16,185,129,0.32);
            border-radius: 12px;
            padding: 16px 20px;
            color: #6EE7B7;
            font-size: 15px;
            font-weight: 700;
            margin-bottom: 20px;
        }

        /* KPI metric cards */
        .ar-kpi-value {
            font-size: 24px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            line-height: 1.2 !important;
        }
        .ar-kpi-label {
            font-size: 11px !important;
            color: #64748B !important;
            font-weight: 600 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.08em !important;
            margin-top: 3px !important;
        }
        .ar-kpi-spam {
            color: #F87171 !important;
        }
        .ar-kpi-safe {
            color: #34D399 !important;
        }

        /* Section headings */
        .ar-section-heading {
            font-size: 14px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 0 2px 0 !important;
        }
        .ar-section-sub {
            font-size: 12px !important;
            color: #64748B !important;
            margin: 0 0 12px 0 !important;
        }

        /* Indicator warning pill */
        .ar-indicator {
            background: rgba(245,158,11,0.10);
            border: 1px solid rgba(245,158,11,0.28);
            border-radius: 8px;
            padding: 8px 12px;
            color: #FCD34D;
            font-size: 13px;
            margin-bottom: 6px;
        }

        /* Recommendation pill */
        .ar-rec {
            background: rgba(59,130,246,0.08);
            border: 1px solid rgba(59,130,246,0.22);
            border-radius: 8px;
            padding: 8px 12px;
            color: #93C5FD;
            font-size: 13px;
            margin-bottom: 6px;
        }

        /* URL row */
        .ar-url {
            font-size: 12px;
            color: #818CF8;
            padding: 5px 0;
            border-bottom: 1px solid rgba(168,85,247,0.08);
            word-break: break-all;
        }

        /* Metadata field */
        .ar-meta-row {
            display: flex;
            align-items: baseline;
            gap: 8px;
            padding: 6px 0;
            border-bottom: 1px solid rgba(168,85,247,0.08);
            font-size: 13px;
            color: #CBD5E1;
        }
        .ar-meta-key {
            font-weight: 600;
            color: #94A3B8;
            min-width: 110px;
        }
    </style>
    """).strip()
    st.html(css)


def render_analysis_result_page():
    _inject_result_css()

    pack = st.session_state.get("analysis_pack")

    # Fallback: pull latest from DB
    if not pack:
        user   = st.session_state.get("user", DEFAULT_USER)
        recent = get_user_prediction_history(user["id"], limit=1)
        if recent:
            r      = recent[0]
            pred   = (r.get("prediction") or "SAFE").upper()
            is_spam = "SPAM" in pred and "NOT" not in pred
            pack = {
                "id":      r.get("id"),
                "subject": r.get("subject") or "(No Subject)",
                "message": r.get("message", ""),
                "ml": {
                    "is_spam":    is_spam,
                    "prediction": "SPAM" if is_spam else "SAFE",
                    "confidence": float(r.get("confidence", 90.0)),
                    "model_name": r.get("model_used", "Naive Bayes")
                },
                "threat": {
                    "risk_score":     float(r.get("risk_score", 10.0)),
                    "threat_level":   r.get("threat_level", "LOW"),
                    "indicators":     ["Scanned from inbox history"],
                    "recommendations":["Exercise normal security caution."] if not is_spam else ["Do not click links or respond."],
                    "urls":           [],
                    "keyword_matches":{}
                },
                "time": str(r.get("timestamp", ""))[:16]
            }

    if not pack:
        st.info("No recent analysis found. Please analyze an email first.")
        if st.button("Go to Analyze Message 🔍", type="primary"):
            st.session_state.active_page = "Analyze Message"
            st.rerun()
        return

    ml_data      = pack["ml"]
    t_data       = pack["threat"]
    is_spam      = ml_data["is_spam"]
    confidence   = ml_data.get("confidence", 0.0)
    risk_score   = t_data.get("risk_score", 0.0)
    threat_level = t_data.get("threat_level", "LOW").upper()

    # ── PAGE HEADER ────────────────────────────────────────────────────────────
    h_col1, h_col2 = st.columns([3, 2])
    with h_col1:
        st.html('<p class="ar-title">📋 Analysis Result</p>')
        st.html(
            '<p class="ar-subtitle">Comprehensive AI triage and heuristic security inspection report.</p>',
        )
    with h_col2:
        btn_c1, btn_c2 = st.columns(2)
        with btn_c1:
            if st.button("🔍  Analyze Another", use_container_width=True):
                st.session_state.active_page = "Analyze Message"
                st.rerun()
        with btn_c2:
            if st.button("📜  View History", use_container_width=True):
                st.session_state.active_page = "History"
                st.rerun()

    st.html('<hr class="ar-divider"/>')

    # ── VERDICT BANNER ─────────────────────────────────────────────────────────
    if is_spam:
        st.html(
            f'<div class="ar-verdict-spam">🚨 Verdict: SPAM DETECTED — This email exhibits malicious or unsolicited spam patterns. '
            f'Confidence: {confidence:.1f}%</div>',
        )
    else:
        st.html(
            f'<div class="ar-verdict-safe">✅ Verdict: SAFE / LEGITIMATE — This email does not exhibit suspicious spam indicators. '
            f'Confidence: {confidence:.1f}%</div>',
        )

    # ── 4 KPI METRIC CARDS ─────────────────────────────────────────────────────
    m1, m2, m3, m4 = st.columns(4)

    threat_color = {
        "LOW":      "#34D399",
        "MEDIUM":   "#FBBF24",
        "HIGH":     "#FB923C",
        "CRITICAL": "#F87171",
    }.get(threat_level, "#94A3B8")

    kpis = [
        (m1, "SPAM" if is_spam else "SAFE",   "ML Classification",  "ar-kpi-spam" if is_spam else "ar-kpi-safe"),
        (m2, f"{confidence:.1f}%",             "Model Confidence",   ""),
        (m3, f"{risk_score:.0f}/100",          "Threat Risk Score",  ""),
        (m4, threat_level,                     "Threat Level",       ""),
    ]
    for col, val, lbl, extra_cls in kpis:
        with col:
            with st.container(border=True):
                st.html(
                    f'<div class="ar-kpi-value {extra_cls}">{val}</div>'
                    f'<div class="ar-kpi-label">{lbl}</div>',
                )

    st.write("")

    # ── DETAIL COLUMNS ─────────────────────────────────────────────────────────
    det_col1, det_col2 = st.columns([1.2, 1.0], gap="large")

    with det_col1:
        with st.container(border=True):
            st.html('<p class="ar-section-heading">✉️ Message Content Details</p>')

            meta_rows = [
                ("Subject",  pack.get("subject") or "(No Subject)"),
                ("Model",    ml_data.get("model_name", "Naive Bayes")),
                ("Timestamp",pack.get("time", "Just now")),
            ]
            for key, val in meta_rows:
                st.html(
                    f'<div class="ar-meta-row"><span class="ar-meta-key">{key}</span><span>{val}</span></div>',
                )

            st.write("")
            st.html('<p class="ar-section-sub">Message Body Preview</p>')
            msg_text = pack.get("message", "")
            st.text_area("Body", value=msg_text, height=130, disabled=True, label_visibility="collapsed")

        st.write("")

        with st.container(border=True):
            st.html('<p class="ar-section-heading">🛡️ Actionable Security Recommendations</p>')
            recs = t_data.get("recommendations", [])
            if not recs:
                st.html(
                    '<div class="ar-rec">✓ No specific action needed. Regular email hygiene applies.</div>',
                )
            else:
                for rec in recs:
                    st.html(f'<div class="ar-rec">• {rec}</div>')

    with det_col2:
        with st.container(border=True):
            st.html('<p class="ar-section-heading">🔍 Detected Threat Indicators</p>')
            indicators = t_data.get("indicators", [])
            if not indicators:
                st.html(
                    '<div class="ar-rec">✓ Zero malicious threat indicators flagged.</div>',
                )
            else:
                for ind in indicators:
                    st.html(f'<div class="ar-indicator">⚠️ {ind}</div>')

        st.write("")

        with st.container(border=True):
            st.html('<p class="ar-section-heading">🌐 Embedded Links & Keywords</p>')
            urls = t_data.get("urls", [])
            if not urls:
                st.html(
                    '<p class="ar-section-sub">No hyperlinks detected in message.</p>',
                )
            else:
                for u in urls:
                    link_str = u if isinstance(u, str) else u.get("url", "")
                    st.html(f'<div class="ar-url">🔗 {link_str}</div>')

            keywords = t_data.get("keyword_matches", {})
            if keywords:
                st.write("")
                st.html('<p class="ar-section-sub">Triggered Keywords</p>')
                for cat, words in keywords.items():
                    st.html(
                        f'<div class="ar-indicator">🏷️ <strong>{cat}:</strong> {", ".join(words)}</div>',
                    )
            elif not urls:
                st.html(
                    '<p class="ar-section-sub">No flagged suspicious keywords.</p>',
                )
