"""
SpamShield AI — Prediction History
Premium cybersecurity SaaS UI redesign.

Data sources (read-only, unchanged):
  - prediction_history  (Manual Analysis / Local / Gmail sources, per user_id)
  - gmail_scans         (Real Gmail messages, per account_email — account-isolated)

Functionality: UNCHANGED. UI only.
"""

import streamlit as st
import pandas as pd
import textwrap
from config.settings import DEFAULT_USER
from gmail.oauth import credentials_from_dict
from gmail.gmail_client import get_gmail_profile_email
from database.database import (
    get_gmail_scans,
    get_user_prediction_history,
    get_user_history_summary,
    clear_user_prediction_history,
)
from components.security_report import render_email_security_report


# ── SCOPED CSS ────────────────────────────────────────────────────────────────
def _inject_history_css():
    css = textwrap.dedent("""
    <style>
        /* ── Page header ────────────────────────────── */
        .ph-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 0 6px 0 !important;
            line-height: 1.15 !important;
        }
        .ph-desc {
            font-size: 14px !important;
            color: #94A3B8 !important;
            font-weight: 400 !important;
            margin: 0 !important;
            line-height: 1.6 !important;
        }
        .ph-divider {
            height: 1px;
            background: linear-gradient(
                90deg,
                rgba(124, 58, 237, 0.28) 0%,
                rgba(168, 85, 247, 0.06) 100%
            );
            margin: 20px 0 24px 0;
            border: none;
        }

        /* ── Section label ──────────────────────────── */
        .ph-section-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            letter-spacing: 0.13em !important;
            text-transform: uppercase !important;
            color: #7C3AED !important;
            margin: 0 0 10px 0 !important;
        }

        /* ── Summary metric cards ───────────────────── */
        .ph-metric-card {
            background: rgba(18, 14, 34, 0.72);
            border: 1px solid rgba(168, 85, 247, 0.18);
            border-radius: 12px;
            padding: 18px 16px 14px 16px;
            text-align: center;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .ph-metric-card:hover {
            border-color: rgba(168, 85, 247, 0.36);
            box-shadow: 0 4px 20px rgba(124, 58, 237, 0.12);
        }
        .ph-metric-value {
            font-size: 30px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            line-height: 1.1 !important;
        }
        .ph-metric-value-safe  { color: #34D399 !important; }
        .ph-metric-value-spam  { color: #F87171 !important; }
        .ph-metric-value-conf  { color: #818CF8 !important; }
        .ph-metric-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            color: #475569 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.09em !important;
            margin-top: 4px !important;
        }

        /* ── Filter bar ─────────────────────────────── */
        .ph-filter-label {
            font-size: 11px !important;
            font-weight: 600 !important;
            color: #64748B !important;
            text-transform: uppercase !important;
            letter-spacing: 0.08em !important;
            margin: 0 0 5px 0 !important;
        }

        /* ── Table section ──────────────────────────── */
        .ph-table-title {
            font-size: 16px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 0 2px 0 !important;
        }
        .ph-table-sub {
            font-size: 12px !important;
            color: #475569 !important;
            margin: 0 0 14px 0 !important;
        }

        /* ── Source / result badges ─────────────────── */
        .ph-badge-gmail {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            background: rgba(124, 58, 237, 0.15);
            border: 1px solid rgba(168, 85, 247, 0.30);
            color: #C084FC;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.03em;
        }
        .ph-badge-manual {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            background: rgba(56, 189, 248, 0.10);
            border: 1px solid rgba(56, 189, 248, 0.26);
            color: #7DD3FC;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.03em;
        }
        .ph-badge-safe {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.28);
            color: #34D399;
            font-size: 11px;
            font-weight: 700;
        }
        .ph-badge-spam {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.28);
            color: #F87171;
            font-size: 11px;
            font-weight: 700;
        }

        /* ── Threat level colours in table cells ────── */
        .ph-tl-low      { color: #34D399; font-weight: 600; }
        .ph-tl-medium   { color: #FBBF24; font-weight: 600; }
        .ph-tl-high     { color: #FB923C; font-weight: 600; }
        .ph-tl-critical { color: #F87171; font-weight: 700; }

        /* ── Detail / inspect panel ─────────────────── */
        .ph-inspect-heading {
            font-size: 15px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 0 4px 0 !important;
        }
        .ph-inspect-sub {
            font-size: 12px !important;
            color: #475569 !important;
            margin: 0 0 12px 0 !important;
        }

        /* ── Account status chip ─────────────────────── */
        .ph-account-chip {
            display: inline-block;
            padding: 3px 12px;
            border-radius: 12px;
            background: rgba(124, 58, 237, 0.12);
            border: 1px solid rgba(168, 85, 247, 0.25);
            color: #C084FC;
            font-size: 12px;
            font-weight: 600;
        }
        .ph-no-account-chip {
            display: inline-block;
            padding: 3px 12px;
            border-radius: 12px;
            background: rgba(71, 85, 105, 0.18);
            border: 1px solid rgba(100, 116, 139, 0.25);
            color: #64748B;
            font-size: 12px;
            font-weight: 600;
        }

        /* ── Empty state ─────────────────────────────── */
        .ph-empty {
            text-align: center;
            padding: 52px 24px;
        }
        .ph-empty-icon  { font-size: 42px; margin-bottom: 14px; }
        .ph-empty-title {
            font-size: 16px;
            font-weight: 700;
            color: #475569;
            margin-bottom: 8px;
        }
        .ph-empty-text  {
            font-size: 13px;
            color: #334155;
            line-height: 1.6;
        }

        /* ── Danger zone ─────────────────────────────── */
        .ph-danger-label {
            font-size: 11px !important;
            color: #EF4444 !important;
            font-weight: 700 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.1em !important;
        }
    </style>
    """).strip()
    st.html(css)


# ── HELPERS ───────────────────────────────────────────────────────────────────

def _is_spam_pred(pred: str) -> bool:
    p = pred.upper()
    return "SPAM" in p and "NOT" not in p

def _threat_color_cls(level: str) -> str:
    mapping = {
        "LOW": "ph-tl-low",
        "MEDIUM": "ph-tl-medium",
        "HIGH": "ph-tl-high",
        "CRITICAL": "ph-tl-critical",
    }
    return mapping.get(level.upper(), "ph-tl-low")


# ── MAIN PAGE ─────────────────────────────────────────────────────────────────

def render_history_page():
    _inject_history_css()

    user    = st.session_state.get("user", DEFAULT_USER)
    user_id = user.get("id", 2)

    # ── Resolve connected Gmail account (account-isolated) ──────────────────
    creds_dict      = st.session_state.get("gmail_credentials")
    connected_email = None
    if creds_dict:
        try:
            creds           = credentials_from_dict(creds_dict)
            connected_email = get_gmail_profile_email(creds)
        except Exception:
            connected_email = None

    # ── PAGE HEADER ──────────────────────────────────────────────────────────
    hdr_left, hdr_right = st.columns([3.5, 1.5])
    with hdr_left:
        st.html(
            '<p class="ph-title">Prediction History</p>'
            '<p class="ph-desc">'
            'Search, filter, and inspect detailed security reports for all analyzed emails.'
            '</p>',
        )
    with hdr_right:
        # Connected Gmail chip — purely informational, no logic change
        st.write("")
        if connected_email:
            st.html(
                f'<div style="text-align:right; margin-top:6px;">'
                f'<span class="ph-account-chip" style="max-width:220px; display:inline-block; '
                f'overflow:hidden; text-overflow:ellipsis; white-space:nowrap; vertical-align:middle;" '
                f'title="{connected_email}">✉️ {connected_email}</span>'
                f'</div>',
            )
        else:
            st.html(
                '<div style="text-align:right; margin-top:6px;">'
                '<span class="ph-no-account-chip">Gmail — Not Connected</span>'
                '</div>',
            )


    st.html('<hr class="ph-divider"/>')

    # ── SUMMARY METRICS (from real DB — get_user_history_summary) ─────────────
    summary = get_user_history_summary(user_id)
    total_all   = summary.get("total", 0)
    safe_all    = summary.get("safe_count", 0)
    spam_all    = summary.get("spam_count", 0)
    avg_conf_all= summary.get("avg_confidence", 0.0)

    # Also count Gmail scans for this connected account
    gmail_total = 0
    if connected_email:
        from database.database import count_gmail_scans
        gmail_total = count_gmail_scans(account_email=connected_email)

    st.html('<p class="ph-section-label">Summary</p>')

    mc1, mc2, mc3, mc4, mc5 = st.columns(5)
    metrics_def = [
        (mc1, str(total_all),    "ph-metric-value",      "Manual Predictions"),
        (mc2, str(safe_all),     "ph-metric-value-safe",  "Safe / Legitimate"),
        (mc3, str(spam_all),     "ph-metric-value-spam",  "Spam Detected"),
        (mc4, f"{avg_conf_all:.1f}%", "ph-metric-value-conf","Avg Confidence"),
        (mc5, str(gmail_total),  "ph-metric-value",       "Gmail Records"),
    ]
    for col, val, val_cls, lbl in metrics_def:
        with col:
            st.html(
                f'<div class="ph-metric-card">'
                f'<div class="ph-metric-value {val_cls}">{val}</div>'
                f'<div class="ph-metric-label">{lbl}</div>'
                f'</div>',
            )

    st.write("")

    # ── FILTER / SEARCH BAR ──────────────────────────────────────────────────
    st.html('<p class="ph-section-label">Filters</p>')
    with st.container(border=True):
        f1, f2, f3, f4, f5 = st.columns([2.5, 1.1, 1.1, 1.1, 1.2])

        with f1:
            search_query = st.text_input(
                "search_ph",
                placeholder="🔍  Search by sender, subject, or keyword…",
                label_visibility="collapsed",
                key="ph_search",
            )
        with f2:
            source_mode = st.selectbox(
                "Source",
                options=["All Sources", "Manual Analysis", "Gmail Inboxes"],
                index=0,
                label_visibility="collapsed",
                key="ph_source",
            )
        with f3:
            res_filter = st.selectbox(
                "Classification",
                options=["All Results", "Safe", "Spam"],
                label_visibility="collapsed",
                key="ph_result",
            )
        with f4:
            threat_filter = st.selectbox(
                "Threat Level",
                options=["All Threats", "Low", "Medium", "High", "Critical"],
                label_visibility="collapsed",
                key="ph_threat",
            )
        with f5:
            sort_order = st.selectbox(
                "Sort",
                options=["Newest First", "Oldest First", "Highest Risk", "Highest Confidence"],
                label_visibility="collapsed",
                key="ph_sort",
            )

    # Map controls → query args
    sort_key = {
        "Oldest First":       "oldest",
        "Highest Risk":       "highest_risk",
        "Highest Confidence": "highest_confidence",
    }.get(sort_order, "newest")

    clean_res    = None if res_filter    == "All Results" else res_filter.upper()
    clean_threat = None if threat_filter == "All Threats"  else threat_filter.upper()

    # ── QUERY RECORDS ────────────────────────────────────────────────────────
    records: list = []

    # A. Gmail Scans — account-isolated by connected_email
    if source_mode in ("Gmail Inboxes", "All Sources"):
        if connected_email:
            gmail_rows = get_gmail_scans(
                account_email=connected_email,
                filter_result=clean_res,
                threat_level=clean_threat,
                search=search_query,
                sort_by=sort_key,
                limit=200,
            )
            for g in gmail_rows:
                g["_source_type"] = "Gmail"
                records.append(g)

    # B. Manual / Local predictions — scoped to user_id
    if source_mode in ("Manual Analysis", "All Sources"):
        manual_rows = get_user_prediction_history(
            user_id=user_id,
            search=search_query,
            filter_result=clean_res,
            limit=200,
        )
        for m in manual_rows:
            pred_raw  = (m.get("prediction") or "SAFE").upper()
            # Threat-level filter (not natively supported by get_user_prediction_history)
            tl = (m.get("threat_level") or "LOW").upper()
            if clean_threat and tl != clean_threat:
                continue
            adapted = {
                "id":            m.get("id"),
                "received_at":   m.get("timestamp"),
                "sender":        m.get("sender") or "",
                "recipient":     user.get("email", ""),
                "subject":       m.get("subject") or "",
                "ml_prediction": pred_raw,
                "ml_confidence": float(m.get("confidence") or 0.0),
                "risk_score":    float(m.get("risk_score") or 0.0),
                "threat_level":  tl,
                "model_used":    m.get("model_used") or "Naive Bayes",
                "body_text":     m.get("message") or "",
                "snippet":       (m.get("message") or "")[:120],
                "labels":        ["Manual"],
                # Threat detail fields — empty for manual unless stored
                "suspicious_urls":        [],
                "suspicious_keywords":    [],
                "urgency_indicators":     [],
                "phishing_indicators":    [],
                "recommendations":        [],
                "_source_type":           "Manual",
            }
            records.append(adapted)

    # ── COMPUTED STATS for filtered set ──────────────────────────────────────
    total_filtered = len(records)
    safe_filtered  = sum(1 for r in records if not _is_spam_pred(str(r.get("ml_prediction", ""))))
    spam_filtered  = total_filtered - safe_filtered

    st.write("")

    # ── RECORDS TABLE ────────────────────────────────────────────────────────
    st.html('<p class="ph-section-label">Prediction Records</p>')
    with st.container(border=True):
        st.html(
            f'<p class="ph-table-title">Audit Records</p>'
            f'<p class="ph-table-sub">'
            f'{total_filtered} record{"s" if total_filtered != 1 else ""} matching current filters'
            f' &nbsp;·&nbsp; {safe_filtered} safe &nbsp;·&nbsp; {spam_filtered} spam'
            f'</p>',
        )

        if not records:
            _empty = (
                "Gmail account not connected"
                if source_mode == "Gmail Inboxes" and not connected_email
                else "No predictions match your current filters"
            )
            _action = (
                "Connect your Gmail account in **Gmail Scanner** to load inbox records."
                if source_mode == "Gmail Inboxes" and not connected_email
                else "Try adjusting filters, or analyze a message in **Analyze Message**."
            )
            st.html(
                f'<div class="ph-empty">'
                f'<div class="ph-empty-icon">📭</div>'
                f'<div class="ph-empty-title">{_empty}</div>'
                f'<div class="ph-empty-text">{_action}</div>'
                f'</div>',
            )
        else:
            # Build clean DataFrame — no raw HTML in cells
            table_rows = []
            for r in records:
                ts     = str(r.get("received_at") or "")[:16] or "—"
                src    = r.get("_source_type", "Manual")
                sender = (r.get("sender") or "—")[:35]
                subj   = (r.get("subject") or r.get("snippet") or "")[:50] or "—"
                pred   = str(r.get("ml_prediction") or "SAFE").upper()
                result = "✅ SAFE" if not _is_spam_pred(pred) else "🚨 SPAM"
                conf_v = r.get("ml_confidence")
                conf   = f"{float(conf_v):.1f}%" if conf_v is not None else "N/A"
                risk_v = r.get("risk_score")
                risk   = f"{float(risk_v):.0f}/100" if risk_v is not None else "N/A"
                tl     = (r.get("threat_level") or "LOW").upper()
                model  = r.get("model_used") or "—"

                table_rows.append({
                    "Date":         ts,
                    "Source":       src,
                    "Sender":       sender,
                    "Subject / Message": subj,
                    "Result":       result,
                    "Confidence":   conf,
                    "Risk":         risk,
                    "Threat Level": tl,
                    "Model":        model,
                })

            df = pd.DataFrame(table_rows)
            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True,
                height=min(42 + len(df) * 35, 440),
                column_config={
                    "Date":              st.column_config.TextColumn("Date",            width="small"),
                    "Source":            st.column_config.TextColumn("Source",          width="small"),
                    "Sender":            st.column_config.TextColumn("Sender",          width="medium"),
                    "Subject / Message": st.column_config.TextColumn("Subject / Message", width="large"),
                    "Result":            st.column_config.TextColumn("Result",          width="small"),
                    "Confidence":        st.column_config.TextColumn("Confidence",      width="small"),
                    "Risk":              st.column_config.TextColumn("Risk",            width="small"),
                    "Threat Level":      st.column_config.TextColumn("Threat Level",    width="small"),
                    "Model":             st.column_config.TextColumn("Model",           width="medium"),
                },
            )

    st.write("")

    # ── DETAIL INSPECTOR ─────────────────────────────────────────────────────
    if records:
        st.html('<p class="ph-section-label">Detailed Analysis</p>')
        with st.container(border=True):
            st.html(
                '<p class="ph-inspect-heading">Inspect Email Security Report</p>'
                '<p class="ph-inspect-sub">Select a record to view the full ML classification and Threat Intelligence breakdown.</p>',
            )

            # Build a readable label for each record
            def _record_label(r: dict) -> str:
                rid   = r.get("id", "?")
                src   = r.get("_source_type", "Manual")
                subj  = (r.get("subject") or r.get("snippet") or "")[:40] or "(no subject)"
                sndr  = (r.get("sender") or "")[:28]
                return f"#{rid}  [{src}]  {subj}  — {sndr}" if sndr else f"#{rid}  [{src}]  {subj}"

            choice_map = {_record_label(r): r for r in records}

            selected_label = st.selectbox(
                "Pick a record",
                list(choice_map.keys()),
                key="ph_select_record",
                label_visibility="collapsed",
            )

            if selected_label:
                selected_record = choice_map[selected_label]
                with st.expander("📄 Open Detailed Security Report", expanded=False):
                    render_email_security_report(selected_record, show_back_button=False)

    # ── DATA MANAGEMENT ──────────────────────────────────────────────────────
    st.write("")
    with st.container(border=True):
        st.html('<p class="ph-section-label">Data Management</p>')
        dm_col1, dm_col2 = st.columns([3, 1])
        with dm_col1:
            st.html(
                '<span class="ph-danger-label">⚠ Danger Zone</span>'
                '<br><span style="font-size:12px; color:#475569;">'
                'Permanently removes all manual prediction records for this user from the local database. '
                'Gmail scan records are not affected.</span>',
            )
        with dm_col2:
            if st.button("Clear Manual History 🗑️", type="secondary", use_container_width=True, key="ph_clear_btn"):
                if st.session_state.get("ph_confirm_clear"):
                    count = clear_user_prediction_history(user_id)
                    st.success(f"✓ Cleared {count} manual history records.")
                    st.session_state["ph_confirm_clear"] = False
                    st.rerun()
                else:
                    st.session_state["ph_confirm_clear"] = True
                    st.warning("⚠️ Click again to confirm deletion of all manual prediction records.")
