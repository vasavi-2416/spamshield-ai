"""
SpamShield AI — Analytics & Security Insights
Premium cybersecurity SaaS UI — real data only.

Data sources (read-only, no modifications):
  - prediction_history  (manual analyses, per user_id)
  - gmail_scans         (Gmail inbox scans, per account_email — account-isolated)
  - Verified training dataset constants (clearly labelled, never mixed with live data)

Functionality: UNCHANGED. UI + layout only.
"""

import streamlit as st
import plotly.graph_objects as go
import textwrap
from config.settings import DEFAULT_USER
from gmail.oauth import credentials_from_dict
from gmail.gmail_client import get_gmail_profile_email
from database.database import (
    get_gmail_analytics_summary,
    get_gmail_trends,
    get_user_history_summary,
    get_analytics_summary,
    get_prediction_trend,
    get_model_usage,
    get_confidence_breakdown,
)
from components.charts import (
    render_classification_donut,
    render_threat_distribution_chart,
    render_trend_line_chart,
    render_threat_bars,
)

# ── VERIFIED TRAINING DATASET CONSTANTS (never mixed with live data) ──────────
_DS_TOTAL   = 5_572
_DS_HAM     = 4_825
_DS_SPAM    =   747
_DS_DUPES   =   415
_DS_MISSING =     0

_NB_METRICS = {"Accuracy": 96.62, "Precision": 98.98, "Recall": 74.05, "F1": 84.72}
_LR_METRICS = {"Accuracy": 95.84, "Precision": 98.89, "Recall": 67.94, "F1": 80.54}


# ─────────────────────────────────────────────────────────────────────────────
# SCOPED CSS
# ─────────────────────────────────────────────────────────────────────────────
def _inject_analytics_css():
    css = textwrap.dedent("""
    <style>
        /* ── Page header ─────────────────────────────── */
        .an-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 0 6px 0 !important;
            line-height: 1.15 !important;
        }
        .an-desc {
            font-size: 14px !important;
            color: #94A3B8 !important;
            font-weight: 400 !important;
            margin: 0 !important;
            line-height: 1.6 !important;
        }
        .an-divider {
            height: 1px;
            background: linear-gradient(
                90deg,
                rgba(124, 58, 237, 0.28) 0%,
                rgba(168, 85, 247, 0.06) 100%
            );
            margin: 20px 0 24px 0;
            border: none;
        }

        /* ── Section label ───────────────────────────── */
        .an-section-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            letter-spacing: 0.13em !important;
            text-transform: uppercase !important;
            color: #7C3AED !important;
            margin: 0 0 10px 0 !important;
        }

        /* ── Summary metric cards ────────────────────── */
        .an-metric-card {
            background: rgba(18, 14, 34, 0.72);
            border: 1px solid rgba(168, 85, 247, 0.17);
            border-radius: 12px;
            padding: 18px 14px 14px 14px;
            text-align: center;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .an-metric-card:hover {
            border-color: rgba(168, 85, 247, 0.36);
            box-shadow: 0 4px 18px rgba(124, 58, 237, 0.12);
        }
        .an-metric-value {
            font-size: 28px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            line-height: 1.1 !important;
        }
        .an-metric-safe  { color: #34D399 !important; }
        .an-metric-spam  { color: #F87171 !important; }
        .an-metric-warn  { color: #FB923C !important; }
        .an-metric-crit  { color: #EF4444 !important; }
        .an-metric-conf  { color: #818CF8 !important; }
        .an-metric-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            color: #475569 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.09em !important;
            margin-top: 4px !important;
        }
        .an-metric-sub {
            font-size: 11px !important;
            color: #334155 !important;
            margin-top: 3px !important;
        }

        /* ── Chart card ──────────────────────────────── */
        .an-card-title {
            font-size: 14px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 0 2px 0 !important;
        }
        .an-card-sub {
            font-size: 12px !important;
            color: #475569 !important;
            margin: 0 0 12px 0 !important;
        }

        /* ── Account / Gmail chip ─────────────────────── */
        .an-gmail-chip {
            display: inline-block;
            padding: 3px 12px;
            border-radius: 12px;
            background: rgba(124, 58, 237, 0.12);
            border: 1px solid rgba(168, 85, 247, 0.25);
            color: #C084FC;
            font-size: 12px;
            font-weight: 600;
        }
        .an-no-gmail-chip {
            display: inline-block;
            padding: 3px 12px;
            border-radius: 12px;
            background: rgba(71, 85, 105, 0.15);
            border: 1px solid rgba(100, 116, 139, 0.22);
            color: #64748B;
            font-size: 12px;
            font-weight: 600;
        }

        /* ── Gmail connect nudge ─────────────────────── */
        .an-nudge {
            background: rgba(124, 58, 237, 0.08);
            border: 1px solid rgba(168, 85, 247, 0.20);
            border-radius: 10px;
            padding: 12px 16px;
            color: #A78BFA;
            font-size: 13px;
            font-weight: 500;
            margin-bottom: 0;
        }

        /* ── Dataset section banner ──────────────────── */
        .an-ds-banner {
            background: rgba(37, 99, 235, 0.07);
            border: 1px solid rgba(59, 130, 246, 0.18);
            border-radius: 10px;
            padding: 10px 16px;
            color: #93C5FD;
            font-size: 12px;
            font-weight: 500;
            margin-bottom: 12px;
        }

        /* ── Empty state ─────────────────────────────── */
        .an-empty {
            text-align: center;
            padding: 36px 20px;
        }
        .an-empty-icon  { font-size: 36px; margin-bottom: 10px; }
        .an-empty-title {
            font-size: 14px;
            font-weight: 700;
            color: #475569;
            margin-bottom: 6px;
        }
        .an-empty-text  { font-size: 12px; color: #334155; }

        /* ── Model performance mini-table ────────────── */
        .an-model-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 6px 0;
            border-bottom: 1px solid rgba(168, 85, 247, 0.08);
            font-size: 13px;
        }
        .an-model-key   { color: #94A3B8; font-weight: 600; }
        .an-model-nb    { color: #A78BFA; font-weight: 700; }
        .an-model-lr    { color: #7DD3FC; font-weight: 700; }
        .an-model-badge {
            display: inline-block;
            padding: 1px 8px;
            border-radius: 8px;
            background: rgba(124, 58, 237, 0.15);
            border: 1px solid rgba(168, 85, 247, 0.28);
            color: #C084FC;
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }
    </style>
    """).strip()
    st.html(css)


# ─────────────────────────────────────────────────────────────────────────────
# HELPER — build a styled Plotly bar chart for model performance
# ─────────────────────────────────────────────────────────────────────────────
def _model_performance_chart() -> go.Figure:
    metrics   = ["Accuracy", "Precision", "Recall", "F1 Score"]
    nb_vals   = [96.62, 98.98, 74.05, 84.72]
    lr_vals   = [95.84, 98.89, 67.94, 80.54]

    fig = go.Figure(data=[
        go.Bar(name="Naive Bayes",          x=metrics, y=nb_vals,
               marker_color="#7C3AED", opacity=0.92),
        go.Bar(name="Logistic Regression",  x=metrics, y=lr_vals,
               marker_color="#2563EB", opacity=0.82),
    ])
    fig.update_layout(
        barmode="group",
        height=230,
        margin=dict(t=8, b=8, l=0, r=0),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94A3B8", size=11, family="Inter"),
        legend=dict(
            orientation="h", yanchor="bottom", y=1.02,
            xanchor="right", x=1,
            font=dict(size=11, color="#CBD5E1"),
        ),
        xaxis=dict(
            gridcolor="rgba(168,85,247,0.10)",
            tickfont=dict(size=11, color="#94A3B8"),
        ),
        yaxis=dict(
            gridcolor="rgba(168,85,247,0.10)",
            tickfont=dict(size=11, color="#94A3B8"),
            range=[60, 100],
        ),
    )
    return fig


def _source_bar_chart(manual_cnt: int, gmail_cnt: int) -> go.Figure:
    labels = ["Manual Analysis", "Gmail Scanner"]
    values = [manual_cnt, gmail_cnt]
    colors = ["#7DD3FC", "#C084FC"]
    fig = go.Figure(go.Bar(
        x=labels, y=values,
        marker=dict(color=colors, line=dict(width=0)),
        text=values,
        textposition="outside",
        textfont=dict(color="#CBD5E1", size=13),
    ))
    fig.update_layout(
        height=200,
        margin=dict(t=10, b=10, l=10, r=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94A3B8", size=11),
        xaxis=dict(tickfont=dict(size=12, color="#CBD5E1"), showgrid=False),
        yaxis=dict(gridcolor="rgba(168,85,247,0.10)", tickfont=dict(size=11, color="#94A3B8"), rangemode="tozero"),
        showlegend=False,
    )
    return fig


def _model_usage_bar(model_counts: list) -> go.Figure:
    """model_counts: list of {model_used: str, count: int}"""
    if not model_counts:
        model_counts = [{"model_used": "Naive Bayes", "count": 0}]
    labels = [r.get("model_used", "Unknown") for r in model_counts]
    values = [r.get("count", r.get("cnt", 0)) for r in model_counts]
    colors = ["#7C3AED", "#2563EB", "#10B981"]
    fig = go.Figure(go.Bar(
        y=labels, x=values,
        orientation="h",
        marker=dict(color=colors[:len(labels)], line=dict(width=0)),
        text=values,
        textposition="outside",
        textfont=dict(color="#CBD5E1", size=12),
    ))
    fig.update_layout(
        height=max(140, 60 * len(labels)),
        margin=dict(t=10, b=10, l=10, r=30),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94A3B8", size=11),
        xaxis=dict(gridcolor="rgba(168,85,247,0.10)", tickfont=dict(size=11, color="#94A3B8"), rangemode="tozero"),
        yaxis=dict(tickfont=dict(size=12, color="#CBD5E1"), autorange="reversed"),
        showlegend=False,
    )
    return fig


# ─────────────────────────────────────────────────────────────────────────────
# MAIN PAGE
# ─────────────────────────────────────────────────────────────────────────────
def render_analytics_page():
    _inject_analytics_css()

    user    = st.session_state.get("user", DEFAULT_USER)
    user_id = user.get("id", 2)

    # ── Resolve connected Gmail account (account-isolated) ───────────────────
    creds_dict      = st.session_state.get("gmail_credentials")
    connected_email = None
    if creds_dict:
        try:
            creds           = credentials_from_dict(creds_dict)
            connected_email = get_gmail_profile_email(creds)
        except Exception:
            connected_email = None

    # ── PAGE HEADER ──────────────────────────────────────────────────────────
    hdr_l, hdr_r = st.columns([3, 1.2])
    with hdr_l:
        st.html(
            '<p class="an-title">Analytics</p>'
            '<p class="an-desc">Security insights, prediction statistics, and model intelligence '
            'derived from real application data.</p>',
        )
    with hdr_r:
        st.write("")
        if connected_email:
            st.html(
                f'<div style="text-align:right; margin-top:6px;">'
                f'<span class="an-gmail-chip">✉️ {connected_email}</span>'
                f'</div>',
            )
        else:
            st.html(
                '<div style="text-align:right; margin-top:6px;">'
                '<span class="an-no-gmail-chip">Gmail — Not Connected</span>'
                '</div>',
            )

    # Time-range filter (above divider, right-aligned)
    _, tr_col = st.columns([3, 1.2])
    with tr_col:
        date_range = st.selectbox(
            "Time Horizon",
            options=["All Time", "Last 30 Days", "Last 7 Days"],
            label_visibility="collapsed",
            key="analytics_time_horizon",
        )

    st.html('<hr class="an-divider"/>')

    # ── FETCH ALL REAL DATA ──────────────────────────────────────────────────
    # A — Manual prediction history (user-scoped)
    manual_summary  = get_analytics_summary(user_id, date_range=date_range)
    manual_trend    = get_prediction_trend(user_id, date_range=date_range)
    model_usage     = get_model_usage(user_id, date_range=date_range)
    conf_data       = get_confidence_breakdown(user_id, date_range=date_range)

    man_total  = manual_summary.get("total", 0)
    man_safe   = manual_summary.get("safe_count", 0)
    man_spam   = manual_summary.get("spam_count", 0)
    man_high   = manual_summary.get("high_risk_count", 0)
    man_crit   = manual_summary.get("phish_count", 0)
    man_conf   = round(manual_summary.get("avg_confidence", 0.0), 1)

    # B — Gmail scans (account-isolated)
    gmail_metrics = {}
    gmail_trend   = []
    if connected_email:
        gmail_metrics = get_gmail_analytics_summary(
            account_email=connected_email, date_range=date_range
        )
        gmail_trend = get_gmail_trends(
            account_email=connected_email, date_range=date_range
        )
    has_gmail_data = bool(
        connected_email and gmail_metrics.get("total", 0) > 0
    )

    gm_total = gmail_metrics.get("total", 0)
    gm_safe  = gmail_metrics.get("safe_count", 0)
    gm_spam  = gmail_metrics.get("spam_count", 0)
    gm_low   = gmail_metrics.get("low_count", 0)
    gm_med   = gmail_metrics.get("medium_count", 0)
    gm_high  = gmail_metrics.get("high_count", 0)
    gm_crit  = gmail_metrics.get("critical_count", 0)
    gm_conf  = round(gmail_metrics.get("avg_confidence", 0.0), 1)

    # Combined totals (manual + gmail — for the top overview row)
    combined_total = man_total + gm_total
    combined_safe  = man_safe  + gm_safe
    combined_spam  = man_spam  + gm_spam
    combined_high  = man_high  + gm_high
    combined_crit  = man_crit  + gm_crit
    # Weighted average confidence
    if man_total > 0 and gm_total > 0:
        combined_conf = round(
            (man_conf * man_total + gm_conf * gm_total) / combined_total, 1
        )
    elif man_total > 0:
        combined_conf = man_conf
    elif gm_total > 0:
        combined_conf = gm_conf
    else:
        combined_conf = 0.0

    # ── SECTION 1: COMBINED OVERVIEW ─────────────────────────────────────────
    st.html('<p class="an-section-label">Overview — All Sources</p>')

    if combined_total == 0:
        st.html(
            '<div class="an-empty">'
            '<div class="an-empty-icon">📊</div>'
            '<div class="an-empty-title">No Analytics Data Yet</div>'
            '<div class="an-empty-text">Analyze a message in <strong>Analyze Message</strong> '
            'or scan your inbox in <strong>Gmail Scanner</strong> to generate analytics.</div>'
            '</div>',
        )
    else:
        ov1, ov2, ov3, ov4, ov5, ov6 = st.columns(6)
        overview_metrics = [
            (ov1, f"{combined_total:,}",  "",                "Total Analyzed",  f"Manual {man_total} + Gmail {gm_total}"),
            (ov2, f"{combined_safe:,}",   "an-metric-safe",  "Safe",            f"{round(combined_safe/combined_total*100,1) if combined_total else 0}% rate"),
            (ov3, f"{combined_spam:,}",   "an-metric-spam",  "Spam Detected",   f"{round(combined_spam/combined_total*100,1) if combined_total else 0}% rate"),
            (ov4, f"{combined_high:,}",   "an-metric-warn",  "High Risk",       "Threat level"),
            (ov5, f"{combined_crit:,}",   "an-metric-crit",  "Critical",        "Threat level"),
            (ov6, f"{combined_conf:.1f}%","an-metric-conf",  "Avg Confidence",  "ML certainty"),
        ]
        for col, val, val_cls, lbl, sub in overview_metrics:
            with col:
                st.html(
                    f'<div class="an-metric-card">'
                    f'<div class="an-metric-value {val_cls}">{val}</div>'
                    f'<div class="an-metric-label">{lbl}</div>'
                    f'<div class="an-metric-sub">{sub}</div>'
                    f'</div>',
                )

    st.write("")

    # ── SECTION 2: CLASSIFICATION + THREAT DISTRIBUTION ──────────────────────
    st.html('<p class="an-section-label">Classification & Threat Distribution</p>')
    row1_l, row1_r = st.columns(2, gap="medium")

    with row1_l:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Safe vs Spam Classification</p>'
                f'<p class="an-card-sub">{combined_total} total predictions across manual analysis and Gmail scanning.</p>',
            )
            if combined_total > 0:
                fig_class = render_classification_donut(
                    safe_cnt=combined_safe, spam_cnt=combined_spam
                )
                st.plotly_chart(fig_class, use_container_width=True, config={"displayModeBar": False})
            else:
                st.html(
                    '<div class="an-empty">'
                    '<div class="an-empty-icon">🍩</div>'
                    '<div class="an-empty-title">No Predictions Yet</div>'
                    '<div class="an-empty-text">Run a scan or analyze a message to populate this chart.</div>'
                    '</div>',
                )

    with row1_r:
        with st.container(border=True):
            # Threat distribution — Gmail scans have full threat fields
            # Manual predictions also store threat_level
            # Use combined: from manual (risk levels from prediction_history) + gmail
            manual_threat_low  = man_total - man_high - man_crit  # approximate
            manual_threat_low  = max(manual_threat_low, 0)
            combined_low  = manual_threat_low + gm_low
            combined_med  = gm_med   # manual doesn't have medium in summary
            combined_high2= man_high + gm_high
            combined_crit2= man_crit + gm_crit
            threat_total  = combined_low + combined_med + combined_high2 + combined_crit2

            st.html(
                '<p class="an-card-title">Threat Intelligence Severity</p>'
                f'<p class="an-card-sub">Distribution across LOW / MEDIUM / HIGH / CRITICAL risk tiers from {threat_total} analyzed records.</p>',
            )
            fig_threat = render_threat_distribution_chart(
                low_cnt=combined_low,
                med_cnt=combined_med,
                high_cnt=combined_high2,
                crit_cnt=combined_crit2,
            )
            st.plotly_chart(fig_threat, use_container_width=True, config={"displayModeBar": False})

    st.write("")

    # ── SECTION 3: CONFIDENCE + MODEL USAGE ──────────────────────────────────
    st.html('<p class="an-section-label">Confidence & Model Usage</p>')
    row2_l, row2_r = st.columns(2, gap="medium")

    with row2_l:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">ML Confidence Distribution</p>'
                '<p class="an-card-sub">Confidence values stored for each manual prediction record.</p>',
            )
            if conf_data:
                # Build histogram buckets from real data
                buckets = {
                    "50–60%": 0, "60–70%": 0, "70–80%": 0,
                    "80–90%": 0, "90–95%": 0, "95–100%": 0,
                }
                for rec in conf_data:
                    c = float(rec.get("confidence", 0))
                    if c < 60:    buckets["50–60%"] += 1
                    elif c < 70:  buckets["60–70%"] += 1
                    elif c < 80:  buckets["70–80%"] += 1
                    elif c < 90:  buckets["80–90%"] += 1
                    elif c < 95:  buckets["90–95%"] += 1
                    else:         buckets["95–100%"] += 1

                fig_conf = go.Figure(go.Bar(
                    x=list(buckets.keys()),
                    y=list(buckets.values()),
                    marker=dict(
                        color=["#475569", "#6366F1", "#818CF8", "#7C3AED", "#A855F7", "#C084FC"],
                        line=dict(width=0),
                    ),
                    text=list(buckets.values()),
                    textposition="outside",
                    textfont=dict(color="#CBD5E1", size=11),
                ))
                fig_conf.update_layout(
                    height=210,
                    margin=dict(t=10, b=10, l=0, r=0),
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#94A3B8", size=11),
                    xaxis=dict(tickfont=dict(size=11, color="#CBD5E1"), showgrid=False),
                    yaxis=dict(
                        gridcolor="rgba(168,85,247,0.10)",
                        tickfont=dict(size=11, color="#94A3B8"),
                        rangemode="tozero",
                    ),
                    showlegend=False,
                )
                st.plotly_chart(fig_conf, use_container_width=True, config={"displayModeBar": False})

                # Avg confidence stat
                avg_c = round(sum(float(r.get("confidence", 0)) for r in conf_data) / len(conf_data), 1)
                st.html(
                    f'<div style="text-align:center; margin-top:4px;">'
                    f'<span style="font-size:20px; font-weight:800; color:#818CF8;">{avg_c}%</span>'
                    f'<span style="font-size:11px; color:#475569; margin-left:6px; text-transform:uppercase; letter-spacing:0.08em;">Average Confidence</span>'
                    f'</div>',
                )
            else:
                st.html(
                    '<div class="an-empty">'
                    '<div class="an-empty-icon">📈</div>'
                    '<div class="an-empty-title">No Confidence Data</div>'
                    '<div class="an-empty-text">Analyze messages to generate confidence data.</div>'
                    '</div>',
                )

    with row2_r:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Model Usage</p>'
                '<p class="an-card-sub">Classifiers used across all manual prediction records.</p>',
            )
            if model_usage:
                fig_model = _model_usage_bar(model_usage)
                st.plotly_chart(fig_model, use_container_width=True, config={"displayModeBar": False})
            else:
                st.html(
                    '<div class="an-empty">'
                    '<div class="an-empty-icon">🤖</div>'
                    '<div class="an-empty-title">No Model Usage Data</div>'
                    '<div class="an-empty-text">Predictions have not been recorded yet.</div>'
                    '</div>',
                )

    st.write("")

    # ── SECTION 4: SOURCE DISTRIBUTION + TIME TREND ───────────────────────────
    st.html('<p class="an-section-label">Source Distribution & Activity Timeline</p>')
    row3_l, row3_r = st.columns(2, gap="medium")

    with row3_l:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Analysis by Source</p>'
                '<p class="an-card-sub">Manual message analysis vs Gmail mailbox scanning.</p>',
            )
            fig_src = _source_bar_chart(manual_cnt=man_total, gmail_cnt=gm_total)
            st.plotly_chart(fig_src, use_container_width=True, config={"displayModeBar": False})

    with row3_r:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Predictions Over Time</p>'
                '<p class="an-card-sub">Daily prediction volume from manual analysis records.</p>',
            )
            if manual_trend:
                fig_trend = render_trend_line_chart(manual_trend)
                st.plotly_chart(fig_trend, use_container_width=True, config={"displayModeBar": False})
            else:
                st.html(
                    '<div class="an-empty">'
                    '<div class="an-empty-icon">📅</div>'
                    '<div class="an-empty-title">No Timeline Data</div>'
                    '<div class="an-empty-text">Predict messages over multiple days to see trends.</div>'
                    '</div>',
                )

    st.write("")

    # ── SECTION 5: GMAIL-SPECIFIC ANALYTICS (account-isolated) ───────────────
    st.html('<p class="an-section-label">Gmail Analytics</p>')

    if not connected_email:
        st.html(
            '<div class="an-nudge">💡 Connect your Gmail account in '
            '<strong>Gmail Scanner</strong> to view account-specific inbox analytics.</div>',
        )
    elif not has_gmail_data:
        st.html(
            '<div class="an-nudge">✉️ Gmail account connected as '
            f'<strong>{connected_email}</strong> — no scan records found. '
            'Run a Gmail Scan to populate these analytics.</div>',
        )
    else:
        # Gmail KPI row
        gm1, gm2, gm3, gm4, gm5 = st.columns(5)
        gmail_kpis = [
            (gm1, f"{gm_total:,}",   "",               "Gmail Scanned",    connected_email[:28] if connected_email else ""),
            (gm2, f"{gm_safe:,}",    "an-metric-safe", "Safe",             f"{gmail_metrics.get('safe_rate', 0)}% rate"),
            (gm3, f"{gm_spam:,}",    "an-metric-spam", "Spam",             f"{gmail_metrics.get('spam_rate', 0)}% rate"),
            (gm4, f"{gm_high+gm_crit:,}", "an-metric-warn", "High + Critical", "Combined risk"),
            (gm5, f"{gm_conf:.1f}%", "an-metric-conf", "Avg Confidence",   "Gmail ML certainty"),
        ]
        for col, val, val_cls, lbl, sub in gmail_kpis:
            with col:
                st.html(
                    f'<div class="an-metric-card">'
                    f'<div class="an-metric-value {val_cls}">{val}</div>'
                    f'<div class="an-metric-label">{lbl}</div>'
                    f'<div class="an-metric-sub">{sub}</div>'
                    f'</div>',
                )

        st.write("")

        gm_row_l, gm_row_r = st.columns(2, gap="medium")
        with gm_row_l:
            with st.container(border=True):
                st.html(
                    '<p class="an-card-title">Gmail Classification Ratio</p>'
                    f'<p class="an-card-sub">Safe ({gm_safe}) vs Spam ({gm_spam}) across {gm_total} scanned messages for {connected_email}.</p>',
                )
                fig_gm_class = render_classification_donut(safe_cnt=gm_safe, spam_cnt=gm_spam)
                st.plotly_chart(fig_gm_class, use_container_width=True, config={"displayModeBar": False})

        with gm_row_r:
            with st.container(border=True):
                st.html(
                    '<p class="an-card-title">Gmail Threat Severity</p>'
                    f'<p class="an-card-sub">Threat tier distribution across {gm_total} scanned Gmail messages.</p>',
                )
                fig_gm_threat = render_threat_distribution_chart(
                    low_cnt=gm_low, med_cnt=gm_med,
                    high_cnt=gm_high, crit_cnt=gm_crit,
                )
                st.plotly_chart(fig_gm_threat, use_container_width=True, config={"displayModeBar": False})

        # Gmail timeline
        if gmail_trend:
            st.write("")
            with st.container(border=True):
                st.html(
                    '<p class="an-card-title">Gmail Scan Volume Timeline</p>'
                    f'<p class="an-card-sub">Daily scan activity for {connected_email}.</p>',
                )
                fig_gm_trend = render_trend_line_chart(gmail_trend)
                st.plotly_chart(fig_gm_trend, use_container_width=True, config={"displayModeBar": False})

    st.write("")

    # ── SECTION 6: TRAINING DATASET (clearly separated from live data) ────────
    st.html('<p class="an-section-label">Training Dataset</p>')
    st.html(
        '<div class="an-ds-banner">📁 The values below are from the verified training corpus '
        '<strong>mail_data(1).csv</strong> — these are not live Gmail or prediction statistics.</div>',
    )

    ds_row_l, ds_row_r = st.columns(2, gap="medium")

    with ds_row_l:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Dataset Composition</p>'
                '<p class="an-card-sub">Ground-truth SMS/email corpus used to train and evaluate ML classifiers.</p>',
            )

            # Dataset metric mini-row
            dm1, dm2, dm3, dm4, dm5 = st.columns(5)
            ds_vals = [
                (dm1, f"{_DS_TOTAL:,}", "Total"),
                (dm2, f"{_DS_HAM:,}",   "Ham"),
                (dm3, f"{_DS_SPAM:,}",  "Spam"),
                (dm4, f"{_DS_DUPES:,}", "Dupes"),
                (dm5, f"{_DS_MISSING}", "Missing"),
            ]
            for col, val, lbl in ds_vals:
                with col:
                    st.html(
                        f'<div style="text-align:center; padding:8px 4px;">'
                        f'<div style="font-size:18px; font-weight:800; color:#F8FAFC; line-height:1.1;">{val}</div>'
                        f'<div style="font-size:10px; font-weight:700; color:#475569; text-transform:uppercase; '
                        f'letter-spacing:0.08em; margin-top:3px;">{lbl}</div>'
                        f'</div>',
                    )

            st.write("")
            fig_ds = render_classification_donut(safe_cnt=_DS_HAM, spam_cnt=_DS_SPAM)
            st.plotly_chart(fig_ds, use_container_width=True, config={"displayModeBar": False})

    with ds_row_r:
        with st.container(border=True):
            st.html(
                '<p class="an-card-title">Model Performance Comparison</p>'
                '<p class="an-card-sub">Naive Bayes vs Logistic Regression — evaluated on 20% held-out test split.</p>',
            )

            # Compact metric rows before chart
            perf_rows = [
                ("Accuracy",  f"{_NB_METRICS['Accuracy']:.2f}%",  f"{_LR_METRICS['Accuracy']:.2f}%"),
                ("Precision", f"{_NB_METRICS['Precision']:.2f}%", f"{_LR_METRICS['Precision']:.2f}%"),
                ("Recall",    f"{_NB_METRICS['Recall']:.2f}%",    f"{_LR_METRICS['Recall']:.2f}%"),
                ("F1 Score",  f"{_NB_METRICS['F1']:.2f}%",        f"{_LR_METRICS['F1']:.2f}%"),
            ]
            # Header row
            h1, h2, h3 = st.columns([1.4, 1, 1])
            with h1: st.html('<div style="font-size:11px; font-weight:700; color:#475569; text-transform:uppercase; letter-spacing:0.08em;">Metric</div>')
            with h2: st.html('<div style="font-size:11px; font-weight:700; color:#A78BFA; text-transform:uppercase; letter-spacing:0.08em;">Naive Bayes ★</div>')
            with h3: st.html('<div style="font-size:11px; font-weight:700; color:#7DD3FC; text-transform:uppercase; letter-spacing:0.08em;">Logistic Reg.</div>')

            for metric, nb_val, lr_val in perf_rows:
                c1, c2, c3 = st.columns([1.4, 1, 1])
                with c1: st.html(f'<div class="an-model-row"><span class="an-model-key">{metric}</span></div>')
                with c2: st.html(f'<div class="an-model-row"><span class="an-model-nb">{nb_val}</span></div>')
                with c3: st.html(f'<div class="an-model-row"><span class="an-model-lr">{lr_val}</span></div>')

            st.write("")
            st.html(
                '<div style="text-align:center;">'
                '<span class="an-model-badge">★ Recommended: Naive Bayes</span>'
                '</div>',
            )

            st.write("")
            fig_perf = _model_performance_chart()
            st.plotly_chart(fig_perf, use_container_width=True, config={"displayModeBar": False})
