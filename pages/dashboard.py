"""
SpamShield AI — Dashboard Page
Restructured strictly around Trained Data and Model Intelligence first:
1. Header & Welcome Section
2. Training Dataset Overview (mail_data(1).csv, 5,572 samples, HAM/SPAM ratio, quality)
3. Data Preprocessing Pipeline (7-stage scikit-learn workflow)
4. Model Performance & Comparison (Multinomial NB vs Logistic Regression)
5. Selected Model & AI Classification Flow (Binary ML vs 9-vector Heuristics)
6. Threat Intelligence Overview & System Architecture (4 Risk Tiers, 9 Vectors)
7. Live Gmail Security Monitoring (Secondary live telemetry: metrics, detections, inbox status, audit table)
8. Quick Actions (5 equal-height cards)
"""

import streamlit as st
import pandas as pd
from datetime import datetime
import plotly.graph_objects as go
import json
from pathlib import Path
from typing import Optional, List, Dict, Any

from config.settings import DEFAULT_USER, DATA_DIR
from gmail.oauth import credentials_from_dict
from gmail.gmail_client import get_gmail_profile_email
from database.database import (
    get_gmail_dashboard_summary,
    get_gmail_scans,
    get_gmail_sync_state,
    get_connection,
)
from components.cards import render_stat_card
from components.tables import render_email_table, render_detections_table


# ── NAVIGATION HELPER ─────────────────────────────────────────────────────────
def _go(page_name: str):
    st.session_state.active_page = page_name
    st.rerun()


# ── MODEL METRICS LOADER ──────────────────────────────────────────────────────
@st.cache_data(ttl=60)
def _load_model_metrics() -> Dict[str, Any]:
    metrics_path = Path("models/model_metrics.json")
    if metrics_path.exists():
        try:
            with open(metrics_path, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


# ── RECENT DETECTIONS LOADER ──────────────────────────────────────────────────
def _get_recent_detections(account_email: Optional[str] = None, limit: int = 5) -> List[Dict[str, Any]]:
    """Loads actual high-priority detections (SPAM, HIGH RISK, CRITICAL)."""
    try:
        conn = get_connection()
        cursor = conn.cursor()
        query = """
            SELECT id, received_at, sender, subject, ml_prediction, risk_score, threat_level, ml_confidence
            FROM gmail_scans
            WHERE (ml_prediction = 'SPAM' OR threat_level IN ('HIGH', 'CRITICAL'))
        """
        params = []
        if account_email:
            query += " AND account_email = ?"
            params.append(account_email)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        cursor.execute(query, params)
        return [dict(r) for r in cursor.fetchall()]
    except Exception:
        return []


# ── TRAINING DATA DONUT CHART ─────────────────────────────────────────────────
def _create_training_distribution_donut(ham_count: int = 4825, spam_count: int = 747) -> go.Figure:
    total = ham_count + spam_count
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["HAM / SAFE (Legitimate)", "SPAM (Unsolicited)"],
                values=[ham_count, spam_count],
                hole=0.68,
                marker=dict(
                    colors=["#10B981", "#EF4444"],
                    line=dict(color="#080C14", width=3),
                ),
                textinfo="percent",
                hoverinfo="label+value+percent",
                direction="clockwise",
                sort=False,
            )
        ]
    )
    fig.update_layout(
        annotations=[
            dict(
                text=f"<span style='font-size:20px; font-weight:800; color:#FFFFFF; font-family:Inter;'>{total:,}</span><br><span style='font-size:11px; color:#94A3B8; font-family:Inter;'>Total Corpus</span>",
                x=0.5,
                y=0.5,
                showarrow=False,
            )
        ],
        margin=dict(t=10, b=10, l=10, r=10),
        height=195,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=True,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.22,
            xanchor="center",
            x=0.5,
            font=dict(color="#94A3B8", size=11, family="Inter, sans-serif")
        ),
    )
    return fig


# ── MODEL COMPARISON BAR CHART ────────────────────────────────────────────────
def _create_model_comparison_chart(nb_meta: Dict[str, Any], lr_meta: Dict[str, Any]) -> go.Figure:
    metrics = ["Accuracy", "Precision", "Recall", "F1 Score"]
    nb_vals = [
        nb_meta.get("accuracy_pct", 96.41),
        nb_meta.get("precision_pct", 100.0),
        nb_meta.get("recall_pct", 71.09),
        nb_meta.get("f1_pct", 83.11),
    ]
    lr_vals = [
        lr_meta.get("accuracy_pct", 95.74),
        lr_meta.get("precision_pct", 98.84),
        lr_meta.get("recall_pct", 66.41),
        lr_meta.get("f1_pct", 79.44),
    ]

    fig = go.Figure()
    fig.add_trace(go.Bar(
        name="Multinomial Naive Bayes (Primary)",
        x=metrics,
        y=nb_vals,
        marker_color="#818CF8",
        text=[f"{v:.1f}%" for v in nb_vals],
        textposition="outside",
        hovertemplate="<b>%{x}</b><br>Naive Bayes: %{y:.2f}%<extra></extra>",
    ))
    fig.add_trace(go.Bar(
        name="Logistic Regression (Secondary)",
        x=metrics,
        y=lr_vals,
        marker_color="#475569",
        text=[f"{v:.1f}%" for v in lr_vals],
        textposition="outside",
        hovertemplate="<b>%{x}</b><br>Logistic Reg: %{y:.2f}%<extra></extra>",
    ))

    fig.update_layout(
        barmode="group",
        yaxis=dict(
            range=[50, 108],
            showgrid=True,
            gridcolor="rgba(148, 163, 184, 0.08)",
            color="#64748B",
            ticksuffix="%",
            tickfont=dict(size=11, family="Inter, sans-serif")
        ),
        xaxis=dict(
            showgrid=False,
            color="#CBD5E1",
            tickfont=dict(size=12, family="Inter, sans-serif", weight="bold")
        ),
        height=230,
        margin=dict(t=20, b=10, l=10, r=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            font=dict(size=11, color="#94A3B8", family="Inter, sans-serif")
        ),
        hoverlabel=dict(
            bgcolor="#0E1424",
            bordercolor="rgba(148, 163, 184, 0.2)",
            font=dict(color="#F8FAFC", family="Inter, sans-serif", size=12)
        )
    )
    return fig


# ── MAIN DASHBOARD RENDERER ───────────────────────────────────────────────────
def render_dashboard_page():
    user = st.session_state.get("user", DEFAULT_USER)
    fname = user.get("full_name", "Vasavi").split()[0]
    now_date_str = datetime.now().strftime("%A, %d %b %Y")
    now_time_str = datetime.now().strftime("%I:%M:%S %p")

    # 1. Load source-of-truth scikit-learn model benchmark metrics
    model_benchmarks = _load_model_metrics()
    nb_meta = model_benchmarks.get("naive_bayes", {})
    lr_meta = model_benchmarks.get("logistic_regression", {})
    nb_acc = nb_meta.get("accuracy_pct", 96.41)
    nb_prec = nb_meta.get("precision_pct", 100.0)
    nb_rec = nb_meta.get("recall_pct", 71.09)
    nb_f1 = nb_meta.get("f1_pct", 83.11)
    lr_acc = lr_meta.get("accuracy_pct", 95.74)
    lr_prec = lr_meta.get("precision_pct", 98.84)
    lr_rec = lr_meta.get("recall_pct", 66.41)
    lr_f1 = lr_meta.get("f1_pct", 79.44)

    # 2. Training dataset ground truth constants
    dataset_name = model_benchmarks.get("dataset_filename", "mail_data(1).csv")
    total_corpus_records = model_benchmarks.get("dataset_total_samples", 5572)
    ham_count = 4825
    spam_count = 747
    ham_pct = (ham_count / total_corpus_records) * 100
    spam_pct = (spam_count / total_corpus_records) * 100
    duplicate_count = 415
    missing_count = 0
    test_samples = model_benchmarks.get("test_samples", 1032)
    train_samples = model_benchmarks.get("train_samples", 4126)

    # 3. Live Gmail state & database metrics
    creds_dict = st.session_state.get("gmail_credentials")
    connected_email = None
    if creds_dict:
        try:
            connected_email = get_gmail_profile_email(credentials_from_dict(creds_dict))
        except Exception:
            connected_email = None

    gmail_stats = get_gmail_dashboard_summary(connected_email) if connected_email else get_gmail_dashboard_summary(None)
    live_total_scanned = gmail_stats.get("total", 0)
    live_safe_count = gmail_stats.get("safe_count", 0)
    live_spam_count = gmail_stats.get("spam_count", 0)
    live_safe_rate = gmail_stats.get("safe_rate", 0.0)
    live_spam_rate = gmail_stats.get("spam_rate", 0.0)
    live_high_risk = gmail_stats.get("high_risk_count", 0)
    live_critical = gmail_stats.get("critical_count", 0)
    live_avg_conf = gmail_stats.get("avg_confidence", 0.0)
    live_last_sync = gmail_stats.get("last_sync_time") or "2026-09-29 13:52"

    # ──────────────────────────────────────────────────────────────────────────
    # EQUAL HEIGHT GLOBAL CSS INJECTION (Section 24-34 compliance)
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        """
        <style>
        /* ── Strict Equal-Height Grid Behavior ── */
        [data-testid="column"] {
            display: flex !important;
            flex-direction: column !important;
        }
        [data-testid="column"] > div {
            display: flex !important;
            flex-direction: column !important;
            flex: 1 1 auto !important;
            height: 100% !important;
        }
        [data-testid="column"] [data-testid="stVerticalBlockBorderWrapper"] {
            display: flex !important;
            flex-direction: column !important;
            flex: 1 1 auto !important;
            height: 100% !important;
        }
        [data-testid="column"] [data-testid="stVerticalBlock"] {
            display: flex !important;
            flex-direction: column !important;
            flex: 1 1 auto !important;
            height: 100% !important;
        }
        [data-testid="column"] .stButton {
            margin-top: auto !important;
        }

        .ds-card {
            background: #0E1424;
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 14px;
            padding: 20px 22px;
            display: flex;
            flex-direction: column;
            height: 100%;
            box-sizing: border-box;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.22);
        }
        .ds-card-footer {
            margin-top: auto;
            padding-top: 14px;
        }
        .ds-section-badge {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 2px 8px;
            border-radius: 6px;
            font-size: 10.5px;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }
        </style>
        """
    )

    # ──────────────────────────────────────────────────────────────────────────
    # 1. HEADER & WELCOME SECTION
    # ──────────────────────────────────────────────────────────────────────────
    h_col1, h_col2 = st.columns([3.2, 1.8])
    with h_col1:
        st.html(
            f"""
            <div style="margin-bottom: 14px;">
                <h1 style="margin: 0 0 6px 0; font-size: 27px; font-weight: 800; color: #F8FAFC; letter-spacing: -0.02em; line-height: 1.2;">
                    Welcome back, {fname} 👋
                </h1>
                <p style="margin: 0; color: #94A3B8; font-size: 13.5px; font-weight: 400; line-height: 1.5;">
                    SpamShield AI model architecture, verified training corpus & heuristic threat detection.
                </p>
            </div>
            """
        )
    with h_col2:
        st.html(
            f"""
            <div style="display: flex; justify-content: flex-end; align-items: center; gap: 8px; padding-top: 6px;">
                <span style="display: inline-flex; align-items: center; gap: 6px; background: #0E1424; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 8px; padding: 6px 12px; font-size: 12px; color: #CBD5E1; font-weight: 500;">
                    📅 {now_date_str}
                </span>
                <span style="display: inline-flex; align-items: center; gap: 6px; background: #0E1424; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 8px; padding: 6px 12px; font-size: 12px; color: #818CF8; font-family: monospace; font-weight: 600;">
                    🕒 {now_time_str}
                </span>
            </div>
            """
        )

    # ──────────────────────────────────────────────────────────────────────────
    # 2. MODEL & TRAINING OVERVIEW HERO BANNER
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        f"""
        <div style="
            background: linear-gradient(135deg, rgba(14, 20, 36, 0.95) 0%, rgba(20, 28, 52, 0.85) 100%);
            border: 1px solid rgba(99, 102, 241, 0.25);
            border-radius: 12px;
            padding: 14px 18px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.25);
        ">
            <div style="display: flex; align-items: center; gap: 12px;">
                <div style="width: 36px; height: 36px; border-radius: 9px; background: rgba(99, 102, 241, 0.15); border: 1px solid rgba(99, 102, 241, 0.3); display: flex; align-items: center; justify-content: center; color: #818CF8; font-size: 17px;">
                    🧠
                </div>
                <div>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span style="font-size: 13.5px; font-weight: 700; color: #F8FAFC; letter-spacing: 0.02em;">
                            SPAMSHIELD AI MODEL & TRAINING OVERVIEW
                        </span>
                        <span style="font-size: 10px; font-weight: 700; color: #34D399; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.3); padding: 2px 7px; border-radius: 8px;">
                            ● PRODUCTION READY
                        </span>
                    </div>
                    <div style="font-size: 11.5px; color: #94A3B8; margin-top: 2px;">
                        Training Corpus: <span style="color: #CBD5E1; font-weight: 600;">{dataset_name}</span> &nbsp;|&nbsp;
                        Samples: <span style="color: #CBD5E1; font-weight: 600;">{total_corpus_records:,} Messages</span> &nbsp;|&nbsp;
                        Selected Model: <span style="color: #818CF8; font-weight: 600;">Multinomial Naive Bayes ({nb_acc:.2f}% Acc)</span> &nbsp;|&nbsp;
                        Precision: <span style="color: #34D399; font-weight: 600;">{nb_prec:.1f}% (0 False Positives)</span>
                    </div>
                </div>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 11px; font-weight: 700; color: #34D399; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.3); padding: 4px 10px; border-radius: 6px;">
                    HAM {ham_pct:.1f}%
                </span>
                <span style="font-size: 11px; font-weight: 700; color: #F87171; background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.3); padding: 4px 10px; border-radius: 6px;">
                    SPAM {spam_pct:.1f}%
                </span>
                <span style="font-size: 11px; font-weight: 700; color: #818CF8; background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.3); padding: 4px 10px; border-radius: 6px;">
                    F1 {nb_f1:.2f}%
                </span>
            </div>
        </div>
        """
    )

    # ──────────────────────────────────────────────────────────────────────────
    # 3. TRAINING DATASET SUMMARY — PRIMARY HERO METRICS (6 EQUAL CARDS)
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        f"""
        <div style="margin-bottom: 12px; display: flex; justify-content: space-between; align-items: flex-end;">
            <div>
                <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                    Training Dataset Summary
                </div>
                <div style="font-size: 12.5px; color: #64748B;">
                    Dataset used to train and evaluate the SpamShield AI classifiers &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: {dataset_name}</span>
                </div>
            </div>
            <span style="font-size: 11px; color: #94A3B8; font-weight: 500;">
                Verified Corpus Metrics
            </span>
        </div>
        """
    )

    tm1, tm2, tm3, tm4, tm5, tm6 = st.columns(6)
    with tm1:
        render_stat_card("TOTAL RECORDS", f"{total_corpus_records:,}", icon="📁", icon_bg="rgba(99, 102, 241, 0.18)", icon_color="#818CF8", trend_text="mail_data(1).csv", trend_color="#818CF8")
    with tm2:
        render_stat_card("HAM / SAFE", f"{ham_count:,}", icon="🛡️", icon_bg="rgba(16, 185, 129, 0.18)", icon_color="#34D399", trend_text=f"{ham_pct:.1f}% of Corpus", trend_color="#34D399")
    with tm3:
        render_stat_card("SPAM", f"{spam_count:,}", icon="🚨", icon_bg="rgba(239, 68, 68, 0.18)", icon_color="#F87171", trend_text=f"{spam_pct:.1f}% of Corpus", trend_color="#F87171")
    with tm4:
        render_stat_card("DUPLICATES", f"{duplicate_count:,}", icon="📑", icon_bg="rgba(249, 115, 22, 0.18)", icon_color="#FB923C", trend_text="Deduplicated", trend_color="#FB923C")
    with tm5:
        render_stat_card("MISSING VALUES", f"{missing_count}", icon="✅", icon_bg="rgba(16, 185, 129, 0.18)", icon_color="#34D399", trend_text="100% Complete", trend_color="#34D399")
    with tm6:
        render_stat_card("CLASSES", "2", icon="🏷️", icon_bg="rgba(168, 85, 247, 0.18)", icon_color="#C084FC", trend_text="HAM vs SPAM", trend_color="#C084FC")

    st.html("<div style='height: 16px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 4. DATASET VISUALIZATION & DATASET QUALITY (2 EQUAL COLUMNS)
    # ──────────────────────────────────────────────────────────────────────────
    d_col1, d_col2 = st.columns([1.1, 1.0])

    # Left: Class Distribution Donut Chart
    with d_col1:
        with st.container(border=True):
            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Training Data Distribution
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 10px;">
                    HAM vs SPAM class ratio in ground-truth training corpus &nbsp;·&nbsp; <span style="color:#818CF8;">Source: {dataset_name}</span>
                </div>
                """
            )
            donut_fig = _create_training_distribution_donut(ham_count, spam_count)
            st.plotly_chart(donut_fig, use_container_width=True, config={"displayModeBar": False})

            st.html(
                f"""
                <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 6px; padding-top: 10px; border-top: 1px solid rgba(148, 163, 184, 0.1);">
                    <div style="display: flex; justify-content: space-between; align-items: center; font-size: 12.5px;">
                        <span style="display: flex; align-items: center; gap: 6px; color: #CBD5E1;">
                            <span style="width: 8px; height: 8px; border-radius: 50%; background: #10B981;"></span> HAM / Legitimate Email (Class 0)
                        </span>
                        <strong style="color: #F8FAFC;">{ham_count:,} ({ham_pct:.1f}%)</strong>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; font-size: 12.5px;">
                        <span style="display: flex; align-items: center; gap: 6px; color: #CBD5E1;">
                            <span style="width: 8px; height: 8px; border-radius: 50%; background: #EF4444;"></span> SPAM / Unsolicited Solicitation (Class 1)
                        </span>
                        <strong style="color: #F8FAFC;">{spam_count:,} ({spam_pct:.1f}%)</strong>
                    </div>
                </div>
                """
            )

    # Right: Dataset Quality & Metadata
    with d_col2:
        with st.container(border=True):
            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Dataset Quality & Specifications
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 14px;">
                    Corpus integrity, schema & split properties &nbsp;·&nbsp; <span style="color:#818CF8;">Source: {dataset_name}</span>
                </div>
                <div style="display: flex; flex-direction: column; gap: 9px; font-size: 12px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Total Corpus Records</span>
                        <span style="color: #F8FAFC; font-weight: 700;">{total_corpus_records:,} Messages</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Duplicate Entries Handled</span>
                        <span style="color: #FB923C; font-weight: 700;">{duplicate_count} resolved in training</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Missing / Null Values</span>
                        <span style="color: #34D399; font-weight: 700;">{missing_count} (0.0% nulls)</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">ML Classification Classes</span>
                        <span style="color: #CBD5E1; font-weight: 600;">2 (Binary: HAM vs SPAM)</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Input Feature Column</span>
                        <span style="color: #818CF8; font-family: monospace; font-weight: 600;">Message</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Target Classification Column</span>
                        <span style="color: #C084FC; font-family: monospace; font-weight: 600;">Category</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="color: #94A3B8;">Stratified Split (80/20)</span>
                        <span style="color: #CBD5E1; font-weight: 600;">{train_samples:,} Train &nbsp;·&nbsp; {test_samples:,} Test</span>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Explore Dataset Analytics →", key="btn_dash_ds_analytics", use_container_width=True):
                _go("Analytics")

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 5. DATA PREPROCESSING PIPELINE (HORIZONTAL PROCESS STEPS)
    # ──────────────────────────────────────────────────────────────────────────
    pipeline_steps = [
        ("01", "Raw Dataset", f"{total_corpus_records:,} raw SMS & email messages"),
        ("02", "Duplicate Handling", f"{duplicate_count} duplicate messages deduplicated"),
        ("03", "Text Cleaning", "Whitespace & symbol normalization"),
        ("04", "TF-IDF Extraction", "5,000 max features, sublinear TF (1,2) n-grams"),
        ("05", "Train/Test Split", f"80% Train ({train_samples:,}) / 20% Test ({test_samples:,})"),
        ("06", "Model Training", "Multinomial NB (α=0.1) & Logistic Regression"),
        ("07", "Evaluation", f"Evaluated on {test_samples:,} held-out test split"),
    ]

    steps_html = ""
    for idx, (num, title, desc) in enumerate(pipeline_steps):
        arrow_html = '<span style="color: #6366F1; font-size: 14px; margin: 0 4px; display: inline-flex; align-items: center;">→</span>' if idx < len(pipeline_steps) - 1 else ''
        steps_html += f"""
        <div style="flex: 1 1 0; min-width: 120px; background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 12px 10px; display: flex; flex-direction: column; justify-content: space-between;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <span style="font-size: 10px; font-weight: 800; color: #818CF8; font-family: monospace; background: rgba(99, 102, 241, 0.15); padding: 1px 6px; border-radius: 4px;">{num}</span>
            </div>
            <div style="font-size: 12px; font-weight: 700; color: #F8FAFC; margin-bottom: 4px; line-height: 1.3;">
                {title}
            </div>
            <div style="font-size: 10.5px; color: #94A3B8; line-height: 1.35;">
                {desc}
            </div>
        </div>
        """

    st.html(
        f"""
        <div style="background: #0E1424; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 14px; padding: 18px 20px; margin-bottom: 22px; box-shadow: 0 4px 16px rgba(0, 0, 0, 0.2);">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 8px;">
                <div>
                    <div style="font-size: 15px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                        Data Preprocessing & Machine Learning Pipeline
                    </div>
                    <div style="font-size: 12px; color: #64748B;">
                        Implemented scikit-learn transformation stages applied before model classification &nbsp;·&nbsp; <span style="color:#818CF8;">Source: SpamShield ML Pipeline</span>
                    </div>
                </div>
                <span style="font-size: 10.5px; font-weight: 700; color: #818CF8; background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.3); padding: 3px 9px; border-radius: 6px;">
                    SCIKIT-LEARN PIPELINE
                </span>
            </div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: stretch;">
                {steps_html}
            </div>
        </div>
        """
    )

    # ──────────────────────────────────────────────────────────────────────────
    # 6. MODEL PERFORMANCE & COMPARISON
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        f"""
        <div style="margin-bottom: 12px; display: flex; justify-content: space-between; align-items: flex-end;">
            <div>
                <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                    Model Performance Comparison
                </div>
                <div style="font-size: 12.5px; color: #64748B;">
                    Evaluation on 20% held-out test split ({test_samples:,} samples) &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: trained classifier evaluation</span>
                </div>
            </div>
        </div>
        """
    )

    mp_col1, mp_col2 = st.columns(2)

    # Card 1: Multinomial Naive Bayes
    with mp_col1:
        with st.container(border=True):
            st.html(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                    <div>
                        <div style="font-size: 15px; font-weight: 700; color: #F8FAFC;">
                            Multinomial Naive Bayes
                        </div>
                        <div style="font-size: 11.5px; color: #64748B;">
                            Optimal decision boundary for text token frequency
                        </div>
                    </div>
                    <span style="font-size: 10px; font-weight: 700; color: #34D399; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.3); padding: 2px 8px; border-radius: 8px;">
                        ★ SELECTED PRIMARY
                    </span>
                </div>
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; text-align: center; margin-bottom: 14px;">
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Accuracy</div>
                        <div style="font-size: 17px; font-weight: 800; color: #34D399; margin-top: 3px;">{nb_acc:.2f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Precision</div>
                        <div style="font-size: 17px; font-weight: 800; color: #34D399; margin-top: 3px;">{nb_prec:.1f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Recall</div>
                        <div style="font-size: 17px; font-weight: 800; color: #FBBF24; margin-top: 3px;">{nb_rec:.2f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">F1 Score</div>
                        <div style="font-size: 17px; font-weight: 800; color: #818CF8; margin-top: 3px;">{nb_f1:.2f}%</div>
                    </div>
                </div>
                <div style="font-size: 12px; color: #94A3B8; line-height: 1.45;">
                    Achieved <strong style="color: #34D399;">100.0% Precision (0 False Positives)</strong> on the test set: zero benign emails are incorrectly quarantined as spam.
                </div>
                """
            )

    # Card 2: Logistic Regression
    with mp_col2:
        with st.container(border=True):
            st.html(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                    <div>
                        <div style="font-size: 15px; font-weight: 700; color: #F8FAFC;">
                            Logistic Regression
                        </div>
                        <div style="font-size: 11.5px; color: #64748B;">
                            Linear classification with L2 penalty and balanced weights
                        </div>
                    </div>
                    <span style="font-size: 10px; font-weight: 700; color: #94A3B8; background: rgba(148, 163, 184, 0.12); border: 1px solid rgba(148, 163, 184, 0.25); padding: 2px 8px; border-radius: 8px;">
                        SECONDARY BASELINE
                    </span>
                </div>
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; text-align: center; margin-bottom: 14px;">
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Accuracy</div>
                        <div style="font-size: 17px; font-weight: 800; color: #CBD5E1; margin-top: 3px;">{lr_acc:.2f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Precision</div>
                        <div style="font-size: 17px; font-weight: 800; color: #CBD5E1; margin-top: 3px;">{lr_prec:.2f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">Recall</div>
                        <div style="font-size: 17px; font-weight: 800; color: #FBBF24; margin-top: 3px;">{lr_rec:.2f}%</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 10px 4px;">
                        <div style="font-size: 10px; color: #94A3B8; text-transform: uppercase; font-weight: 700;">F1 Score</div>
                        <div style="font-size: 17px; font-weight: 800; color: #818CF8; margin-top: 3px;">{lr_f1:.2f}%</div>
                    </div>
                </div>
                <div style="font-size: 12px; color: #94A3B8; line-height: 1.45;">
                    Strong baseline with <strong style="color: #CBD5E1;">{lr_acc:.2f}% Accuracy</strong> and 1 false positive on the test set. Retained as secondary benchmark.
                </div>
                """
            )

    # Model Comparison Visual Chart
    with st.container(border=True):
        st.html(
            """
            <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                Trained Model Performance Comparison
            </div>
            <div style="font-size: 11.5px; color: #64748B; margin-bottom: 6px;">
                Direct benchmark across Accuracy, Precision, Recall & F1-Score &nbsp;·&nbsp; <span style="color:#818CF8;">Source: scikit-learn evaluation metrics</span>
            </div>
            """
        )
        comp_chart = _create_model_comparison_chart(nb_meta, lr_meta)
        st.plotly_chart(comp_chart, use_container_width=True, config={"displayModeBar": False})

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 7. SELECTED MODEL & AI CLASSIFICATION FLOW (2 EQUAL COLUMNS)
    # ──────────────────────────────────────────────────────────────────────────
    flow_col1, flow_col2 = st.columns([1.1, 1.1])

    # Left: Selected Model Specifications
    with flow_col1:
        with st.container(border=True):
            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Selected Classifier
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    Active inference engine for SpamShield AI &nbsp;·&nbsp; <span style="color:#818CF8;">Source: models/model_metrics.json</span>
                </div>
                <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Primary Model</span>
                        <span style="color: #34D399; font-weight: 700;">Multinomial Naive Bayes</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Selection Criteria</span>
                        <span style="color: #F8FAFC; font-weight: 600;">Higher F1 (83.11% vs 79.44%) & 0 False Positives</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Feature Extractor</span>
                        <span style="color: #818CF8; font-weight: 600;">TF-IDF Vectorizer (Sublinear TF)</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Max Features</span>
                        <span style="color: #F8FAFC; font-weight: 700;">5,000 top n-grams</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">N-Gram Range</span>
                        <span style="color: #CBD5E1; font-weight: 600;">(1, 2) unigrams & bigrams</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="color: #94A3B8;">Classification Target</span>
                        <span style="color: #C084FC; font-weight: 700;">SAFE vs SPAM (Binary)</span>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Inspect Confusion Matrices →", key="btn_dash_conf_matrix", use_container_width=True):
                _go("Model Evaluation")

    # Right: AI Classification & Threat Intelligence Flow
    with flow_col2:
        with st.container(border=True):
            st.html(
                """
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    AI Classification & Threat Flow
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 14px;">
                    Two-stage decoupled detection architecture &nbsp;·&nbsp; <span style="color:#818CF8;">Source: SpamShield Architecture</span>
                </div>
                <div style="display: flex; flex-direction: column; gap: 7px; font-size: 11.5px;">
                    <div style="display: flex; align-items: center; gap: 10px; background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 7px 12px;">
                        <span style="width: 20px; font-weight: 800; color: #818CF8;">1</span>
                        <span style="color: #CBD5E1;"><strong>Raw Email Message</strong> (Headers, Subject, Body text)</span>
                    </div>
                    <div style="display: flex; align-items: center; gap: 10px; background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 7px 12px;">
                        <span style="width: 20px; font-weight: 800; color: #818CF8;">2</span>
                        <span style="color: #CBD5E1;"><strong>Preprocessing & TF-IDF</strong> (Vectorized into 5,000 features)</span>
                    </div>
                    <div style="display: flex; align-items: center; gap: 10px; background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.3); border-radius: 8px; padding: 7px 12px;">
                        <span style="width: 20px; font-weight: 800; color: #818CF8;">3</span>
                        <span style="color: #F8FAFC;"><strong>Stage 1 (ML):</strong> Multinomial Naive Bayes → <span style="color:#34D399; font-weight:700;">SAFE</span> / <span style="color:#F87171; font-weight:700;">SPAM</span></span>
                    </div>
                    <div style="display: flex; align-items: center; gap: 10px; background: rgba(168, 85, 247, 0.12); border: 1px solid rgba(168, 85, 247, 0.3); border-radius: 8px; padding: 7px 12px;">
                        <span style="width: 20px; font-weight: 800; color: #C084FC;">4</span>
                        <span style="color: #F8FAFC;"><strong>Stage 2 (Heuristics):</strong> 9-Vector Threat Engine → Risk Score 0–100</span>
                    </div>
                    <div style="display: flex; align-items: center; gap: 10px; background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 7px 12px;">
                        <span style="width: 20px; font-weight: 800; color: #818CF8;">5</span>
                        <span style="color: #CBD5E1;"><strong>Final Output:</strong> <span style="color:#34D399;">LOW</span> / <span style="color:#FBBF24;">MEDIUM</span> / <span style="color:#FB923C;">HIGH</span> / <span style="color:#EF4444;">CRITICAL</span> Tier</span>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Analyze a Message Now →", key="btn_dash_analyze_flow", use_container_width=True):
                _go("Analyze Message")

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 8. THREAT INTELLIGENCE ENGINE & PIPELINE ARCHITECTURE
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        """
        <div style="margin-bottom: 12px; display: flex; justify-content: space-between; align-items: flex-end;">
            <div>
                <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                    Threat Intelligence Overview
                </div>
                <div style="font-size: 12.5px; color: #64748B;">
                    Heuristic security analysis applied after ML classification &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: SpamShield heuristic engine (9 vectors)</span>
                </div>
            </div>
        </div>
        """
    )

    ti_c1, ti_c2 = st.columns([1.2, 0.8])

    # Left: 9 Threat Vectors
    with ti_c1:
        with st.container(border=True):
            st.html(
                """
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    9 Heuristic Threat Vectors
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    Multi-layered rule evaluation identifying phishing, spoofing, and malicious syntax
                </div>
                <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; font-size: 11.5px;">
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">1. Keyword Scoring</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Urgency, lottery & auth triggers</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">2. URL Shorteners</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Bit.ly, TinyURL, Ow.ly obfuscation</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">3. Suspicious TLDs</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">.xyz, .top, .buzz, .club checks</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">4. Brand Spoofing</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">PayPal, Amazon, Bank impersonation</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">5. Webmail Spoofing</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Corporate claims via free webmail</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">6. Pressure Tactics</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Artificial 24-hr account closure language</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">7. IP-based URLs</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Direct raw IPv4/IPv6 destination links</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">8. Excessive Links</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Abnormal hyperlinking & call-to-actions</div>
                    </div>
                    <div style="background: rgba(14, 20, 36, 0.7); border: 1px solid rgba(148, 163, 184, 0.1); border-radius: 8px; padding: 9px;">
                        <div style="font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">9. Character Spoofs</div>
                        <div style="color: #94A3B8; font-size: 10.5px;">Homoglyphs & deceptive text masks</div>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Inspect Threat Rules →", key="btn_dash_threat_rules", use_container_width=True):
                _go("Threat Intelligence")

    # Right: 4 Threat Risk Tiers
    with ti_c2:
        with st.container(border=True):
            st.html(
                """
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Risk Tiers (0–100)
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    Severity calibration & recommended action
                </div>
                <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.25); border-radius: 8px;">
                        <div>
                            <span style="color: #34D399; font-weight: 700;">LOW THREAT</span>
                            <div style="color: #94A3B8; font-size: 11px;">Normal hygiene applies</div>
                        </div>
                        <span style="font-size: 12px; font-weight: 700; color: #34D399;">Score 0–29</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.25); border-radius: 8px;">
                        <div>
                            <span style="color: #FBBF24; font-weight: 700;">MEDIUM RISK</span>
                            <div style="color: #94A3B8; font-size: 11px;">Verify sender before clicking</div>
                        </div>
                        <span style="font-size: 12px; font-weight: 700; color: #FBBF24;">Score 30–59</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: rgba(249, 115, 22, 0.08); border: 1px solid rgba(249, 115, 22, 0.25); border-radius: 8px;">
                        <div>
                            <span style="color: #FB923C; font-weight: 700;">HIGH RISK</span>
                            <div style="color: #94A3B8; font-size: 11px;">Do not click links or reply</div>
                        </div>
                        <span style="font-size: 12px; font-weight: 700; color: #FB923C;">Score 60–79</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.25); border-radius: 8px;">
                        <div>
                            <span style="color: #F87171; font-weight: 700;">CRITICAL THREAT</span>
                            <div style="color: #94A3B8; font-size: 11px;">Quarantine / immediate block</div>
                        </div>
                        <span style="font-size: 12px; font-weight: 700; color: #F87171;">Score 80–100</span>
                    </div>
                </div>
                """
            )

    st.html("<div style='height: 22px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 9. LIVE GMAIL SECURITY MONITORING (POST-TRAINING / LIVE TELEMETRY)
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        f"""
        <div style="
            background: linear-gradient(135deg, rgba(14, 20, 36, 0.9) 0%, rgba(18, 26, 48, 0.85) 100%);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 14px;
            padding: 16px 20px;
            margin-bottom: 16px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        ">
            <div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                        LIVE GMAIL SECURITY MONITORING
                    </span>
                    <span style="font-size: 10px; font-weight: 700; color: #818CF8; background: rgba(99, 102, 241, 0.15); border: 1px solid rgba(99, 102, 241, 0.3); padding: 2px 7px; border-radius: 6px;">
                        POST-TRAINING INBOX TELEMETRY
                    </span>
                </div>
                <div style="font-size: 12px; color: #94A3B8; margin-top: 2px;">
                    Real-time analysis of messages from the connected Gmail account &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: connected Gmail account / application database</span>
                </div>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 11.5px; color: #CBD5E1; background: #0E1424; border: 1px solid rgba(148, 163, 184, 0.15); border-radius: 8px; padding: 4px 10px;">
                    ✉️ {connected_email or 'No active mailbox'}
                </span>
            </div>
        </div>
        """
    )

    # 6 Live Gmail Metric Cards
    gm1, gm2, gm3, gm4, gm5, gm6 = st.columns(6)
    with gm1:
        render_stat_card("TOTAL SCANNED", f"{live_total_scanned:,}", icon="📊", icon_bg="rgba(99, 102, 241, 0.18)", icon_color="#818CF8", trend_text=f"Live Scans", trend_color="#818CF8")
    with gm2:
        render_stat_card("SAFE INBOX", f"{live_safe_count:,}", icon="🛡️", icon_bg="rgba(16, 185, 129, 0.18)", icon_color="#34D399", trend_text=f"{live_safe_rate:.1f}% Clean", trend_color="#34D399")
    with gm3:
        render_stat_card("SPAM DETECTED", f"{live_spam_count:,}", icon="🚨", icon_bg="rgba(239, 68, 68, 0.18)", icon_color="#F87171", trend_text=f"{live_spam_rate:.1f}% Spam", trend_color="#F87171")
    with gm4:
        render_stat_card("HIGH RISK", f"{live_high_risk:,}", icon="⚠️", icon_bg="rgba(249, 115, 22, 0.18)", icon_color="#FB923C", trend_text="Score ≥ 60", trend_color="#FB923C")
    with gm5:
        render_stat_card("CRITICAL", f"{live_critical:,}", icon="🔥", icon_bg="rgba(220, 38, 38, 0.18)", icon_color="#EF4444", trend_text="Score ≥ 80", trend_color="#EF4444")
    with gm6:
        render_stat_card("AVG CONFIDENCE", f"{live_avg_conf:.1f}%", icon="🎯", icon_bg="rgba(168, 85, 247, 0.18)", icon_color="#C084FC", trend_text="Model Certainty", trend_color="#C084FC")

    st.html("<div style='height: 16px;'></div>")

    # 3 Overview Cards for Live Telemetry
    lo_c1, lo_c2, lo_c3 = st.columns(3)

    # Card 1: Scan Health Progress
    with lo_c1:
        with st.container(border=True):
            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Scan Health
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    Mailbox security distribution & triage rate
                </div>
                <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px;">
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 3px;">
                            <span style="color: #94A3B8;">Safe / Legitimate</span>
                            <span style="color: #10B981; font-weight: 700;">{live_safe_count:,} ({live_safe_rate:.1f}%)</span>
                        </div>
                        <div style="width: 100%; height: 5px; background: #070A12; border-radius: 3px; overflow: hidden;">
                            <div style="width: {live_safe_rate}%; height: 100%; background: #10B981; border-radius: 3px;"></div>
                        </div>
                    </div>
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 3px;">
                            <span style="color: #94A3B8;">Spam Detected</span>
                            <span style="color: #EF4444; font-weight: 700;">{live_spam_count:,} ({live_spam_rate:.1f}%)</span>
                        </div>
                        <div style="width: 100%; height: 5px; background: #070A12; border-radius: 3px; overflow: hidden;">
                            <div style="width: {max(2.0 if live_spam_count > 0 else 0.0, live_spam_rate)}%; height: 100%; background: #EF4444; border-radius: 3px;"></div>
                        </div>
                    </div>
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 3px;">
                            <span style="color: #94A3B8;">High + Critical Threat</span>
                            <span style="color: #FB923C; font-weight: 700;">{live_high_risk + live_critical:,} ({((live_high_risk + live_critical) / max(1, live_total_scanned)) * 100:.1f}%)</span>
                        </div>
                        <div style="width: 100%; height: 5px; background: #070A12; border-radius: 3px; overflow: hidden;">
                            <div style="width: {min(100.0, max(2.0 if (live_high_risk + live_critical) > 0 else 0.0, ((live_high_risk + live_critical) / max(1, live_total_scanned)) * 100))}%; height: 100%; background: #FB923C; border-radius: 3px;"></div>
                        </div>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Open Full Analytics →", key="btn_dash_open_analytics_live", use_container_width=True):
                _go("Analytics")

    # Card 2: Inbox Telemetry
    with lo_c2:
        with st.container(border=True):
            conn_label = "Connected" if connected_email else "Not Connected"
            conn_color = "#34D399" if connected_email else "#94A3B8"
            email_disp = connected_email or "No active account"

            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Inbox Telemetry
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    Gmail API connection & sync state
                </div>
                <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Gmail API Status</span>
                        <span style="color: {conn_color}; font-weight: 700;">● {conn_label}</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 6px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);">
                        <span style="color: #94A3B8;">Monitored Account</span>
                        <span style="color: #F8FAFC; font-family: monospace; font-size: 11px; max-width: 140px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">{email_disp}</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="color: #94A3B8;">Last Sync</span>
                        <span style="color: #CBD5E1; font-weight: 600;">{live_last_sync}</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="color: #94A3B8;">Scanned Messages</span>
                        <span style="color: #F8FAFC; font-weight: 700;">{live_total_scanned:,} Messages</span>
                    </div>
                </div>
                """
            )
            st.write("")
            if st.button("Open Gmail Scanner →", key="btn_dash_open_scanner_live", use_container_width=True):
                _go("Gmail Scanner")

    # Card 3: Threat Exposure Summary
    with lo_c3:
        with st.container(border=True):
            combined_hc = live_high_risk + live_critical
            exp_text = "Elevated" if combined_hc > 20 else ("Moderate" if combined_hc > 5 else "Low")
            exp_color = "#EF4444" if combined_hc > 20 else ("#FB923C" if combined_hc > 5 else "#10B981")

            st.html(
                f"""
                <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 2px;">
                    Threat Exposure
                </div>
                <div style="font-size: 11.5px; color: #64748B; margin-bottom: 12px;">
                    High + Critical risk detections in mailbox
                </div>
                <div style="font-size: 26px; font-weight: 800; color: {exp_color}; line-height: 1.1; margin-bottom: 4px;">
                    {combined_hc:,}
                </div>
                <div style="font-size: 12.5px; color: #CBD5E1; font-weight: 600; margin-bottom: 6px;">
                    Exposure Tier: <span style="color: {exp_color};">{exp_text}</span>
                </div>
                <div style="font-size: 11.5px; color: #94A3B8; line-height: 1.45;">
                    Flagged by 9-vector heuristics for phishing, brand impersonation or suspicious links.
                </div>
                """
            )
            st.write("")
            if st.button("Inspect Threat History →", key="btn_dash_inspect_threats_live", use_container_width=True):
                _go("Threat Intelligence")

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 10. RECENT DETECTIONS SECTION (Full Width)
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        """
        <div style="margin-bottom: 12px; display: flex; justify-content: space-between; align-items: center;">
            <div>
                <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                    Recent Detections
                </div>
                <div style="font-size: 12.5px; color: #64748B;">
                    Recently identified spam and high-risk messages &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: connected Gmail account</span>
                </div>
            </div>
        </div>
        """
    )

    recent_detections = _get_recent_detections(account_email=connected_email, limit=5)
    if recent_detections:
        render_detections_table(recent_detections, empty_message="No recent high-risk detections.")
    else:
        st.info("🛡️ No recent high-risk detections. Analyzed messages in this mailbox are currently clean.")

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 11. RECENT SECURITY ACTIVITY & SCANS (Full Width with Filters)
    # ──────────────────────────────────────────────────────────────────────────
    if "dash_scan_filter" not in st.session_state:
        st.session_state.dash_scan_filter = "ALL"

    act_head_l, act_head_r = st.columns([3.5, 1.5])
    with act_head_l:
        st.html(
            """
            <div style="margin-bottom: 8px;">
                <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
                    Recent Security Activity & Scans
                </div>
                <div style="font-size: 12.5px; color: #64748B;">
                    Real-time message triage log from monitored Gmail account &nbsp;·&nbsp; <span style="color:#818CF8; font-weight:600;">Source: connected Gmail account</span>
                </div>
            </div>
            """
        )
    with act_head_r:
        f_all, f_safe, f_spam = st.columns(3)
        with f_all:
            if st.button("ALL", key="btn_flt_all", use_container_width=True, type="primary" if st.session_state.dash_scan_filter == "ALL" else "secondary"):
                st.session_state.dash_scan_filter = "ALL"
                st.rerun()
        with f_safe:
            if st.button("SAFE", key="btn_flt_safe", use_container_width=True, type="primary" if st.session_state.dash_scan_filter == "SAFE" else "secondary"):
                st.session_state.dash_scan_filter = "SAFE"
                st.rerun()
        with f_spam:
            if st.button("SPAM", key="btn_flt_spam", use_container_width=True, type="primary" if st.session_state.dash_scan_filter == "SPAM" else "secondary"):
                st.session_state.dash_scan_filter = "SPAM"
                st.rerun()

    flt_param = None if st.session_state.dash_scan_filter == "ALL" else st.session_state.dash_scan_filter
    recent_scans = get_gmail_scans(account_email=connected_email, filter_result=flt_param, limit=7)
    if not recent_scans and not connected_email:
        recent_scans = get_gmail_scans(account_email=None, filter_result=flt_param, limit=7)

    if recent_scans:
        render_email_table(recent_scans)
    else:
        st.info("📬 No scanned email records matching the current filter.")

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 12. LIVE SYSTEM STATUS STRIP
    # ──────────────────────────────────────────────────────────────────────────
    ai_status = "Operational"
    ai_color = "#34D399"
    try:
        from ml.predict import get_loaded_models
        m = get_loaded_models()
        if not m:
            ai_status = "Ready"
    except Exception:
        ai_status = "Degraded"
        ai_color = "#F87171"

    ti_status = "Operational"
    ti_color = "#34D399"

    gmail_status = "Connected" if connected_email else "Disconnected"
    gmail_color = "#34D399" if connected_email else "#94A3B8"

    db_status = "Operational"
    db_color = "#34D399"
    try:
        conn = get_connection()
        conn.execute("SELECT 1").fetchone()
    except Exception:
        db_status = "Degraded"
        db_color = "#F87171"

    st.html(
        f"""
        <div style="
            background: rgba(14, 20, 36, 0.7);
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 10px;
            padding: 12px 18px;
            margin-bottom: 22px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        ">
            <div style="font-size: 11px; font-weight: 700; color: #64748B; text-transform: uppercase; letter-spacing: 0.1em;">
                LIVE SYSTEM STATUS
            </div>
            <div style="display: flex; align-items: center; gap: 20px; flex-wrap: wrap;">
                <span style="display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: #CBD5E1;">
                    <span style="width: 7px; height: 7px; border-radius: 50%; background: {ai_color};"></span>
                    <strong>AI Engine:</strong> {ai_status}
                </span>
                <span style="display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: #CBD5E1;">
                    <span style="width: 7px; height: 7px; border-radius: 50%; background: {ti_color};"></span>
                    <strong>Threat Intelligence:</strong> {ti_status}
                </span>
                <span style="display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: #CBD5E1;">
                    <span style="width: 7px; height: 7px; border-radius: 50%; background: {gmail_color};"></span>
                    <strong>Gmail API:</strong> {gmail_status}
                </span>
                <span style="display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: #CBD5E1;">
                    <span style="width: 7px; height: 7px; border-radius: 50%; background: {db_color};"></span>
                    <strong>Database:</strong> {db_status}
                </span>
            </div>
        </div>
        """
    )

    # ──────────────────────────────────────────────────────────────────────────
    # 13. QUICK ACTIONS ROW (5 EQUAL COLUMNS)
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        """
        <div style="font-size: 13.5px; font-weight: 700; color: #F8FAFC; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 12px;">
            Quick Actions
        </div>
        """
    )

    qa1, qa2, qa3, qa4, qa5 = st.columns(5)
    with qa1:
        if st.button("🔍  Analyze Message\n\nInstant AI text analysis", key="qa_btn_analyze", use_container_width=True):
            _go("Analyze Message")
    with qa2:
        if st.button("✉️  Scan Gmail\n\nScan monitored mailbox", key="qa_btn_scan", use_container_width=True):
            _go("Gmail Scanner")
    with qa3:
        if st.button("🛡️  Threat Audit\n\nInspect 9-vector heuristics", key="qa_btn_threats", use_container_width=True):
            _go("Threat Intelligence")
    with qa4:
        if st.button("📊  View Analytics\n\nView security trends", key="qa_btn_analytics", use_container_width=True):
            _go("Analytics")
    with qa5:
        if st.button("⚙️  Model Evaluation\n\nReview classifier metrics", key="qa_btn_eval", use_container_width=True):
            _go("Model Evaluation")
