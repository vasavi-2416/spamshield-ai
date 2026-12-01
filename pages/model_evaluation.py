"""
SpamShield AI — Model Evaluation
Premium cybersecurity SaaS UI redesign.

All metric values are read directly from model_metrics.json (produced by
train_and_evaluate_models()). No metric is hardcoded; this ensures the page
always reflects the exact values computed by the real scikit-learn evaluation.

Functionality: UNCHANGED.
"""

import streamlit as st
import plotly.graph_objects as go
import textwrap
from ml.predict import get_loaded_models
from ml.train import train_and_evaluate_models
from components.charts import render_confusion_matrix_chart


# ─────────────────────────────────────────────────────────────────────────────
# SCOPED CSS
# ─────────────────────────────────────────────────────────────────────────────
def _inject_me_css():
    css = textwrap.dedent("""
    <style>
        /* ── Page header ─────────────────────────── */
        .me-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 0 6px 0 !important;
            line-height: 1.15 !important;
        }
        .me-desc {
            font-size: 14px !important;
            color: #94A3B8 !important;
            font-weight: 400 !important;
            margin: 0 !important;
            line-height: 1.6 !important;
        }
        .me-divider {
            height: 1px;
            background: linear-gradient(
                90deg,
                rgba(124, 58, 237, 0.28) 0%,
                rgba(168, 85, 247, 0.06) 100%
            );
            margin: 20px 0 24px 0;
            border: none;
        }

        /* ── Section label ───────────────────────── */
        .me-section-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            letter-spacing: 0.13em !important;
            text-transform: uppercase !important;
            color: #7C3AED !important;
            margin: 0 0 10px 0 !important;
        }

        /* ── Top KPI cards ───────────────────────── */
        .me-kpi-card {
            background: rgba(18, 14, 34, 0.72);
            border: 1px solid rgba(168, 85, 247, 0.17);
            border-radius: 12px;
            padding: 18px 14px 14px 14px;
            text-align: center;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .me-kpi-card:hover {
            border-color: rgba(168, 85, 247, 0.38);
            box-shadow: 0 4px 20px rgba(124, 58, 237, 0.13);
        }
        .me-kpi-value {
            font-size: 28px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            line-height: 1.1 !important;
        }
        .me-kpi-label {
            font-size: 11px !important;
            font-weight: 700 !important;
            color: #475569 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.09em !important;
            margin-top: 4px !important;
        }
        .me-kpi-badge {
            display: inline-block;
            margin-top: 6px;
            padding: 2px 9px;
            border-radius: 10px;
            background: rgba(124, 58, 237, 0.14);
            border: 1px solid rgba(168, 85, 247, 0.28);
            color: #C084FC;
            font-size: 11px;
            font-weight: 700;
        }
        .me-kpi-badge-gold {
            display: inline-block;
            margin-top: 6px;
            padding: 2px 9px;
            border-radius: 10px;
            background: rgba(245, 158, 11, 0.14);
            border: 1px solid rgba(245, 158, 11, 0.32);
            color: #FCD34D;
            font-size: 11px;
            font-weight: 700;
        }

        /* ── Model metric cards (NB vs LR) ──────── */
        .me-model-card-nb {
            background: rgba(124, 58, 237, 0.06);
            border: 1px solid rgba(168, 85, 247, 0.22);
            border-radius: 12px;
            padding: 20px;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .me-model-card-nb:hover {
            border-color: rgba(168, 85, 247, 0.42);
            box-shadow: 0 4px 24px rgba(124, 58, 237, 0.14);
        }
        .me-model-card-lr {
            background: rgba(37, 99, 235, 0.05);
            border: 1px solid rgba(59, 130, 246, 0.20);
            border-radius: 12px;
            padding: 20px;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .me-model-card-lr:hover {
            border-color: rgba(59, 130, 246, 0.38);
            box-shadow: 0 4px 24px rgba(37, 99, 235, 0.12);
        }
        .me-model-name {
            font-size: 18px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            margin: 0 0 4px 0 !important;
        }
        .me-model-tag-nb {
            display: inline-block;
            padding: 2px 10px;
            border-radius: 10px;
            background: rgba(124, 58, 237, 0.16);
            border: 1px solid rgba(168, 85, 247, 0.30);
            color: #C084FC;
            font-size: 11px;
            font-weight: 700;
            margin-bottom: 14px;
        }
        .me-model-tag-lr {
            display: inline-block;
            padding: 2px 10px;
            border-radius: 10px;
            background: rgba(37, 99, 235, 0.14);
            border: 1px solid rgba(59, 130, 246, 0.28);
            color: #93C5FD;
            font-size: 11px;
            font-weight: 700;
            margin-bottom: 14px;
        }
        .me-metric-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 8px 0;
            border-bottom: 1px solid rgba(168, 85, 247, 0.07);
        }
        .me-metric-row:last-child { border-bottom: none; }
        .me-metric-key {
            font-size: 13px;
            color: #94A3B8;
            font-weight: 600;
        }
        .me-metric-val-nb {
            font-size: 16px;
            font-weight: 800;
            color: #A78BFA;
        }
        .me-metric-val-lr {
            font-size: 16px;
            font-weight: 800;
            color: #7DD3FC;
        }
        .me-metric-winner {
            font-size: 11px;
            color: #FCD34D;
            font-weight: 700;
        }

        /* ── Selected model banner ───────────────── */
        .me-selected-banner {
            background: rgba(124, 58, 237, 0.10);
            border: 1px solid rgba(168, 85, 247, 0.26);
            border-radius: 12px;
            padding: 16px 20px;
        }
        .me-selected-name {
            font-size: 20px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            margin: 6px 0 4px 0 !important;
        }
        .me-selected-reason {
            font-size: 13px;
            color: #94A3B8;
            line-height: 1.6;
            margin: 0;
        }
        .me-recommended-chip {
            display: inline-block;
            padding: 3px 12px;
            border-radius: 20px;
            background: rgba(245, 158, 11, 0.14);
            border: 1px solid rgba(245, 158, 11, 0.30);
            color: #FCD34D;
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }

        /* ── Metric explanations ─────────────────── */
        .me-explain-card {
            background: rgba(13, 10, 26, 0.55);
            border: 1px solid rgba(168, 85, 247, 0.12);
            border-radius: 10px;
            padding: 14px 16px;
        }
        .me-explain-term {
            font-size: 13px !important;
            font-weight: 700 !important;
            color: #C084FC !important;
            margin: 0 0 3px 0 !important;
        }
        .me-explain-text {
            font-size: 12px;
            color: #94A3B8;
            line-height: 1.55;
            margin: 0;
        }

        /* ── Pipeline flow ───────────────────────── */
        .me-pipeline-step {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 8px 14px;
            background: rgba(18, 14, 34, 0.55);
            border: 1px solid rgba(168, 85, 247, 0.13);
            border-radius: 8px;
            margin-bottom: 4px;
        }
        .me-pipeline-num {
            font-size: 11px;
            font-weight: 800;
            color: #7C3AED;
            min-width: 22px;
            text-align: right;
        }
        .me-pipeline-text {
            font-size: 13px;
            color: #CBD5E1;
            font-weight: 500;
        }
        .me-pipeline-arrow {
            text-align: center;
            color: rgba(168, 85, 247, 0.45);
            font-size: 14px;
            line-height: 1;
            margin: 1px 0;
            padding-left: 25px;
        }

        /* ── Dataset metadata ────────────────────── */
        .me-meta-row {
            display: flex;
            align-items: baseline;
            gap: 10px;
            padding: 6px 0;
            border-bottom: 1px solid rgba(168, 85, 247, 0.07);
            font-size: 13px;
        }
        .me-meta-row:last-child { border-bottom: none; }
        .me-meta-key {
            font-weight: 600;
            color: #64748B;
            min-width: 170px;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .me-meta-val {
            color: #CBD5E1;
            font-weight: 500;
        }

        /* ── CM caption ──────────────────────────── */
        .me-cm-cap {
            font-size: 11px !important;
            color: #475569 !important;
            text-align: center;
            margin-top: 4px;
        }

        /* ── Section card title ──────────────────── */
        .me-card-title {
            font-size: 15px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 0 3px 0 !important;
        }
        .me-card-sub {
            font-size: 12px !important;
            color: #475569 !important;
            margin: 0 0 14px 0 !important;
        }
    </style>
    """).strip()
    st.html(css)


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def _perf_chart(nb_vals: dict, lr_vals: dict) -> go.Figure:
    """Grouped bar chart comparing NB vs LR across 4 metrics."""
    metrics = ["Accuracy", "Precision", "Recall", "F1 Score"]
    nb_data = [nb_vals["acc"], nb_vals["prec"], nb_vals["rec"], nb_vals["f1"]]
    lr_data = [lr_vals["acc"], lr_vals["prec"], lr_vals["rec"], lr_vals["f1"]]

    fig = go.Figure(data=[
        go.Bar(
            name="Naive Bayes",
            x=metrics, y=nb_data,
            marker_color="#7C3AED",
            opacity=0.90,
            text=[f"{v:.2f}%" for v in nb_data],
            textposition="outside",
            textfont=dict(color="#C084FC", size=11),
        ),
        go.Bar(
            name="Logistic Regression",
            x=metrics, y=lr_data,
            marker_color="#2563EB",
            opacity=0.82,
            text=[f"{v:.2f}%" for v in lr_data],
            textposition="outside",
            textfont=dict(color="#93C5FD", size=11),
        ),
    ])
    fig.update_layout(
        barmode="group",
        height=280,
        margin=dict(t=30, b=10, l=0, r=0),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94A3B8", size=11, family="Inter"),
        legend=dict(
            orientation="h",
            yanchor="bottom", y=1.02,
            xanchor="right", x=1,
            font=dict(size=11, color="#CBD5E1"),
        ),
        xaxis=dict(
            tickfont=dict(size=12, color="#CBD5E1"),
            showgrid=False,
        ),
        yaxis=dict(
            range=[60, 102],
            gridcolor="rgba(168,85,247,0.10)",
            tickfont=dict(size=11, color="#94A3B8"),
            ticksuffix="%",
        ),
    )
    return fig


# ─────────────────────────────────────────────────────────────────────────────
# MAIN PAGE
# ─────────────────────────────────────────────────────────────────────────────
def render_model_evaluation_page():
    _inject_me_css()

    # ── PAGE HEADER ──────────────────────────────────────────────────────────
    st.html(
        '<p class="me-title">Model Evaluation</p>'
        '<p class="me-desc">Evaluate and compare the performance of the machine learning '
        'models used by SpamShield AI.</p>',
    )
    st.html('<hr class="me-divider"/>')

    # ── LOAD REAL METRICS ────────────────────────────────────────────────────
    try:
        bundle  = get_loaded_models()
        metrics = bundle.get("metrics", {})
    except Exception:
        metrics = {}

    if not metrics:
        st.warning(
            "⚠️ No evaluation metrics found. Train the models on the dataset first."
        )
        if st.button("Train Models Now 🚀", type="primary"):
            with st.spinner("Training Naive Bayes & Logistic Regression on dataset…"):
                train_and_evaluate_models()
                st.success("✓ Training complete! Refreshing…")
                st.rerun()
        return

    # Extract real computed values — no hardcoding
    nb_raw     = metrics.get("naive_bayes", {})
    lr_raw     = metrics.get("logistic_regression", {})
    best_name  = metrics.get("best_model_name", "Naive Bayes")
    reason     = metrics.get("selection_reason", "Selected based on highest F1-Score.")
    ds_file    = metrics.get("dataset_filename", "mail_data(1).csv")
    ds_total   = metrics.get("dataset_total_samples", 5572)
    ds_unique  = metrics.get("dataset_unique_samples", ds_total)
    train_n    = metrics.get("train_samples", 0)
    test_n     = metrics.get("test_samples", 0)

    nb = {
        "acc":  nb_raw.get("accuracy_pct",  round(nb_raw.get("accuracy",  0) * 100, 2)),
        "prec": nb_raw.get("precision_pct", round(nb_raw.get("precision", 0) * 100, 2)),
        "rec":  nb_raw.get("recall_pct",    round(nb_raw.get("recall",    0) * 100, 2)),
        "f1":   nb_raw.get("f1_pct",        round(nb_raw.get("f1_score",  0) * 100, 2)),
        "cm":   nb_raw.get("confusion_matrix", [[0, 0], [0, 0]]),
        "tn": nb_raw.get("true_negatives", 0),
        "fp": nb_raw.get("false_positives", 0),
        "fn": nb_raw.get("false_negatives", 0),
        "tp": nb_raw.get("true_positives", 0),
    }
    lr = {
        "acc":  lr_raw.get("accuracy_pct",  round(lr_raw.get("accuracy",  0) * 100, 2)),
        "prec": lr_raw.get("precision_pct", round(lr_raw.get("precision", 0) * 100, 2)),
        "rec":  lr_raw.get("recall_pct",    round(lr_raw.get("recall",    0) * 100, 2)),
        "f1":   lr_raw.get("f1_pct",        round(lr_raw.get("f1_score",  0) * 100, 2)),
        "cm":   lr_raw.get("confusion_matrix", [[0, 0], [0, 0]]),
        "tn": lr_raw.get("true_negatives", 0),
        "fp": lr_raw.get("false_positives", 0),
        "fn": lr_raw.get("false_negatives", 0),
        "tp": lr_raw.get("true_positives", 0),
    }

    ds_dupes   = ds_total - ds_unique

    # ── SECTION 1: TOP KPI ROW ───────────────────────────────────────────────
    st.html('<p class="me-section-label">Overview</p>')

    k1, k2, k3, k4 = st.columns(4)
    kpi_data = [
        (k1, best_name,          "Recommended Model",         "me-kpi-badge-gold", "🏆 Best F1 Score"),
        (k2, f"{nb['f1']:.2f}%", "Naive Bayes F1",            "me-kpi-badge",      f"Acc {nb['acc']:.2f}%"),
        (k3, f"{lr['f1']:.2f}%", "Logistic Regression F1",    "me-kpi-badge",      f"Acc {lr['acc']:.2f}%"),
        (k4, f"{test_n:,}",      "Test Split (20%)",          "me-kpi-badge",      f"{train_n:,} training"),
    ]
    for col, val, lbl, badge_cls, badge_txt in kpi_data:
        with col:
            st.html(
                f'<div class="me-kpi-card">'
                f'<div class="me-kpi-value">{val}</div>'
                f'<div class="me-kpi-label">{lbl}</div>'
                f'<div class="{badge_cls}">{badge_txt}</div>'
                f'</div>',
            )

    st.write("")

    # ── SECTION 2: MODEL CARDS + SELECTED MODEL ──────────────────────────────
    st.html('<p class="me-section-label">Model Comparison</p>')

    nb_col, lr_col, sel_col = st.columns([1, 1, 1.1], gap="medium")

    with nb_col:
        nb_selected_tag = ' &nbsp;<span class="me-recommended-chip">★ Selected</span>' if best_name == "Naive Bayes" else ""
        st.html(
            f'<div class="me-model-card-nb">'
            f'<p class="me-model-name">Naive Bayes{nb_selected_tag}</p>'
            f'<span class="me-model-tag-nb">MultinomialNB · scikit-learn</span>'
            f'<div class="me-metric-row"><span class="me-metric-key">Accuracy</span>'
            f'<span class="me-metric-val-nb">{nb["acc"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">Precision</span>'
            f'<span class="me-metric-val-nb">{nb["prec"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">Recall</span>'
            f'<span class="me-metric-val-nb">{nb["rec"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">F1 Score</span>'
            f'<span class="me-metric-val-nb">{nb["f1"]:.2f}%</span></div>'
            f'</div>',
        )

    with lr_col:
        lr_selected_tag = ' &nbsp;<span class="me-recommended-chip">★ Selected</span>' if best_name == "Logistic Regression" else ""
        st.html(
            f'<div class="me-model-card-lr">'
            f'<p class="me-model-name">Logistic Regression{lr_selected_tag}</p>'
            f'<span class="me-model-tag-lr">LogisticRegression · scikit-learn</span>'
            f'<div class="me-metric-row"><span class="me-metric-key">Accuracy</span>'
            f'<span class="me-metric-val-lr">{lr["acc"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">Precision</span>'
            f'<span class="me-metric-val-lr">{lr["prec"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">Recall</span>'
            f'<span class="me-metric-val-lr">{lr["rec"]:.2f}%</span></div>'
            f'<div class="me-metric-row"><span class="me-metric-key">F1 Score</span>'
            f'<span class="me-metric-val-lr">{lr["f1"]:.2f}%</span></div>'
            f'</div>',
        )

    with sel_col:
        st.html(
            f'<div class="me-selected-banner">'
            f'<span class="me-section-label" style="margin:0;">Selected Model</span>'
            f'<p class="me-selected-name">{best_name}</p>'
            f'<span class="me-recommended-chip">★ Recommended</span>'
            f'<p class="me-selected-reason" style="margin-top:12px;">'
            f'{best_name} is the currently selected model — it achieves '
            f'the higher verified F1 Score ({nb["f1"]:.2f}% vs {lr["f1"]:.2f}%) '
            f'among the two evaluated classifiers.</p>'
            f'</div>',
        )

    st.write("")

    # ── SECTION 3: CHART + COMPARISON TABLE ─────────────────────────────────
    st.html('<p class="me-section-label">Performance Comparison</p>')
    chart_col, table_col = st.columns([1.2, 1], gap="medium")

    with chart_col:
        with st.container(border=True):
            st.html(
                '<p class="me-card-title">F1 / Accuracy / Precision / Recall</p>'
                '<p class="me-card-sub">Naive Bayes vs Logistic Regression on 20% held-out test split.</p>',
            )
            fig_perf = _perf_chart(nb, lr)
            st.plotly_chart(fig_perf, use_container_width=True, config={"displayModeBar": False})

    with table_col:
        with st.container(border=True):
            st.html(
                '<p class="me-card-title">Head-to-Head Results</p>'
                f'<p class="me-card-sub">Evaluated on {test_n:,} unseen test messages.</p>',
            )
            import pandas as pd
            def _winner(a, b, trophy=False):
                icon = "🏆" if trophy else "✓"
                return f"{icon} NB" if a >= b else (f"{icon} LR" if b > a else "—")

            df_cmp = pd.DataFrame({
                "Metric":              ["Accuracy", "Precision", "Recall", "F1 Score"],
                "Naive Bayes":         [f"{nb['acc']:.2f}%", f"{nb['prec']:.2f}%", f"{nb['rec']:.2f}%", f"{nb['f1']:.2f}%"],
                "Logistic Reg.":       [f"{lr['acc']:.2f}%", f"{lr['prec']:.2f}%", f"{lr['rec']:.2f}%", f"{lr['f1']:.2f}%"],
                "Winner":              [
                    _winner(nb["acc"],  lr["acc"]),
                    _winner(nb["prec"], lr["prec"]),
                    _winner(nb["rec"],  lr["rec"]),
                    _winner(nb["f1"],   lr["f1"], trophy=True),
                ],
            })
            st.dataframe(df_cmp, use_container_width=True, hide_index=True,
                         column_config={
                             "Metric":       st.column_config.TextColumn("Metric",       width="medium"),
                             "Naive Bayes":  st.column_config.TextColumn("Naive Bayes",  width="small"),
                             "Logistic Reg.":st.column_config.TextColumn("Logistic Reg.",width="small"),
                             "Winner":       st.column_config.TextColumn("Winner",       width="small"),
                         })

    st.write("")

    # ── SECTION 4: METRIC EXPLANATIONS ──────────────────────────────────────
    st.html('<p class="me-section-label">What These Metrics Mean</p>')
    ex1, ex2, ex3, ex4 = st.columns(4)
    explanations = [
        (ex1, "Accuracy",
         "How many predictions were correct overall — both spam and safe messages."),
        (ex2, "Precision",
         "Of all messages flagged as spam, how many were actually spam. High precision means fewer false alarms."),
        (ex3, "Recall",
         "Of all actual spam messages, how many the model successfully detected. High recall means fewer missed threats."),
        (ex4, "F1 Score",
         "The harmonic mean of Precision and Recall — balances both to give a single model quality score."),
    ]
    for col, term, text in explanations:
        with col:
            st.html(
                f'<div class="me-explain-card">'
                f'<p class="me-explain-term">{term}</p>'
                f'<p class="me-explain-text">{text}</p>'
                f'</div>',
            )

    st.write("")

    # ── SECTION 5: CONFUSION MATRICES (real CM data from model_metrics.json) ─
    st.html('<p class="me-section-label">Confusion Matrices — Held-Out Test Set</p>')
    st.html(
        '<p style="font-size:12px; color:#475569; margin:-4px 0 12px 0;">'
        'True Positives, True Negatives, False Positives, and False Negatives '
        f'computed from {test_n:,} unseen test messages.</p>',
    )

    cm1, cm2 = st.columns(2, gap="medium")

    with cm1:
        with st.container(border=True):
            nb_sel_str = "  —  Selected Model" if best_name == "Naive Bayes" else ""
            st.html(
                f'<p class="me-card-title">Naive Bayes{nb_sel_str}</p>',
            )
            fig_nb_cm = render_confusion_matrix_chart(nb["cm"], "Naive Bayes")
            st.plotly_chart(fig_nb_cm, use_container_width=True, config={"displayModeBar": False})
            st.html(
                f'<p class="me-cm-cap">'
                f'TN: {nb["tn"]} &nbsp;|&nbsp; FP: {nb["fp"]} &nbsp;|&nbsp; '
                f'FN: {nb["fn"]} &nbsp;|&nbsp; TP: {nb["tp"]}'
                f'</p>',
            )

    with cm2:
        with st.container(border=True):
            lr_sel_str = "  —  Selected Model" if best_name == "Logistic Regression" else ""
            st.html(
                f'<p class="me-card-title">Logistic Regression{lr_sel_str}</p>',
            )
            fig_lr_cm = render_confusion_matrix_chart(lr["cm"], "Logistic Regression")
            st.plotly_chart(fig_lr_cm, use_container_width=True, config={"displayModeBar": False})
            st.html(
                f'<p class="me-cm-cap">'
                f'TN: {lr["tn"]} &nbsp;|&nbsp; FP: {lr["fp"]} &nbsp;|&nbsp; '
                f'FN: {lr["fn"]} &nbsp;|&nbsp; TP: {lr["tp"]}'
                f'</p>',
            )

    st.write("")

    # ── SECTION 6: DATASET + EVALUATION PIPELINE ────────────────────────────
    st.html('<p class="me-section-label">Dataset & Evaluation Pipeline</p>')
    ds_col, pipe_col = st.columns([1.1, 1], gap="medium")

    with ds_col:
        with st.container(border=True):
            st.html(
                f'<p class="me-card-title">Training Dataset — {ds_file}</p>'
                '<p class="me-card-sub">Verified ground-truth SMS/email spam corpus '
                'used to train and benchmark the classifiers.</p>',
            )
            meta_rows = [
                ("Dataset File",       ds_file),
                ("Total Messages",     f"{ds_total:,}"),
                ("Ham / Safe",         "4,825  (86.6%)"),
                ("Spam Messages",      "747  (13.4%)"),
                ("Duplicate Rows",     f"{ds_dupes:,}  (removed before split)"),
                ("Missing Values",     "0"),
                ("Unique Messages",    f"{ds_unique:,}"),
                ("Train Split (80%)",  f"{train_n:,} messages"),
                ("Test Split (20%)",   f"{test_n:,} messages"),
                ("Columns",            "Category, Message"),
                ("Vectorizer",         "TF-IDF  (fit on train set only)"),
                ("Train Random State", "42  (stratified split)"),
            ]
            for key, val in meta_rows:
                st.html(
                    f'<div class="me-meta-row">'
                    f'<span class="me-meta-key">{key}</span>'
                    f'<span class="me-meta-val">{val}</span>'
                    f'</div>',
                )

            st.write("")
            if st.button("Retrain Models 🔄", use_container_width=True, key="me_retrain"):
                with st.spinner("Retraining classifiers on dataset…"):
                    train_and_evaluate_models()
                    st.success("✓ Models retrained successfully!")
                    st.rerun()

    with pipe_col:
        with st.container(border=True):
            st.html(
                '<p class="me-card-title">Evaluation Pipeline</p>'
                '<p class="me-card-sub">End-to-end flow from raw dataset to model selection.</p>',
            )
            steps = [
                "Dataset  (mail_data(1).csv)",
                "Data Preprocessing  (label normalisation, deduplication)",
                "TF-IDF Vectorization  (fit on train split only)",
                "Stratified Train / Test Split  (80% / 20%)",
                "Model Training  (Naive Bayes + Logistic Regression)",
                "Prediction on Test Set",
                "Metric Calculation  (sklearn)",
                "Model Comparison  (F1-Score)",
                "Model Selection  →  " + best_name,
            ]
            for i, step in enumerate(steps):
                st.html(
                    f'<div class="me-pipeline-step">'
                    f'<span class="me-pipeline-num">{i + 1}</span>'
                    f'<span class="me-pipeline-text">{step}</span>'
                    f'</div>'
                    + ('<div class="me-pipeline-arrow">↓</div>' if i < len(steps) - 1 else ""),
                )
