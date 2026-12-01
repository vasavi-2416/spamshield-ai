import streamlit as st
from typing import Optional, Dict, Any, List
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from src.services.system_status import check_dataset_status, check_models_status
from src.ml.predict import predict_message, get_loaded_models
from src.ml.train import train_and_evaluate_models
from src.database.db import (
    save_prediction,
    get_user_prediction_history,
    get_user_history_summary,
    clear_user_prediction_history,
    clear_user_all_history,
    get_analytics_summary,
    get_prediction_trend,
    get_spam_trend,
    get_confidence_breakdown,
    get_model_usage,
    save_threat_analysis,
    get_user_threat_history,
    get_threat_history_summary,
    get_user_settings,
    save_user_settings,
    reset_user_settings,
    DEFAULT_USER_SETTINGS,
)
from src.services.threat_intelligence import perform_threat_analysis
from src.services.gmail_service import (
    get_google_oauth_config,
    is_gmail_configured,
    get_authorization_url,
    exchange_code_for_credentials,
    credentials_to_dict,
    credentials_from_dict,
    build_gmail_client,
    get_gmail_profile_email,
    list_recent_gmail_messages,
    get_gmail_message_details,
)
from src.services.dashboard_ui import inject_dashboard_css, render_page_header, render_custom_sidebar, render_custom_dashboard_view

def _nav_change():
    st.session_state.active_tab = st.session_state.nav_radio_key

def _set_active_tab(tab_name: str):
    st.session_state.active_tab = tab_name
    st.session_state.nav_radio_key = tab_name

def _perform_logout():
    st.session_state.authenticated = False
    st.session_state.user = None
    st.session_state.page = "login"
    st.session_state.auth_mode = "signin"
    st.session_state.active_tab = "🏠 Dashboard"
    st.session_state.nav_radio_key = "🏠 Dashboard"

def _clear_analyze_input():
    st.session_state["analyze_text_input"] = ""

def _clear_model_lab_input():
    st.session_state["model_lab_email_input"] = ""

def _clear_threat_input():
    st.session_state["threat_email_input"] = ""
    st.session_state["ti_msg_input_widget"] = ""
    st.session_state["ti_sender_input_widget"] = ""
    st.session_state["ti_last_report"] = None

def render_sidebar():
    """
    Renders the authenticated sidebar with navigation and user information matching media_1789140974923.jpg.
    """
    render_custom_sidebar(_set_active_tab, _perform_logout)


# -----------------------------------------------------------------------------
# SUB-VIEW: 🔍 ANALYZE MESSAGE (PHASES 4 & 5)
# -----------------------------------------------------------------------------
def render_analyze_page():
    render_page_header(
        icon="🔍",
        title="Analyze Email",
        subtitle="Paste any email message below to run AI-powered spam detection and threat analysis.",
        icon_color="purple",
        badge="SpamShield AI"
    )

    models_info = check_models_status()
    if not models_info["ml_system_ready"]:
        st.error("⚠️ Machine Learning models are not trained yet. Please train models from the Dashboard or Model Lab first.")
        st.button("← Back to Dashboard", key="btn_back_dash_from_analyze_error", on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    metrics_data = models_info.get("metrics_data", {})
    best_name = metrics_data.get("best_model_name", "Best Model")

    # Load persistent user settings
    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None
    user_settings = get_user_settings(user_id) if user_id else dict(DEFAULT_USER_SETTINGS)

    def_model = user_settings.get("default_model", "Naive Bayes")
    model_options = ["Auto / Best Model", "Naive Bayes", "Logistic Regression"]
    def_idx = 1 if def_model == "Naive Bayes" else (2 if def_model == "Logistic Regression" else 0)

    col_sel1, col_sel2 = st.columns([2, 2])
    with col_sel1:
        model_choice = st.selectbox(
            "Classification Model:",
            options=model_options,
            index=def_idx,
            help=f"Default classifier set from Settings ({def_model}). Auto selects optimal model ({best_name}) based on test F1-Score."
        )

    # Email message input area
    message_input = st.text_area(
        "Email Content",
        placeholder="Paste an email message here...",
        height=180,
        key="analyze_text_input"
    )

    btn_col1, btn_col2, _ = st.columns([1, 1, 4])
    analyze_clicked = btn_col1.button("ANALYZE", type="primary", use_container_width=True)
    clear_clicked = btn_col2.button("CLEAR", use_container_width=True, on_click=_clear_analyze_input)

    if analyze_clicked:
        if not message_input or not message_input.strip():
            st.warning("Please enter an email message to analyze.")
        else:
            with st.spinner("Analyzing message through TF-IDF and trained classifier..."):
                try:
                    result = predict_message(message_input, model_choice)
                    
                    # Persist prediction if user authenticated and saving history is enabled
                    should_save = user_settings.get("save_history", True)
                    if user_id and should_save:
                        save_prediction(
                            user_id=user_id,
                            message=message_input,
                            prediction=result["prediction"],
                            confidence=result["confidence"],
                            model_used=result["model_name"]
                        )

                    st.divider()
                    st.markdown("### 📋 Prediction Result")

                    show_conf = user_settings.get("show_confidence_score", True)
                    show_prob = user_settings.get("show_probability_breakdown", True)
                    conf_thresh = int(user_settings.get("confidence_threshold", 70))

                    res_col1, res_col2, res_col3 = st.columns(3)
                    with res_col1:
                        if result["is_spam"]:
                            st.error(f"### 🚨 {result['prediction']}")
                        else:
                            st.success(f"### ✅ {result['prediction']}")
                    with res_col2:
                        if show_conf:
                            st.metric("Confidence", result["confidence_str"])
                        else:
                            st.metric("Confidence", "Hidden (Settings)")
                    with res_col3:
                        st.metric("Model Used", result["model_name"])

                    # Threshold notice
                    if result["confidence"] < conf_thresh:
                        st.warning(f"⚠️ Confidence ({result['confidence_str']}) is below your configured alert threshold ({conf_thresh}%). Secondary review advised.")

                    if show_prob:
                        saved_note = "✓ *Saved to personal prediction history.*" if should_save else "ℹ️ *History logging disabled in Settings.*"
                        st.caption(
                            f"Detailed Class Probabilities — **Spam Probability:** {result['spam_probability']}% | "
                            f"**Safe Probability:** {result['safe_probability']}% | {saved_note}"
                        )

                    if user_settings.get("enable_threat_intelligence", True):
                        if st.button("🛡️ Run Threat Analysis on this Message →", key="btn_goto_threat_from_analyze"):
                            st.session_state["threat_email_input"] = message_input
                            _set_active_tab("🛡️ Threat Intelligence")
                            st.rerun()

                except Exception as e:
                    st.error(f"Error executing prediction: {str(e)}")

    st.divider()
    st.button("← Back to Dashboard", key="btn_back_dash_analyze", on_click=_set_active_tab, args=("🏠 Dashboard",))


# -----------------------------------------------------------------------------
# SUB-VIEW: 📜 SCAN HISTORY (PHASE 5)
# -----------------------------------------------------------------------------
def render_history_page():
    render_page_header(
        icon="📜",
        title="Prediction History",
        subtitle="Review all previously analyzed emails with predictions, confidence scores, and risk levels.",
        icon_color="slate",
        badge="History"
    )

    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None

    if not user_id:
        st.warning("Please sign in to view your prediction history.")
        st.button("← Back to Dashboard", on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    # 1. Real Summary Statistics at Top
    summary = get_user_history_summary(user_id)
    sum_col1, sum_col2, sum_col3, sum_col4 = st.columns(4)
    with sum_col1:
        st.metric("Total Predictions", summary["total_predictions"])
    with sum_col2:
        st.metric("Spam Detected", summary["spam_detected"])
    with sum_col3:
        st.metric("Safe Detected", summary["safe_detected"])
    with sum_col4:
        st.metric("Average Confidence", f"{summary['average_confidence']:.2f}%" if summary["total_predictions"] > 0 else "N/A")

    st.divider()

    # If user has zero records at all in the database:
    if summary["total_predictions"] == 0:
        st.info("No predictions yet. Analyze an email to create your first history record.")
        st.button("Analyze an Email Now", type="primary", on_click=_set_active_tab, args=("🔍 Analyze Message",))
        st.divider()
        st.button("← Back to Dashboard", key="btn_back_dash_hist_empty", on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    # 2. Filters and Sorting Controls
    f_col1, f_col2, f_col3 = st.columns(3)
    with f_col1:
        pred_filter = st.selectbox(
            "Prediction Filter:",
            options=["All", "SPAM", "NOT SPAM"],
            index=0
        )
    with f_col2:
        model_filter = st.selectbox(
            "Model Filter:",
            options=["All", "Naive Bayes", "Logistic Regression"],
            index=0
        )
    with f_col3:
        sort_order = st.selectbox(
            "Sort Order:",
            options=["Newest", "Oldest", "Highest Confidence", "Lowest Confidence"],
            index=0
        )

    # 3. Retrieve User History Records
    history_records = get_user_prediction_history(
        user_id=user_id,
        prediction_filter=pred_filter,
        model_filter=model_filter,
        sort_order=sort_order
    )

    if not history_records:
        st.info("No predictions match the selected filter criteria.")
    else:
        st.markdown(f"#### Filtered Predictions ({len(history_records)} records)")

        # 4. History Table
        display_data = []
        for r in history_records:
            snippet = (r["message"][:60] + "...") if len(r["message"]) > 60 else r["message"]
            display_data.append({
                "Date & Time": r["timestamp"],
                "Prediction": r["prediction"],
                "Confidence": f"{r['confidence']:.2f}%",
                "Model": r["model_used"],
                "Message Preview": snippet
            })
        
        st.dataframe(pd.DataFrame(display_data), use_container_width=True)

        st.divider()

        # 5. History Details Inspector
        st.markdown("### 🔎 History Details")
        record_options = {f"Record #{r['id']} — [{r['prediction']}] {r['timestamp']} ({r['model_used']})": r for r in history_records}
        selected_record_label = st.selectbox("Select a prediction to inspect in full:", options=list(record_options.keys()))

        if selected_record_label:
            rec = record_options[selected_record_label]
            det_col1, det_col2, det_col3, det_col4 = st.columns(4)
            with det_col1:
                st.write(f"**Prediction:** `{rec['prediction']}`")
            with det_col2:
                st.write(f"**Confidence:** `{rec['confidence']:.2f}%`")
            with det_col3:
                st.write(f"**Model Used:** `{rec['model_used']}`")
            with det_col4:
                st.write(f"**Date & Time:** `{rec['timestamp']}`")

            st.text_area("Original Email Message", value=rec["message"], height=140, disabled=True)

    st.divider()

    # 6. Clear History
    st.markdown("### 🗑️ CLEAR HISTORY")
    with st.expander("Delete History Records"):
        st.warning("⚠️ Are you sure you want to clear your prediction history? This will permanently delete only your records.")
        confirm_clear = st.checkbox("I confirm that I want to delete my prediction history.", key="confirm_clear_history_box")
        
        if st.button("Confirm Delete History", type="secondary", disabled=not confirm_clear):
            deleted_count = clear_user_prediction_history(user_id)
            st.success(f"Successfully deleted {deleted_count} prediction record(s).")
            st.rerun()

    st.divider()
    st.button("← Back to Dashboard", key="btn_back_dash_history", on_click=_set_active_tab, args=("🏠 Dashboard",))


# -----------------------------------------------------------------------------
# SUB-VIEW: 📊 ANALYTICS (PHASE 6)
# -----------------------------------------------------------------------------
def render_analytics_page():
    render_page_header(
        icon="📊",
        title="Analytics",
        subtitle="Understand your email threat detection activity, model usage, and performance trends.",
        icon_color="blue",
        badge="Live Data"
    )

    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None

    if not user_id:
        st.warning("Please sign in to view analytics.")
        st.button("← Back to Dashboard", on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    # ── Date Range Filter ─────────────────────────────────────────────────────
    period_options = ["All Time", "Today", "Last 7 Days", "Last 30 Days"]
    group_options = ["Day", "Week"]

    filter_col1, filter_col2, _ = st.columns([2, 2, 4])
    with filter_col1:
        period = st.selectbox("Date Range:", period_options, index=0, key="analytics_period")
    with filter_col2:
        group_by = st.selectbox("Group Trend By:", group_options, index=0, key="analytics_group")

    st.divider()

    # ── Fetch real data from DB ────────────────────────────────────────────────
    summary = get_analytics_summary(user_id, period)
    models_info = check_models_status()
    metrics_data = models_info.get("metrics_data")

    # ═══════════════════════════════════════════════════════════════════════════
    # SECTION A: USER ACTIVITY
    # ═══════════════════════════════════════════════════════════════════════════
    st.markdown("## 👤 USER ACTIVITY")
    st.caption(f"Analytics for: **{user_info.get('full_name', 'User')}** — Period: *{period}*")

    if summary["total"] == 0:
        st.info("Analytics will appear after you analyze emails.")
        st.button(
            "Analyze an Email Now", type="primary",
            key="analytics_goto_analyze",
            on_click=_set_active_tab, args=("🔍 Analyze Message",)
        )
        # Still show Model Performance below even if no user predictions
    else:
        # ── 1. Overview Metrics ───────────────────────────────────────────────
        st.markdown("### Overview Metrics")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Scans", summary["total"])
        m2.metric("Spam Detected", summary["spam"])
        m3.metric("Safe Messages", summary["safe"])
        m4.metric("Spam Detection Rate", f"{summary['spam_rate']:.2f}%")

        c1, c2, c3 = st.columns(3)
        c1.metric("Average Confidence", f"{summary['avg_confidence']:.2f}%")
        c2.metric("Highest Confidence", f"{summary['max_confidence']:.2f}%")
        c3.metric("Lowest Confidence",  f"{summary['min_confidence']:.2f}%")

        st.divider()

        # ── 2. Spam vs Safe Distribution (Donut) ─────────────────────────────
        st.markdown("### Spam vs Safe Distribution")
        donut_fig = go.Figure(
            go.Pie(
                labels=["SPAM", "NOT SPAM"],
                values=[summary["spam"], summary["safe"]],
                hole=0.5,
                marker_colors=["#EF4444", "#22C55E"],
                textinfo="label+percent+value",
            )
        )
        donut_fig.update_layout(
            showlegend=True,
            height=350,
            margin=dict(t=20, b=20, l=20, r=20),
        )
        st.plotly_chart(donut_fig, use_container_width=True)

        st.divider()

        # ── 3. Prediction Activity Trend ──────────────────────────────────────
        st.markdown("### Prediction Activity")
        trend_data = get_prediction_trend(user_id, period, group_by)
        if not trend_data:
            st.info("Not enough data to show a trend for this period.")
        else:
            trend_df = pd.DataFrame(trend_data)
            trend_df.columns = ["Period", "Predictions"]
            trend_fig = px.bar(
                trend_df, x="Period", y="Predictions",
                labels={"Period": group_by, "Predictions": "Number of Predictions"},
                color_discrete_sequence=["#3B82F6"],
            )
            trend_fig.update_layout(height=300, margin=dict(t=20, b=20))
            st.plotly_chart(trend_fig, use_container_width=True)

        st.divider()

        # ── 4. Spam Detection Trend ───────────────────────────────────────────
        st.markdown("### Spam Detection Trend")
        spam_trend_data = get_spam_trend(user_id, period, group_by)
        if not spam_trend_data:
            st.info("Not enough data to show a spam trend for this period.")
        else:
            spam_trend_df = pd.DataFrame(spam_trend_data)
            spam_trend_df.columns = ["Period", "Spam Count"]
            spam_trend_fig = px.line(
                spam_trend_df, x="Period", y="Spam Count",
                markers=True,
                labels={"Period": group_by, "Spam Count": "Spam Detections"},
                color_discrete_sequence=["#EF4444"],
            )
            spam_trend_fig.update_layout(height=300, margin=dict(t=20, b=20))
            st.plotly_chart(spam_trend_fig, use_container_width=True)

        st.divider()

        # ── 5. Confidence Analysis ────────────────────────────────────────────
        st.markdown("### Confidence Analysis")
        conf_data = get_confidence_breakdown(user_id, period)
        averages = conf_data.get("averages", {})
        spam_conf_list = conf_data.get("spam_confidences", [])
        safe_conf_list = conf_data.get("safe_confidences", [])

        avg_spam_conf = averages.get("SPAM", {}).get("avg", 0.0)
        avg_safe_conf = averages.get("NOT SPAM", {}).get("avg", 0.0)
        ca1, ca2 = st.columns(2)
        ca1.metric("Average SPAM Confidence", f"{avg_spam_conf:.2f}%" if spam_conf_list else "N/A")
        ca2.metric("Average SAFE Confidence", f"{avg_safe_conf:.2f}%" if safe_conf_list else "N/A")

        if spam_conf_list or safe_conf_list:
            conf_traces = []
            if spam_conf_list:
                conf_traces.append(
                    go.Histogram(x=spam_conf_list, name="SPAM", marker_color="#EF4444",
                                 opacity=0.75, nbinsx=20)
                )
            if safe_conf_list:
                conf_traces.append(
                    go.Histogram(x=safe_conf_list, name="NOT SPAM", marker_color="#22C55E",
                                 opacity=0.75, nbinsx=20)
                )
            conf_fig = go.Figure(data=conf_traces)
            conf_fig.update_layout(
                barmode="overlay",
                xaxis_title="Confidence (%)",
                yaxis_title="Number of Predictions",
                height=300,
                margin=dict(t=20, b=20),
            )
            st.plotly_chart(conf_fig, use_container_width=True)
        else:
            st.info("No confidence data available for this period.")

        st.divider()

        # ── 6. Model Usage ────────────────────────────────────────────────────
        st.markdown("### Model Usage")
        model_usage = get_model_usage(user_id, period)
        if not model_usage:
            st.info("No model usage data for this period.")
        else:
            mu_df = pd.DataFrame(model_usage)
            mu_df.columns = ["Model", "Predictions", "Avg Confidence (%)"]
            mu_fig = px.bar(
                mu_df, x="Model", y="Predictions",
                text="Predictions",
                color="Model",
                color_discrete_sequence=["#6366F1", "#F59E0B"],
                labels={"Predictions": "Number of Predictions"},
            )
            mu_fig.update_layout(showlegend=False, height=300, margin=dict(t=20, b=20))
            st.plotly_chart(mu_fig, use_container_width=True)
            st.table(mu_df)

        st.divider()

        # ── 7. Detection Insights ─────────────────────────────────────────────
        st.markdown("### 💡 Detection Insights")
        if metrics_data:
            nb_f1 = metrics_data.get("naive_bayes", {}).get("f1_score", 0)
            lr_f1 = metrics_data.get("logistic_regression", {}).get("f1_score", 0)
            nb_recall = metrics_data.get("naive_bayes", {}).get("recall", 0)
            lr_recall = metrics_data.get("logistic_regression", {}).get("recall", 0)
            best_f1_model = "Naive Bayes" if nb_f1 >= lr_f1 else "Logistic Regression"
            best_recall_model = "Naive Bayes" if nb_recall >= lr_recall else "Logistic Regression"

            insights = []
            insights.append(
                f"📌 Spam accounts for **{summary['spam_rate']:.2f}%** of your analyzed messages."
            )
            insights.append(
                f"📌 Average prediction confidence is **{summary['avg_confidence']:.2f}%**."
            )
            insights.append(
                f"📌 **{best_f1_model}** currently has the highest F1 Score "
                f"({max(nb_f1, lr_f1)*100:.2f}%)."
            )
            insights.append(
                f"📌 **{best_recall_model}** has the highest Recall "
                f"({max(nb_recall, lr_recall)*100:.2f}%)."
            )
            if model_usage:
                top_model = model_usage[0]["model_used"]
                top_count = model_usage[0]["count"]
                insights.append(
                    f"📌 **{top_model}** is the most used model with {top_count} prediction(s)."
                )
            for insight in insights:
                st.markdown(f"> {insight}")
        st.divider()

    # ═══════════════════════════════════════════════════════════════════════════
    # SECTION B: MODEL PERFORMANCE (global — not user-specific)
    # ═══════════════════════════════════════════════════════════════════════════
    st.markdown("## 🤖 MODEL PERFORMANCE")
    st.caption("Test-set evaluation results from the trained ML models (global, not user-specific).")

    if not metrics_data:
        st.warning("Model evaluation data is not available. Please train models first.")
        st.button("← Back to Dashboard", key="btn_back_dash_analytics_no_model",
                  on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    nb = metrics_data.get("naive_bayes", {})
    lr = metrics_data.get("logistic_regression", {})
    best_name = metrics_data.get("best_model_name", "Naive Bayes")
    selection_reason = metrics_data.get("selection_reason", "")

    st.success(f"🏆 **Best Model: {best_name}** — *{selection_reason}*")

    # ── 8. Model Metrics Table ────────────────────────────────────────────────
    st.markdown("### Model Metrics (Test Set)")
    perf_col1, perf_col2 = st.columns(2)
    with perf_col1:
        st.markdown("#### Naive Bayes")
        nb_col1, nb_col2 = st.columns(2)
        nb_col1.metric("Accuracy",  f"{nb.get('accuracy', 0)*100:.2f}%")
        nb_col2.metric("Precision", f"{nb.get('precision', 0)*100:.2f}%")
        nb_col3, nb_col4 = st.columns(2)
        nb_col3.metric("Recall",   f"{nb.get('recall', 0)*100:.2f}%")
        nb_col4.metric("F1 Score", f"{nb.get('f1_score', 0)*100:.2f}%")
    with perf_col2:
        st.markdown("#### Logistic Regression")
        lr_col1, lr_col2 = st.columns(2)
        lr_col1.metric("Accuracy",  f"{lr.get('accuracy', 0)*100:.2f}%")
        lr_col2.metric("Precision", f"{lr.get('precision', 0)*100:.2f}%")
        lr_col3, lr_col4 = st.columns(2)
        lr_col3.metric("Recall",   f"{lr.get('recall', 0)*100:.2f}%")
        lr_col4.metric("F1 Score", f"{lr.get('f1_score', 0)*100:.2f}%")

    st.divider()

    # ── 9. Model Comparison Chart ─────────────────────────────────────────────
    st.markdown("### Model Comparison")
    metric_names = ["Accuracy", "Precision", "Recall", "F1 Score"]
    nb_values  = [nb.get("accuracy", 0)*100, nb.get("precision", 0)*100,
                  nb.get("recall", 0)*100,    nb.get("f1_score", 0)*100]
    lr_values  = [lr.get("accuracy", 0)*100, lr.get("precision", 0)*100,
                  lr.get("recall", 0)*100,    lr.get("f1_score", 0)*100]

    comp_fig = go.Figure()
    comp_fig.add_trace(go.Bar(
        name="Naive Bayes", x=metric_names, y=nb_values,
        marker_color="#6366F1", text=[f"{v:.2f}%" for v in nb_values], textposition="outside"
    ))
    comp_fig.add_trace(go.Bar(
        name="Logistic Regression", x=metric_names, y=lr_values,
        marker_color="#F59E0B", text=[f"{v:.2f}%" for v in lr_values], textposition="outside"
    ))
    comp_fig.update_layout(
        barmode="group",
        yaxis=dict(range=[0, 110], title="Score (%)"),
        xaxis_title="Metric",
        height=380,
        margin=dict(t=20, b=20),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    st.plotly_chart(comp_fig, use_container_width=True)

    st.divider()

    # ── 10. Confusion Matrices ────────────────────────────────────────────────
    st.markdown("### Confusion Matrices (Test Set)")
    cm_col1, cm_col2 = st.columns(2)

    with cm_col1:
        st.markdown("#### Naive Bayes")
        nb_cm = nb.get("confusion_matrix", [[0, 0], [0, 0]])
        nb_cm_df = pd.DataFrame(
            nb_cm,
            index=["Actual Safe", "Actual Spam"],
            columns=["Predicted Safe", "Predicted Spam"]
        )
        nb_heat = px.imshow(
            nb_cm_df,
            text_auto=True,
            color_continuous_scale="Blues",
            aspect="auto",
        )
        nb_heat.update_layout(height=280, margin=dict(t=20, b=20))
        st.plotly_chart(nb_heat, use_container_width=True)
        st.caption(f"Test samples: {metrics_data.get('test_samples', 0)}")

    with cm_col2:
        st.markdown("#### Logistic Regression")
        lr_cm = lr.get("confusion_matrix", [[0, 0], [0, 0]])
        lr_cm_df = pd.DataFrame(
            lr_cm,
            index=["Actual Safe", "Actual Spam"],
            columns=["Predicted Safe", "Predicted Spam"]
        )
        lr_heat = px.imshow(
            lr_cm_df,
            text_auto=True,
            color_continuous_scale="Oranges",
            aspect="auto",
        )
        lr_heat.update_layout(height=280, margin=dict(t=20, b=20))
        st.plotly_chart(lr_heat, use_container_width=True)
        st.caption(f"Test samples: {metrics_data.get('test_samples', 0)}")

    st.divider()
    st.button("← Back to Dashboard", key="btn_back_dash_analytics",
              on_click=_set_active_tab, args=("🏠 Dashboard",))


# -----------------------------------------------------------------------------
# SUB-VIEW: 🤖 MODEL LAB (PHASE 7)
# -----------------------------------------------------------------------------
def render_model_lab():
    render_page_header(
        icon="🤖",
        title="Model Evaluation",
        subtitle="Performance benchmarks and classification metrics for trained ML models — Naive Bayes & Logistic Regression.",
        icon_color="purple",
        badge="ML Engine"
    )

    models_info = check_models_status()
    metrics_data = models_info.get("metrics_data")

    if not metrics_data or not models_info.get("ml_system_ready"):
        st.warning("Model evaluation data or artifacts are not available. Please train models first.")
        if st.button("Train Models Now", type="primary"):
            with st.spinner("Training models..."):
                train_and_evaluate_models()
                st.success("Models trained successfully!")
                st.rerun()
        st.button("← Back to Dashboard", key="btn_back_dash_modellab_empty", on_click=_set_active_tab, args=("🏠 Dashboard",))
        return

    # Extract metrics from actual saved metrics
    nb = metrics_data.get("naive_bayes", {})
    lr = metrics_data.get("logistic_regression", {})
    nb_f1 = nb.get("f1_score", 0.0)
    lr_f1 = lr.get("f1_score", 0.0)
    nb_acc = nb.get("accuracy", 0.0)
    lr_acc = lr.get("accuracy", 0.0)
    nb_prec = nb.get("precision", 0.0)
    lr_prec = lr.get("precision", 0.0)
    nb_rec = nb.get("recall", 0.0)
    lr_rec = lr.get("recall", 0.0)

    # 1. Current Recommended Model (Dynamic based on F1 Score)
    st.markdown("### 🏆 CURRENT RECOMMENDED MODEL")
    if nb_f1 >= lr_f1:
        rec_model = "Naive Bayes"
        rec_reason = f"Naive Bayes currently provides the highest F1 score ({nb_f1*100:.2f}% vs {lr_f1*100:.2f}%) among the evaluated models on the test set, achieving an optimal balance between precision ({nb_prec*100:.2f}%) and recall ({nb_rec*100:.2f}%)."
    else:
        rec_model = "Logistic Regression"
        rec_reason = f"Logistic Regression currently provides the highest F1 score ({lr_f1*100:.2f}% vs {nb_f1*100:.2f}%) among the evaluated models on the test set, achieving an optimal balance between precision ({lr_prec*100:.2f}%) and recall ({lr_rec*100:.2f}%)."
    
    st.success(f"**Recommended Model:** {rec_model}\n\n*{rec_reason}*")

    st.divider()

    # 2. Model Overview
    st.markdown("### 🧠 MODEL OVERVIEW")
    ov_col1, ov_col2, ov_col3 = st.columns(3)

    with ov_col1:
        st.markdown("#### Naive Bayes")
        st.write("**Type:** Probabilistic Classifier")
        st.write("**Purpose:** Spam Email Classification")
        st.write(
            "Applies Bayes' Theorem under the conditional independence assumption between words. "
            "It computes class prior probabilities and word likelihoods, multiplying them to determine "
            "the posterior probability of an email being spam versus safe."
        )

    with ov_col2:
        st.markdown("#### Logistic Regression")
        st.write("**Type:** Binary Classifier")
        st.write("**Purpose:** Spam Email Classification")
        st.write(
            "Estimates the probability of an email belonging to the spam or safe class using a logistic "
            "sigmoid function applied to a linear combination of weighted TF-IDF features. "
            "Optimizes decision boundaries using L2 regularization."
        )

    with ov_col3:
        st.markdown("#### TF-IDF")
        st.write("**Type:** Text Feature Extraction")
        st.write("**Purpose:** Convert email text into numerical features")
        st.write(
            "Term Frequency - Inverse Document Frequency represents important words numerically. "
            "It rewards words that appear frequently in a specific message while penalizing generic terms "
            "that appear commonly across all messages in the corpus."
        )

    st.divider()

    # 3. Model Information & File Status
    st.markdown("### 📁 MODEL ARTIFACTS & STATUS")
    artifacts_data = [
        {
            "Component": "Naive Bayes Classifier",
            "Algorithm / Type": "Multinomial Naive Bayes",
            "Feature Representation": "TF-IDF Vector Space",
            "Training Status": "Trained",
            "File Status": "Available" if models_info.get("naive_bayes_available") else "Missing",
            "File Location": "models/naive_bayes_model.pkl"
        },
        {
            "Component": "Logistic Regression Classifier",
            "Algorithm / Type": "Logistic Regression (L2)",
            "Feature Representation": "TF-IDF Vector Space",
            "Training Status": "Trained",
            "File Status": "Available" if models_info.get("logistic_regression_available") else "Missing",
            "File Location": "models/logistic_regression_model.pkl"
        },
        {
            "Component": "TF-IDF Vectorizer",
            "Algorithm / Type": "TfidfVectorizer (sklearn)",
            "Feature Representation": "Word N-gram Frequencies",
            "Training Status": "Fitted",
            "File Status": "Available" if models_info.get("tfidf_available") else "Missing",
            "File Location": "models/tfidf_vectorizer.pkl"
        },
        {
            "Component": "Model Metrics Store",
            "Algorithm / Type": "Test-Set Evaluation Cache",
            "Feature Representation": "JSON Structured Data",
            "Training Status": "Generated",
            "File Status": "Available" if metrics_data else "Missing",
            "File Location": "models/model_metrics.json"
        }
    ]
    st.dataframe(pd.DataFrame(artifacts_data), use_container_width=True)

    st.divider()

    # 4. Feature Extraction & Training Information
    st.markdown("### ⚙️ TF-IDF FEATURE EXTRACTION & TRAINING INFO")
    try:
        loaded_artifacts = get_loaded_models()
        tfidf_obj = loaded_artifacts.get("tfidf")
        vocab_size = len(tfidf_obj.vocabulary_) if hasattr(tfidf_obj, "vocabulary_") else "Not available"
        ngram_val = str(tfidf_obj.ngram_range) if hasattr(tfidf_obj, "ngram_range") else "Not available"
        stop_words_val = str(tfidf_obj.stop_words) if hasattr(tfidf_obj, "stop_words") else "Not available"
        norm_val = str(tfidf_obj.norm) if hasattr(tfidf_obj, "norm") else "Not available"
    except Exception:
        vocab_size = "Not available"
        ngram_val = "Not available"
        stop_words_val = "Not available"
        norm_val = "Not available"

    fe_col1, fe_col2, fe_col3, fe_col4 = st.columns(4)
    with fe_col1:
        st.metric("Vocabulary Size", f"{vocab_size:,}" if isinstance(vocab_size, int) else vocab_size)
    with fe_col2:
        st.metric("N-gram Range", ngram_val)
    with fe_col3:
        st.metric("Stop Words", stop_words_val)
    with fe_col4:
        st.metric("Normalization", norm_val)

    st.markdown("##### 📚 Dataset & Split Summary")
    ds_col1, ds_col2, ds_col3, ds_col4 = st.columns(4)
    with ds_col1:
        st.metric("Dataset File", str(metrics_data.get("dataset_filename", "spam.csv")))
    with ds_col2:
        st.metric("Total Samples", f"{metrics_data.get('dataset_total_samples', 0):,}")
    with ds_col3:
        st.metric("Training Samples (80%)", f"{metrics_data.get('train_samples', 0):,}")
    with ds_col4:
        st.metric("Testing Samples (20%)", f"{metrics_data.get('test_samples', 0):,}")

    st.divider()

    # 5. Model Performance
    st.markdown("### 📊 MODEL PERFORMANCE (TEST EVALUATION)")
    perf_col1, perf_col2 = st.columns(2)

    with perf_col1:
        st.markdown("#### 🔹 Naive Bayes")
        nb_m1, nb_m2 = st.columns(2)
        nb_m1.metric("Accuracy", f"{nb_acc * 100:.2f}%")
        nb_m2.metric("Precision", f"{nb_prec * 100:.2f}%")
        nb_m3, nb_m4 = st.columns(2)
        nb_m3.metric("Recall", f"{nb_rec * 100:.2f}%")
        nb_m4.metric("F1 Score", f"{nb_f1 * 100:.2f}%")

    with perf_col2:
        st.markdown("#### 🔹 Logistic Regression")
        lr_m1, lr_m2 = st.columns(2)
        lr_m1.metric("Accuracy", f"{lr_acc * 100:.2f}%")
        lr_m2.metric("Precision", f"{lr_prec * 100:.2f}%")
        lr_m3, lr_m4 = st.columns(2)
        lr_m3.metric("Recall", f"{lr_rec * 100:.2f}%")
        lr_m4.metric("F1 Score", f"{lr_f1 * 100:.2f}%")

    st.markdown("##### Detailed Metrics Comparison")
    comp_data = {
        "Metric": ["Accuracy", "Precision", "Recall", "F1 Score"],
        "Naive Bayes": [
            f"{nb_acc * 100:.2f}%",
            f"{nb_prec * 100:.2f}%",
            f"{nb_rec * 100:.2f}%",
            f"{nb_f1 * 100:.2f}%"
        ],
        "Logistic Regression": [
            f"{lr_acc * 100:.2f}%",
            f"{lr_prec * 100:.2f}%",
            f"{lr_rec * 100:.2f}%",
            f"{lr_f1 * 100:.2f}%"
        ],
        "Optimal Model": [
            "Naive Bayes" if nb_acc >= lr_acc else "Logistic Regression",
            "Naive Bayes" if nb_prec >= lr_prec else "Logistic Regression",
            "Naive Bayes" if nb_rec >= lr_rec else "Logistic Regression",
            "Naive Bayes" if nb_f1 >= lr_f1 else "Logistic Regression"
        ]
    }
    st.table(pd.DataFrame(comp_data))

    st.divider()

    # 6. Model Comparison Chart
    st.markdown("### 📈 MODEL COMPARISON")
    metric_names = ["Accuracy", "Precision", "Recall", "F1 Score"]
    nb_values = [nb_acc * 100, nb_prec * 100, nb_rec * 100, nb_f1 * 100]
    lr_values = [lr_acc * 100, lr_prec * 100, lr_rec * 100, lr_f1 * 100]

    comp_fig = go.Figure()
    comp_fig.add_trace(go.Bar(
        name="Naive Bayes",
        x=metric_names,
        y=nb_values,
        marker_color="#6366F1",
        text=[f"{v:.2f}%" for v in nb_values],
        textposition="outside"
    ))
    comp_fig.add_trace(go.Bar(
        name="Logistic Regression",
        x=metric_names,
        y=lr_values,
        marker_color="#F59E0B",
        text=[f"{v:.2f}%" for v in lr_values],
        textposition="outside"
    ))
    comp_fig.update_layout(
        barmode="group",
        yaxis=dict(range=[0, 115], title="Score (%)"),
        xaxis_title="Evaluation Metric",
        height=380,
        margin=dict(t=20, b=20),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
    )
    st.plotly_chart(comp_fig, use_container_width=True)

    st.divider()

    # 7. Confusion Matrices
    st.markdown("### 🔲 CONFUSION MATRICES (TEST EVALUATION)")
    cm_col1, cm_col2 = st.columns(2)

    nb_cm = nb.get("confusion_matrix", [[0, 0], [0, 0]])
    lr_cm = lr.get("confusion_matrix", [[0, 0], [0, 0]])

    # nb_cm: [[TN, FP], [FN, TP]]
    nb_tn, nb_fp = nb_cm[0][0], nb_cm[0][1]
    nb_fn, nb_tp = nb_cm[1][0], nb_cm[1][1]

    lr_tn, lr_fp = lr_cm[0][0], lr_cm[0][1]
    lr_fn, lr_tp = lr_cm[1][0], lr_cm[1][1]

    with cm_col1:
        st.markdown("#### Naive Bayes Confusion Matrix")
        nb_cm_df = pd.DataFrame(
            nb_cm,
            index=["Actual Safe (Ham)", "Actual Spam"],
            columns=["Predicted Safe", "Predicted Spam"]
        )
        nb_heat = px.imshow(
            nb_cm_df,
            text_auto=True,
            color_continuous_scale="Blues",
            aspect="auto"
        )
        nb_heat.update_layout(height=260, margin=dict(t=10, b=10))
        st.plotly_chart(nb_heat, use_container_width=True)
        st.caption(
            f"**True Negatives (TN):** {nb_tn} | **False Positives (FP):** {nb_fp} | "
            f"**False Negatives (FN):** {nb_fn} | **True Positives (TP):** {nb_tp}"
        )

    with cm_col2:
        st.markdown("#### Logistic Regression Confusion Matrix")
        lr_cm_df = pd.DataFrame(
            lr_cm,
            index=["Actual Safe (Ham)", "Actual Spam"],
            columns=["Predicted Safe", "Predicted Spam"]
        )
        lr_heat = px.imshow(
            lr_cm_df,
            text_auto=True,
            color_continuous_scale="Oranges",
            aspect="auto"
        )
        lr_heat.update_layout(height=260, margin=dict(t=10, b=10))
        st.plotly_chart(lr_heat, use_container_width=True)
        st.caption(
            f"**True Negatives (TN):** {lr_tn} | **False Positives (FP):** {lr_fp} | "
            f"**False Negatives (FN):** {lr_fn} | **True Positives (TP):** {lr_tp}"
        )

    st.divider()

    # 8. Live Prediction Demo & Side-by-Side Comparison
    st.markdown("### 🧪 MODEL PREDICTION LAB")
    st.write("Enter an email message below to test individual classifiers or compare both side-by-side using real trained weights.")

    demo_email = st.text_area(
        "Email Message Input:",
        placeholder="Type or paste an email message to test...",
        height=130,
        key="model_lab_email_input"
    )

    demo_col1, demo_col2 = st.columns([2, 2])
    with demo_col1:
        selected_demo_model = st.selectbox(
            "Select Single Model:",
            options=["Naive Bayes", "Logistic Regression"],
            key="model_lab_select_model"
        )

    btn_row1, btn_row2, btn_row3, _ = st.columns([2, 2, 1.5, 3.5])
    run_single = btn_row1.button("RUN MODEL", type="primary", use_container_width=True)
    run_compare = btn_row2.button("COMPARE BOTH MODELS", use_container_width=True)
    clear_demo = btn_row3.button("CLEAR", use_container_width=True, on_click=_clear_model_lab_input)

    # Handle Single Model Run
    if run_single:
        if not demo_email or not demo_email.strip():
            st.warning("Please enter an email message before running the model.")
        else:
            try:
                res = predict_message(demo_email, selected_demo_model)
                st.divider()
                st.markdown("#### 🎯 Single Model Prediction Result")
                r_col1, r_col2, r_col3 = st.columns(3)
                with r_col1:
                    if res["is_spam"]:
                        st.error(f"### 🚨 {res['prediction']}")
                    else:
                        st.success(f"### ✅ {res['prediction']}")
                with r_col2:
                    st.metric("Confidence", res["confidence_str"])
                with r_col3:
                    st.metric("Model", res["model_name"])

                st.markdown("##### 🔬 Prediction Explanation")
                st.info(
                    f"**Text Processing:** TF-IDF (Normalized word unigrams)\n\n"
                    f"**Classifier:** {res['model_name']}\n\n"
                    f"**Output:** `{res['prediction']}`\n\n"
                    f"**Confidence:** `{res['confidence_str']}` (Spam: {res['spam_probability']}% | Safe: {res['safe_probability']}%)\n\n"
                    f"*Note: The input was preprocessed and vectorized into high-dimensional TF-IDF space, then scored against the trained classification boundary.*"
                )
            except Exception as e:
                st.error(f"Error executing prediction: {str(e)}")

    # Handle Side-by-Side Comparison
    if run_compare:
        if not demo_email or not demo_email.strip():
            st.warning("Please enter an email message before comparing models.")
        else:
            try:
                res_nb = predict_message(demo_email, "Naive Bayes")
                res_lr = predict_message(demo_email, "Logistic Regression")

                st.divider()
                st.markdown("#### ⚖️ Side-by-Side Model Comparison")

                cmp_col1, cmp_col2 = st.columns(2)
                with cmp_col1:
                    st.markdown("##### 🔹 Naive Bayes")
                    if res_nb["is_spam"]:
                        st.error(f"**Prediction:** {res_nb['prediction']}")
                    else:
                        st.success(f"**Prediction:** {res_nb['prediction']}")
                    st.metric("Confidence", res_nb["confidence_str"])
                    st.caption(f"Spam Probability: {res_nb['spam_probability']}% | Safe Probability: {res_nb['safe_probability']}%")

                with cmp_col2:
                    st.markdown("##### 🔹 Logistic Regression")
                    if res_lr["is_spam"]:
                        st.error(f"**Prediction:** {res_lr['prediction']}")
                    else:
                        st.success(f"**Prediction:** {res_lr['prediction']}")
                    st.metric("Confidence", res_lr["confidence_str"])
                    st.caption(f"Spam Probability: {res_lr['spam_probability']}% | Safe Probability: {res_lr['safe_probability']}%")

                # Summary Table
                agreement = "✅ Both Agree" if res_nb["prediction"] == res_lr["prediction"] else "⚠️ Models Disagree"
                comp_table = [
                    {
                        "Model": "Naive Bayes",
                        "Prediction": res_nb["prediction"],
                        "Confidence": res_nb["confidence_str"],
                        "Spam Prob": f"{res_nb['spam_probability']}%",
                        "Safe Prob": f"{res_nb['safe_probability']}%",
                        "Status": agreement
                    },
                    {
                        "Model": "Logistic Regression",
                        "Prediction": res_lr["prediction"],
                        "Confidence": res_lr["confidence_str"],
                        "Spam Prob": f"{res_lr['spam_probability']}%",
                        "Safe Prob": f"{res_lr['safe_probability']}%",
                        "Status": agreement
                    }
                ]
                st.table(pd.DataFrame(comp_table))

                st.markdown("##### 🔬 Prediction Explanation")
                st.info(
                    f"**Text Processing:** TF-IDF feature extraction was applied uniformly to the input text.\n\n"
                    f"**Agreement:** {agreement} (`{res_nb['prediction']}` vs `{res_lr['prediction']}`).\n\n"
                    f"**Classifier Behavior:** Naive Bayes relies on word-level likelihood multipliers assuming conditional independence, "
                    f"while Logistic Regression evaluates a regularized linear dot product against the learned weight vector."
                )
            except Exception as e:
                st.error(f"Error executing comparison: {str(e)}")

    st.divider()

    # 9. Retraining Option (Optional utility preserved)
    with st.expander("🔄 Retrain Models from Dataset"):
        st.write("Retrain the models using the current email dataset (`data/spam.csv`).")
        if st.button("Retrain All Models", key="btn_retrain_model_lab"):
            with st.spinner("Retraining Naive Bayes and Logistic Regression..."):
                train_and_evaluate_models()
                st.success("Models retrained and evaluated successfully!")
                st.rerun()

    st.divider()

    # 10. Navigation Links
    nav_col1, nav_col2, nav_col3 = st.columns(3)
    with nav_col1:
        st.button("← Back to Dashboard", key="btn_back_dash_modellab", on_click=_set_active_tab, args=("🏠 Dashboard",))
    with nav_col2:
        st.button("🔍 Go to Analyze Message", key="btn_goto_analyze_modellab", on_click=_set_active_tab, args=("🔍 Analyze Message",))
    with nav_col3:
        st.button("📊 View Analytics", key="btn_goto_analytics_modellab", on_click=_set_active_tab, args=("📊 Analytics",))


# -----------------------------------------------------------------------------
# SUB-VIEW: 🛡️ THREAT INTELLIGENCE (PHASE 8)
# -----------------------------------------------------------------------------
def render_threat_intelligence_page():
    render_page_header(
        icon="🛡️",
        title="Threat Intelligence",
        subtitle="Identify suspicious patterns, phishing indicators, malicious URLs, and security threats in emails — analyzed locally, no data transmitted externally.",
        icon_color="red",
        badge="Heuristic Engine"
    )

    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None

    # Prefill from Analyze Message if passed
    prefill_text = st.session_state.get("threat_email_input", "")

    # Input Form
    st.markdown("### 📥 Email Threat Analysis Input")
    ti_message = st.text_area(
        "Email Message",
        value=prefill_text,
        placeholder="Paste an email message for threat analysis...",
        height=150,
        key="ti_msg_input_widget"
    )

    sender_col, _ = st.columns([2, 2])
    with sender_col:
        ti_sender = st.text_input(
            "Sender Email (Optional):",
            placeholder="e.g. security-alert@service.com",
            key="ti_sender_input_widget"
        )

    btn_t1, btn_t2, _ = st.columns([2, 1.5, 4.5])
    analyze_threat_clicked = btn_t1.button("ANALYZE THREAT", type="primary", use_container_width=True)
    clear_threat_clicked = btn_t2.button("CLEAR", use_container_width=True, on_click=_clear_threat_input)

    # Trigger analysis
    if analyze_threat_clicked:
        if not ti_message or not ti_message.strip():
            st.warning("Please enter an email message before running threat analysis.")
        else:
            with st.spinner("Inspecting message for security signals, phishing patterns, and heuristic risk..."):
                try:
                    report = perform_threat_analysis(ti_message, sender=ti_sender)
                    st.session_state["ti_last_report"] = report

                    # Load user settings to check history saving
                    ti_settings = get_user_settings(user_id) if user_id else dict(DEFAULT_USER_SETTINGS)
                    if user_id and ti_settings.get("save_history", True):
                        save_threat_analysis(
                            user_id=user_id,
                            risk_score=report["risk_info"]["score"],
                            threat_level=report["risk_info"]["threat_level"],
                            indicator_count=report["structure_stats"]["total_indicators_detected"],
                            link_count=report["structure_stats"]["url_count"],
                            ml_prediction=report["ml_result"]["prediction"],
                            message_preview=ti_message
                        )
                except Exception as e:
                    st.error(f"Error performing threat analysis: {str(e)}")

    report = st.session_state.get("ti_last_report")

    if report:
        st.divider()
        ml_res = report["ml_result"]
        risk_info = report["risk_info"]
        urls = report["urls"]
        keywords_info = report["keywords_info"]
        urgency_info = report["urgency_info"]
        phishing_indicators = report["phishing_indicators"]
        sender_info = report["sender_info"]
        structure_stats = report["structure_stats"]
        recommendations = report["recommendations"]

        # 1. THREAT OVERVIEW & ML CLASSIFICATION
        st.markdown("## 🔍 THREAT OVERVIEW")
        
        top_col1, top_col2 = st.columns([1, 1])
        with top_col1:
            st.markdown("#### 🤖 Machine Learning Classification")
            m_c1, m_c2 = st.columns(2)
            with m_c1:
                if ml_res["is_spam"]:
                    st.error(f"### 🚨 {ml_res['prediction']}")
                else:
                    st.success(f"### ✅ {ml_res['prediction']}")
            with m_c2:
                st.metric("Model Confidence", ml_res["confidence_str"])
            
            st.caption(
                f"**Evaluated Model:** {ml_res['model_name']} | "
                f"**Spam Probability:** {ml_res['spam_probability']}% | "
                f"**Safe Probability:** {ml_res['safe_probability']}%"
            )

        with top_col2:
            st.markdown("#### 🛡️ Security Risk Score")
            score_val = risk_info["score"]
            threat_lvl = risk_info["threat_level"]
            
            r_c1, r_c2 = st.columns(2)
            with r_c1:
                if threat_lvl in ["CRITICAL RISK", "HIGH RISK"]:
                    st.error(f"### ⚠️ {threat_lvl}")
                elif threat_lvl == "MEDIUM RISK":
                    st.warning(f"### ⚡ {threat_lvl}")
                else:
                    st.success(f"### 🛡️ {threat_lvl}")
            with r_c2:
                st.metric("SpamShield Risk Score", f"{score_val:.1f} / 100")

            st.caption("Heuristic security indicator (0–100) combining ML predictions, social engineering signals, link analysis, and phishing indicators.")

        st.info(
            "ℹ️ *Note: This score is a heuristic security indicator and is not a guarantee that an email is malicious. "
            "The ML classification and heuristic threat analysis operate as complementary, independent security layers.*"
        )

        st.divider()

        # 2. THREAT SUMMARY
        st.markdown("### 📋 THREAT SUMMARY")
        sum_c1, sum_c2, sum_c3, sum_c4 = st.columns(4)
        sum_c1.metric("ML Classification", ml_res["prediction"])
        sum_c2.metric("Risk Score", f"{score_val:.1f} / 100")
        sum_c3.metric("Threat Level", threat_lvl)
        sum_c4.metric("Risk Indicators", structure_stats["total_indicators_detected"])

        sum_c5, sum_c6, sum_c7, sum_c8 = st.columns(4)
        sum_c5.metric("Links Found", structure_stats["url_count"])
        sum_c6.metric("Urgency Signal", "Detected" if urgency_info["detected"] else "Not Detected")
        
        phish_map = {p["name"]: p for p in phishing_indicators}
        cred_det = phish_map.get("Credential Request", {}).get("detected", False)
        fin_det = phish_map.get("Financial Request", {}).get("detected", False)
        sum_c7.metric("Credential Request", "Detected" if cred_det else "Not Detected")
        sum_c8.metric("Financial Request", "Detected" if fin_det else "Not Detected")

        st.divider()

        # 3. THREAT INDICATOR BREAKDOWN TABLE
        st.markdown("### 📊 THREAT INDICATOR BREAKDOWN")
        breakdown_items = risk_info.get("breakdown", [])
        if breakdown_items:
            b_data = []
            for b in breakdown_items:
                b_data.append({
                    "Indicator": b["factor"],
                    "Category": b["category"],
                    "Risk Contribution": f"+{b['points']} pts",
                    "Evidence / Observation": b["evidence"]
                })
            st.table(pd.DataFrame(b_data))
        else:
            st.success("✅ No suspicious threat factors detected. Zero heuristic risk points assigned.")

        st.divider()

        # 4. SUSPICIOUS KEYWORDS
        st.markdown("### 🔍 SUSPICIOUS KEYWORDS")
        detected_kw = keywords_info.get("detected_list", [])
        cat_counts = keywords_info.get("category_counts", {})

        kc1, kc2, kc3, kc4 = st.columns(4)
        kc1.metric("Urgency Keywords", cat_counts.get("Urgency", 0))
        kc2.metric("Financial Keywords", cat_counts.get("Financial", 0))
        kc3.metric("Credential Keywords", cat_counts.get("Credentials", 0))
        kc4.metric("Security Keywords", cat_counts.get("Security", 0))

        if detected_kw:
            st.markdown("##### Detected Indicators")
            kw_df = pd.DataFrame(detected_kw)
            kw_df.columns = ["Keyword", "Category", "Occurrences"]
            st.dataframe(kw_df, use_container_width=True)
        else:
            st.info("No suspicious keywords detected in the message.")

        st.divider()

        # 5. URGENCY ANALYSIS
        st.markdown("### ⏳ URGENCY ANALYSIS")
        if urgency_info["detected"]:
            st.warning(f"⚠️ **Urgency Signal Detected:** {len(urgency_info['phrases'])} high-pressure phrase(s) identified.")
            st.write("Matching phrases found:")
            for ph in urgency_info["phrases"]:
                st.markdown(f"- `\"{ph}\"`")
            st.caption("Urgency is a classic social engineering tactic intended to panic recipients into taking action without verification.")
        else:
            st.success("✅ **Urgency Signal:** Not Detected. The message does not exhibit aggressive urgency pressure patterns.")

        st.divider()

        # 6. PHISHING INDICATORS
        st.markdown("### 🎣 PHISHING INDICATORS")
        st.caption("Detection does NOT automatically mean malicious. It highlights common risk vectors.")
        
        p_table = []
        for p in phishing_indicators:
            evidence_str = ", ".join(p["evidence"]) if p["evidence"] else "None"
            p_table.append({
                "Risk Signal": p["name"],
                "Status": p["status"],
                "Evidence": evidence_str,
                "Description": p["description"]
            })
        st.table(pd.DataFrame(p_table))

        st.divider()

        # 7. LINK ANALYSIS & SHORTENED URLS
        st.markdown("### 🔗 LINK ANALYSIS")
        st.metric("Links Found", len(urls))

        if urls:
            shortened_found = [u for u in urls if u["is_shortened"]]
            if shortened_found:
                st.warning(
                    "⚠️ **SHORTENED URL DETECTED:** "
                    "Shortened URLs (e.g. bit.ly, tinyurl) can obscure the final destination and should be handled carefully."
                )

            http_found = [u for u in urls if u["is_http"]]
            if http_found:
                st.warning("⚠️ **INSECURE PROTOCOL DETECTED:** Unencrypted HTTP connection. Sensitive data sent to this link is unencrypted.")

            link_table = []
            for u in urls:
                flags = ", ".join(u["suspicious_flags"]) if u["suspicious_flags"] else "Clean"
                link_table.append({
                    "URL": u["url"],
                    "Domain": u["domain"],
                    "Protocol": u["protocol"],
                    "Shortened": "Yes" if u["is_shortened"] else "No",
                    "Suspicious Characteristics": flags
                })
            st.dataframe(pd.DataFrame(link_table), use_container_width=True)
        else:
            st.info("No links or URLs detected in this email message.")

        st.divider()

        # 8. SENDER ANALYSIS
        st.markdown("### ✉️ SENDER ANALYSIS")
        if sender_info["provided"]:
            s_c1, s_c2 = st.columns(2)
            s_c1.write(f"**Sender Email:** `{sender_info['email']}`")
            s_c2.write(f"**Domain:** `{sender_info['domain']}`")
            if sender_info["suspicious_flags"]:
                for flag in sender_info["suspicious_flags"]:
                    st.warning(f"⚠️ {flag}")
                st.caption("Sender domain requires additional verification.")
            else:
                st.success(f"✅ {sender_info['status_text']}")
        else:
            st.caption("No sender address provided for this scan. Enter a sender email above to perform sender domain validation.")

        st.divider()

        # 9. MESSAGE STRUCTURE ANALYSIS
        st.markdown("### 📐 MESSAGE STRUCTURE ANALYSIS")
        ms1, ms2, ms3 = st.columns(3)
        ms1.metric("Message Length", f"{structure_stats['message_length']} chars")
        ms2.metric("Word Count", structure_stats["word_count"])
        ms3.metric("Links Count", structure_stats["url_count"])

        ms4, ms5, ms6 = st.columns(3)
        ms4.metric("Keywords Detected", structure_stats["suspicious_keywords_count"])
        ms5.metric("Urgency Signal", "Yes" if structure_stats["urgency_detected"] else "No")
        ms6.metric("Phishing Patterns", structure_stats["phishing_indicators_count"])

        st.divider()

        # 10. SECURITY RECOMMENDATIONS
        st.markdown("### 💡 SECURITY RECOMMENDATIONS")
        for rec in recommendations:
            st.markdown(f"> {rec}")

        st.divider()

    # 11. RECENT THREAT ANALYSES (Threat History)
    if user_id:
        st.markdown("### 📜 RECENT THREAT ANALYSES (Your History)")
        threat_history = get_user_threat_history(user_id=user_id, limit=5)
        if threat_history:
            th_display = []
            for th in threat_history:
                th_display.append({
                    "Date & Time": th["timestamp"],
                    "Risk Score": f"{th['risk_score']:.1f} / 100",
                    "Threat Level": th["threat_level"],
                    "ML Prediction": th["ml_prediction"],
                    "Indicators": th["indicator_count"],
                    "Links": th["link_count"],
                    "Message Preview": (th["message_preview"][:50] + "...") if len(th["message_preview"]) > 50 else th["message_preview"]
                })
            st.dataframe(pd.DataFrame(th_display), use_container_width=True)
        else:
            st.info("No previous threat analysis records found in your account history.")

    st.divider()
    nav_col1, nav_col2, nav_col3 = st.columns(3)
    with nav_col1:
        st.button("← Back to Dashboard", key="btn_back_dash_from_ti", on_click=_set_active_tab, args=("🏠 Dashboard",))
    with nav_col2:
        st.button("🔍 Go to Analyze Message", key="btn_goto_analyze_from_ti", on_click=_set_active_tab, args=("🔍 Analyze Message",))
    with nav_col3:
        st.button("📊 View Analytics", key="btn_goto_analytics_from_ti", on_click=_set_active_tab, args=("📊 Analytics",))


# -----------------------------------------------------------------------------
# SUB-VIEW: 📧 GMAIL SCANNER (PHASE 10)
# -----------------------------------------------------------------------------
def _disconnect_gmail():
    for k in ["gmail_credentials", "gmail_user_email", "gmail_messages", "gmail_scan_results"]:
        if k in st.session_state:
            del st.session_state[k]


def _clear_gmail_messages():
    st.session_state["gmail_messages"] = []
    st.session_state["gmail_scan_results"] = {}


def _scan_single_message_helper(msg: dict, user_id: Optional[int], user_settings: dict) -> dict:
    """Scans an individual Gmail message through the ML model and Threat Intelligence pipeline."""
    subject = msg.get("subject", "")
    body = msg.get("body", "")
    sender = msg.get("sender", "")
    full_text = f"Subject: {subject}\n\n{body}" if subject else body

    model_name = user_settings.get("default_model", "naive_bayes")
    save_hist = user_settings.get("save_history", True)

    pred = predict_message(full_text, model_choice=model_name)
    threat_raw = perform_threat_analysis(full_text, sender=sender)

    threat = {
        "threat_level": threat_raw["risk_info"]["threat_level"],
        "risk_score": threat_raw["risk_info"]["score"],
        "threat_color": threat_raw["risk_info"]["threat_color"],
        "indicator_count": threat_raw["structure_stats"]["total_indicators_detected"],
        "link_count": threat_raw["structure_stats"]["url_count"],
        "breakdown": threat_raw["risk_info"]["breakdown"],
        "recommendations": threat_raw["recommendations"],
        "raw": threat_raw
    }

    if save_hist and user_id:
        save_prediction(
            user_id=user_id,
            message=full_text,
            prediction=pred["prediction"],
            confidence=pred["confidence"],
            model_used=pred.get("model_name", pred.get("model_used", "Naive Bayes")),
            source="Gmail"
        )
        save_threat_analysis(
            user_id=user_id,
            risk_score=float(threat["risk_score"]),
            threat_level=threat["threat_level"],
            indicator_count=int(threat["indicator_count"]),
            link_count=int(threat["link_count"]),
            ml_prediction=pred["prediction"],
            message_preview=full_text,
            source="Gmail"
        )

    return {
        "prediction": pred,
        "threat": threat
    }


def render_gmail_scanner_page():
    render_page_header(
        icon="📧",
        title="Gmail Scanner",
        subtitle="Connect your Gmail account with read-only access to scan incoming emails for spam, phishing indicators, and security threats.",
        icon_color="blue",
        badge="Gmail API"
    )

    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None
    user_settings = get_user_settings(user_id) if user_id else dict(DEFAULT_USER_SETTINGS)

    # Security & Privacy Banner
    st.info(
        "🔒 **Privacy & Security Guarantee:** SpamShield AI connects using official Google OAuth 2.0 with strict read-only access "
        "(`gmail.readonly`). Your password is never requested, accessed, or stored. SpamShield AI never modifies, sends, or deletes emails."
    )

    # Check OAuth credentials configuration
    oauth_cfg = get_google_oauth_config()
    is_configured = oauth_cfg["is_configured"]

    if not is_configured:
        st.warning("⚠️ **Google OAuth 2.0 Setup Required**")
        st.write(
            "To connect your Gmail account, SpamShield AI requires a Google Cloud OAuth 2.0 Client ID. "
            "Follow the 5-minute setup instructions below to enable your integration:"
        )

        with st.expander("📖 Step-by-Step Google Cloud Configuration Guide", expanded=True):
            st.markdown("""
### How to Configure Google OAuth 2.0:
1. **Open Google Cloud Console:** Navigate to [console.cloud.google.com](https://console.cloud.google.com/) and create or select a project.
2. **Enable Gmail API:** Go to **APIs & Services → Library**, search for **Gmail API**, and click **Enable**.
3. **Configure OAuth Consent Screen:**
   - Go to **APIs & Services → OAuth consent screen**.
   - Select User Type: **External** (or Internal if using Google Workspace).
   - Fill in App Name (e.g. *SpamShield AI*) and your user support email.
   - Add scope: `https://www.googleapis.com/auth/gmail.readonly`.
   - Add your Google account under **Test Users**.
4. **Create OAuth Client ID:**
   - Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**.
   - Application type: **Web application**.
   - Name: *SpamShield AI Web Client*.
   - **Authorized redirect URIs:** Add `http://localhost:8501` and `http://localhost:8501/`.
5. **Save Credentials in SpamShield AI:**
   - Copy your **Client ID** and **Client Secret**.
   - Create or update `.streamlit/secrets.toml` in the project root:
""")
            st.code("""# .streamlit/secrets.toml
[google]
client_id = "YOUR_CLIENT_ID.apps.googleusercontent.com"
client_secret = "YOUR_CLIENT_SECRET"
redirect_uri = "http://localhost:8501"
""", language="toml")
            st.markdown("""
*Alternatively, you can export them as environment variables:*
""")
            st.code("""export GOOGLE_CLIENT_ID="YOUR_CLIENT_ID.apps.googleusercontent.com"
export GOOGLE_CLIENT_SECRET="YOUR_CLIENT_SECRET"
export GOOGLE_REDIRECT_URI="http://localhost:8501"
""", language="bash")

        st.divider()
        nav_col1, nav_col2 = st.columns(2)
        with nav_col1:
            st.button("← Back to Dashboard", key="btn_back_dash_from_gmail_cfg", on_click=_set_active_tab, args=("🏠 Dashboard",))
        with nav_col2:
            st.button("🔍 Go to Analyze Message", key="btn_goto_analyze_from_gmail_cfg", on_click=_set_active_tab, args=("🔍 Analyze Message",))
        return

    # Handle incoming OAuth redirect code from URL query parameters
    query_code = st.query_params.get("code")
    query_state = st.query_params.get("state")

    if query_code:
        # Prevent duplicate processing of one-time OAuth authorization code
        if st.session_state.get("last_processed_oauth_code") == query_code:
            st.query_params.clear()
        elif "gmail_credentials" not in st.session_state:
            st.session_state["last_processed_oauth_code"] = query_code
            stored_verifier = st.session_state.get("gmail_code_verifier")
            try:
                with st.spinner("Exchanging OAuth authorization code with Google..."):
                    creds = exchange_code_for_credentials(
                        query_code,
                        code_verifier=stored_verifier,
                        state=query_state
                    )
                    st.session_state["gmail_credentials"] = credentials_to_dict(creds)

                    # Lightweight Gmail API verification test
                    service = build_gmail_client(creds)
                    gmail_address = get_gmail_profile_email(service)
                    st.session_state["gmail_user_email"] = gmail_address
                    st.session_state["gmail_just_connected"] = True

                    # Clean up: clear one-time-use verifier and query params
                    st.session_state.pop("gmail_code_verifier", None)
                    st.session_state.pop("gmail_auth_url", None)
                    st.query_params.clear()
                    st.rerun()
            except Exception as e:
                # Clear query params to prevent infinite retry with expired code
                st.query_params.clear()
                st.session_state.pop("gmail_code_verifier", None)
                st.session_state.pop("gmail_auth_url", None)
                st.error(f"Failed to authenticate with Google: {str(e)}")
        else:
            st.query_params.clear()

    # Check connection status
    is_connected = "gmail_credentials" in st.session_state and bool(st.session_state["gmail_credentials"])

    if not is_connected:
        st.subheader("Connect Your Account")
        st.write("Authorize SpamShield AI to scan your inbox messages using the official Google OAuth consent flow.")

        try:
            # Only generate a new auth URL + PKCE verifier if we don't already have one
            # stored. Streamlit reruns would otherwise create a fresh verifier on every
            # render, invalidating the one embedded in the URL the user already clicked.
            if "gmail_code_verifier" not in st.session_state:
                auth_url, _state, code_verifier = get_authorization_url()
                st.session_state["gmail_code_verifier"] = code_verifier
                st.session_state["gmail_auth_url"] = auth_url
            auth_url = st.session_state.get("gmail_auth_url", "")
            st.markdown(
                f'''
                <div style="margin: 1.5rem 0;">
                    <a href="{auth_url}" target="_self" style="
                        background-color: #1a73e8;
                        color: #ffffff;
                        padding: 12px 24px;
                        border-radius: 6px;
                        text-decoration: none;
                        font-weight: 600;
                        font-size: 1rem;
                        display: inline-block;
                        box-shadow: 0 2px 4px rgba(0,0,0,0.15);
                    ">
                        🔗 Sign in with Google (Connect Gmail)
                    </a>
                </div>
                ''',
            )
        except Exception as e:
            st.error(f"Could not generate authorization URL: {str(e)}")

        with st.expander("🔑 Alternative: Manual Authorization Code Entry"):
            st.caption(
                "If your browser does not automatically redirect back to SpamShield AI after consenting, "
                "copy the `code=` parameter value from the browser's address bar and paste it below:"
            )
            manual_code = st.text_input("Authorization Code", key="manual_oauth_code_input")
            if st.button("Submit Authorization Code", key="btn_submit_manual_code"):
                if manual_code.strip():
                    stored_verifier = st.session_state.get("gmail_code_verifier")
                    try:
                        with st.spinner("Exchanging authorization code..."):
                            creds = exchange_code_for_credentials(
                                manual_code.strip(),
                                code_verifier=stored_verifier
                            )
                            st.session_state["gmail_credentials"] = credentials_to_dict(creds)
                            service = build_gmail_client(creds)
                            gmail_address = get_gmail_profile_email(service)
                            st.session_state["gmail_user_email"] = gmail_address
                            st.session_state["gmail_just_connected"] = True
                            st.session_state.pop("gmail_code_verifier", None)
                            st.session_state.pop("gmail_auth_url", None)
                            st.rerun()
                    except Exception as e:
                        st.session_state.pop("gmail_code_verifier", None)
                        st.session_state.pop("gmail_auth_url", None)
                        st.error(f"Authentication failed: {str(e)}")
                else:
                    st.warning("Please paste an authorization code first.")

        st.divider()
        c1, c2 = st.columns(2)
        with c1:
            st.button("← Back to Dashboard", key="btn_back_dash_from_gmail_unconn", on_click=_set_active_tab, args=("🏠 Dashboard",))
        with c2:
            st.button("🔍 Go to Analyze Message", key="btn_goto_analyze_from_gmail_unconn", on_click=_set_active_tab, args=("🔍 Analyze Message",))
        return

    # User IS Connected
    user_gmail = st.session_state.get("gmail_user_email", "Connected Account")

    # Section 7 & 8: GMAIL CONNECTED & Actions
    st.success(f"### 🟢 GMAIL CONNECTED\n**Account:** `{user_gmail}` | **Permissions:** Read-Only (`gmail.readonly`)")

    if st.session_state.pop("gmail_just_connected", False):
        st.info("Gmail connected successfully.")

    stat_col1, stat_col2, _ = st.columns([1.5, 1.5, 4])
    with stat_col1:
        refresh_inbox_btn = st.button("🔄 Refresh Inbox", key="btn_refresh_inbox_top", use_container_width=True)
    with stat_col2:
        st.button("🔌 Disconnect Gmail", key="btn_disconnect_gmail", on_click=_disconnect_gmail, use_container_width=True)

    st.divider()

    # Reconstruct client
    try:
        creds = credentials_from_dict(st.session_state["gmail_credentials"])
        gmail_service_client = build_gmail_client(creds)
    except Exception as e:
        st.error(f"Error initializing Gmail API client: {str(e)}")
        st.button("Reconnect", on_click=_disconnect_gmail)
        return

    # Gmail Fetch Controls
    st.markdown("### 📥 Fetch Recent Emails")
    fc1, fc2, fc3 = st.columns([1, 2, 1])
    with fc1:
        fetch_limit = st.selectbox("Emails to Fetch", options=[10, 20, 50, 100], index=1, key="gmail_fetch_limit")
    with fc2:
        search_filter = st.text_input(
            "Search Filter (optional)",
            placeholder="e.g. is:unread, label:INBOX, from:paypal",
            key="gmail_fetch_query"
        )
    with fc3:
        st.write("")
        st.write("")
        fetch_btn = st.button("📥 Fetch Inbox", key="btn_fetch_gmail_inbox", type="primary", use_container_width=True)

    if fetch_btn or refresh_inbox_btn:
        with st.spinner(f"Querying Gmail API for {fetch_limit} messages..."):
            try:
                raw_messages = list_recent_gmail_messages(
                    gmail_service_client,
                    max_results=fetch_limit,
                    query=search_filter if search_filter.strip() else None
                )

                if not raw_messages:
                    st.info("No matching messages found in your Gmail inbox.")
                    st.session_state["gmail_messages"] = []
                else:
                    loaded_emails = []
                    prog_bar = st.progress(0, text="Fetching message details...")
                    for idx, msg_meta in enumerate(raw_messages):
                        det = get_gmail_message_details(gmail_service_client, msg_meta["id"])
                        loaded_emails.append(det)
                        prog_bar.progress((idx + 1) / len(raw_messages), text=f"Fetched {idx + 1}/{len(raw_messages)} emails...")
                    prog_bar.empty()

                    st.session_state["gmail_messages"] = loaded_emails
                    if "gmail_scan_results" not in st.session_state:
                        st.session_state["gmail_scan_results"] = {}
                    st.success(f"Successfully loaded {len(loaded_emails)} emails from Gmail!")
            except Exception as e:
                st.error(f"Error fetching Gmail messages: {str(e)}")

    messages = st.session_state.get("gmail_messages", [])
    scan_results = st.session_state.get("gmail_scan_results", {})

    st.divider()

    # Session Scan Metrics Section
    st.markdown("### 📊 Session Scan Metrics")
    loaded_count = len(messages)
    analyzed_count = sum(1 for m in messages if m["id"] in scan_results)
    spam_count = sum(1 for m in messages if m["id"] in scan_results and scan_results[m["id"]]["prediction"].get("is_spam", False))
    safe_count = sum(1 for m in messages if m["id"] in scan_results and not scan_results[m["id"]]["prediction"].get("is_spam", False))
    high_risk_count = sum(1 for m in messages if m["id"] in scan_results and scan_results[m["id"]]["threat"]["threat_level"] in ["High", "Critical"])

    conf_list = [scan_results[m["id"]]["prediction"]["confidence"] for m in messages if m["id"] in scan_results]
    avg_conf = (sum(conf_list) / len(conf_list)) if conf_list else 0.0

    met1, met2, met3, met4, met5, met6 = st.columns(6)
    met1.metric("Emails Loaded", loaded_count)
    met2.metric("Analyzed", analyzed_count)
    met3.metric("Spam Detected", spam_count)
    met4.metric("Safe Messages", safe_count)
    met5.metric("High-Risk Threats", high_risk_count)
    met6.metric("Avg Confidence", f"{avg_conf:.1f}%" if analyzed_count > 0 else "N/A")

    if not messages:
        st.info("No emails loaded yet. Click **📥 Fetch Inbox** above to load your recent Gmail messages.")
        st.divider()
        nav_col1, nav_col2 = st.columns(2)
        with nav_col1:
            st.button("← Back to Dashboard", key="btn_back_dash_from_gmail_empty", on_click=_set_active_tab, args=("🏠 Dashboard",))
        with nav_col2:
            st.button("🛡️ Threat Intelligence", key="btn_goto_ti_from_gmail_empty", on_click=_set_active_tab, args=("🛡️ Threat Intelligence",))
        return

    st.divider()

    # Batch Actions & Controls
    st.markdown("### ⚡ Batch Actions")
    act_col1, act_col2, act_col3 = st.columns(3)
    with act_col1:
        scan_all_btn = st.button("⚡ Scan All Messages", key="btn_scan_all_gmail", type="primary", use_container_width=True)
    with act_col2:
        scan_unscanned_btn = st.button("⚡ Scan Unanalyzed Only", key="btn_scan_unscanned_gmail", use_container_width=True)
    with act_col3:
        st.button("🗑️ Clear Loaded List", key="btn_clear_gmail_loaded", on_click=_clear_gmail_messages, use_container_width=True)

    if scan_all_btn or scan_unscanned_btn:
        to_scan = messages if scan_all_btn else [m for m in messages if m["id"] not in scan_results]
        if not to_scan:
            st.info("No messages require scanning.")
        else:
            scan_bar = st.progress(0, text="Analyzing emails with ML model and Threat Intelligence...")
            for s_idx, s_msg in enumerate(to_scan):
                res = _scan_single_message_helper(s_msg, user_id, user_settings)
                scan_results[s_msg["id"]] = res
                scan_bar.progress((s_idx + 1) / len(to_scan), text=f"Scanned {s_idx + 1}/{len(to_scan)}: {s_msg['subject'][:30]}...")
            scan_bar.empty()
            st.session_state["gmail_scan_results"] = scan_results
            st.success(f"Successfully analyzed {len(to_scan)} messages!")
            st.rerun()

    # Filters & Search
    st.markdown("### 🔍 Filter & Inspect Messages")
    flt_col1, flt_col2 = st.columns([1, 2])
    with flt_col1:
        view_filter = st.selectbox(
            "Filter By Status",
            options=["All Messages", "Spam Only", "Safe Only", "High/Critical Risk", "Medium Risk", "Low Risk", "Unanalyzed Only"],
            key="gmail_view_filter"
        )
    with flt_col2:
        search_kw = st.text_input(
            "Filter by Sender or Subject",
            placeholder="Search keywords...",
            key="gmail_search_kw"
        )

    # Filter messages
    display_messages = []
    for m in messages:
        m_id = m["id"]
        res = scan_results.get(m_id)

        # Keyword filtering
        if search_kw.strip():
            kw = search_kw.strip().lower()
            match_subj = kw in m.get("subject", "").lower()
            match_send = kw in m.get("sender", "").lower()
            match_snip = kw in m.get("snippet", "").lower()
            if not (match_subj or match_send or match_snip):
                continue

        # Status filtering
        if view_filter == "Spam Only":
            if not res or not res["prediction"].get("is_spam", False):
                continue
        elif view_filter == "Safe Only":
            if not res or res["prediction"].get("is_spam", False):
                continue
        elif view_filter == "High/Critical Risk":
            if not res or res["threat"]["threat_level"] not in ["High", "Critical"]:
                continue
        elif view_filter == "Medium Risk":
            if not res or res["threat"]["threat_level"] != "Medium":
                continue
        elif view_filter == "Low Risk":
            if not res or res["threat"]["threat_level"] != "Low":
                continue
        elif view_filter == "Unanalyzed Only":
            if res:
                continue

        display_messages.append(m)

    st.write(f"Showing **{len(display_messages)}** of {len(messages)} loaded messages:")

    # Render message list
    for m in display_messages:
        m_id = m["id"]
        res = scan_results.get(m_id)

        if res:
            pred = res["prediction"]
            threat = res["threat"]
            confidence = pred["confidence"]
            threat_level = threat["threat_level"]
            risk_score = threat["risk_score"]

            if pred.get("is_spam", False):
                status_tag = f"🚨 SPAM ({confidence:.1f}%)"
            else:
                status_tag = f"✅ SAFE ({confidence:.1f}%)"

            threat_tag = f"Risk: {threat_level} ({risk_score}/100)"
            header_str = f"{status_tag} | {threat_tag} | **{m['sender']}** — {m['subject']}"
        else:
            header_str = f"⚪ Unanalyzed | **{m['sender']}** — {m['subject']}"

        with st.expander(header_str):
            st.write(f"**From:** {m['sender']}")
            if m.get("to"):
                st.write(f"**To:** {m['to']}")
            st.write(f"**Date:** {m['date']}")
            st.write(f"**Subject:** {m['subject']}")

            if res:
                st.divider()
                st.markdown("#### 🔬 Analysis Results")
                r_c1, r_c2, r_c3, r_c4 = st.columns(4)
                r_c1.metric("ML Classification", res["prediction"]["prediction"])
                r_c2.metric("Confidence", f"{res['prediction']['confidence']:.2f}%")
                r_c3.metric("Threat Level", res["threat"]["threat_level"])
                r_c4.metric("Risk Score", f"{res['threat']['risk_score']} / 100")

                model_name_disp = res['prediction'].get('model_name', res['prediction'].get('model_used', 'Naive Bayes'))
                st.caption(f"Model: {model_name_disp} | Indicators: {res['threat']['indicator_count']} | Links: {res['threat']['link_count']}")

                # Threat Indicators
                indicators = res["threat"].get("breakdown", [])
                if indicators:
                    st.markdown("##### ⚠️ Threat Indicators Detected")
                    for ind in indicators:
                        st.markdown(f"- **[{ind.get('category', 'Threat')}]** {ind.get('factor', '')} — {ind.get('evidence', '')} *(+{ind.get('points', 0)} pts)*")

                # Re-scan button
                if st.button("🔄 Re-Scan Message", key=f"rescan_{m_id}"):
                    new_res = _scan_single_message_helper(m, user_id, user_settings)
                    st.session_state["gmail_scan_results"][m_id] = new_res
                    st.success("Re-analyzed!")
                    st.rerun()
            else:
                st.info("This message has not been analyzed yet.")
                if st.button("⚡ Scan This Message", key=f"scan_single_{m_id}", type="primary"):
                    new_res = _scan_single_message_helper(m, user_id, user_settings)
                    st.session_state["gmail_scan_results"][m_id] = new_res
                    st.success("Message analyzed!")
                    st.rerun()

            st.divider()
            st.markdown("##### 📄 Email Content Preview")
            body_text = m.get("body", "")
            if body_text:
                st.text_area("Message Body", value=body_text[:1500] + ("\n... [Truncated Preview]" if len(body_text) > 1500 else ""), height=150, disabled=True, key=f"body_preview_{m_id}")
            else:
                st.caption(m.get("snippet", "No body preview available."))

    st.divider()
    nav_col1, nav_col2, nav_col3 = st.columns(3)
    with nav_col1:
        st.button("← Back to Dashboard", key="btn_back_dash_from_gmail_bottom", on_click=_set_active_tab, args=("🏠 Dashboard",))
    with nav_col2:
        st.button("📜 View History", key="btn_goto_hist_from_gmail_bottom", on_click=_set_active_tab, args=("📜 History",))
    with nav_col3:
        st.button("📊 View Analytics", key="btn_goto_analytics_from_gmail_bottom", on_click=_set_active_tab, args=("📊 Analytics",))


# -----------------------------------------------------------------------------
# SUB-VIEW: ⚙️ SETTINGS (PHASE 9)
# -----------------------------------------------------------------------------
def render_settings_page():
    render_page_header(
        icon="⚙️",
        title="Settings",
        subtitle="Configure scanning preferences, display options, history storage, and Gmail integration settings.",
        icon_color="slate",
        badge="Preferences"
    )

    user_info = st.session_state.get("user", {})
    user_id = user_info.get("id") if user_info else None

    # Load persistent settings
    if user_id:
        current_settings = get_user_settings(user_id)
    else:
        current_settings = dict(DEFAULT_USER_SETTINGS)

    # A. PREDICTION SETTINGS
    st.markdown("### 🤖 Prediction Settings")
    p_col1, p_col2 = st.columns([1, 1])

    model_options = ["Naive Bayes", "Logistic Regression"]
    curr_model = current_settings.get("default_model", "Naive Bayes")
    curr_model_idx = model_options.index(curr_model) if curr_model in model_options else 0

    with p_col1:
        selected_model = st.selectbox(
            "Default ML Classification Model:",
            options=model_options,
            index=curr_model_idx,
            help="Naive Bayes is the current optimal model with the highest F1 score (84.72%)."
        )
        st.caption("ℹ️ *Default recommended model is Naive Bayes based on test-set evaluation.*")

    with p_col2:
        conf_thresh = st.slider(
            "Confidence Alert Threshold (%):",
            min_value=50,
            max_value=99,
            value=int(current_settings.get("confidence_threshold", 70)),
            step=1,
            format="%d%%",
            help="Predictions below this confidence level are flagged with a low-confidence notice."
        )
        st.caption("Predictions with confidence below this threshold are marked for secondary review.")

    st.divider()

    # B. HEURISTIC ANALYSIS SETTINGS
    st.markdown("### 🛡️ Analysis Settings")
    st.write("Enable or disable specific heuristic inspection layers in the Threat Intelligence module:")

    a_col1, a_col2 = st.columns(2)
    with a_col1:
        en_threat = st.checkbox(
            "Enable Threat Intelligence Analysis",
            value=bool(current_settings.get("enable_threat_intelligence", True)),
            help="Activates multi-vector heuristic risk scoring and threat level classification."
        )
        en_urls = st.checkbox(
            "Enable URL & Shortened Link Inspection",
            value=bool(current_settings.get("enable_url_analysis", True)),
            help="Parses embedded URLs, flags HTTP connections, and detects URL shorteners (bit.ly, etc.)."
        )
    with a_col2:
        en_keywords = st.checkbox(
            "Enable Suspicious Keyword Detection",
            value=bool(current_settings.get("enable_keyword_analysis", True)),
            help="Scans for high-frequency terms in Urgency, Financial, Credentials, and Security categories."
        )
        en_phish = st.checkbox(
            "Enable Urgency & Phishing Pattern Detection",
            value=bool(current_settings.get("enable_urgency_phishing_analysis", True)),
            help="Detects credential prompts, account suspension warnings, and artificial pressure phrases."
        )

    st.divider()

    # C. DISPLAY PREFERENCES
    st.markdown("### 🖥️ Display Settings")
    st.write("Customize visual telemetry across prediction and threat views:")

    d_col1, d_col2 = st.columns(2)
    with d_col1:
        disp_conf = st.checkbox(
            "Show Confidence Score",
            value=bool(current_settings.get("show_confidence_score", True)),
            help="Displays the model confidence percentage metric."
        )
        disp_prob = st.checkbox(
            "Show Class Probability Breakdown",
            value=bool(current_settings.get("show_probability_breakdown", True)),
            help="Displays the fine-grained Spam % vs Safe % probabilities."
        )
    with d_col2:
        disp_threat = st.checkbox(
            "Show SpamShield Threat Risk Score (0–100)",
            value=bool(current_settings.get("show_threat_score", True)),
            help="Renders the computed heuristic threat score badge."
        )
        disp_recs = st.checkbox(
            "Show Security Action Recommendations",
            value=bool(current_settings.get("show_recommendations", True)),
            help="Renders dynamic mitigation guidelines on threat analysis."
        )

    st.divider()

    # D. HISTORY SETTINGS
    st.markdown("### 📜 History Settings")
    h_col1, h_col2 = st.columns([1, 1])
    with h_col1:
        en_save_history = st.checkbox(
            "Enable Saving Analysis History",
            value=bool(current_settings.get("save_history", True)),
            help="When enabled, real predictions and threat scans are persisted to SQLite."
        )
        st.caption("When disabled, email analyses run ephemerally without logging records.")

    st.markdown("##### 🗑️ Clear History Records")
    with st.expander("Clear User History Records"):
        st.warning("⚠️ This action will permanently remove all your past prediction history and threat analysis records. Model files, datasets, and your account settings will remain intact.")
        confirm_clear = st.checkbox("I confirm that I want to delete my stored scan history.", key="confirm_clear_history_settings")
        if st.button("CLEAR HISTORY", disabled=not confirm_clear, type="secondary"):
            if user_id:
                res = clear_user_all_history(user_id)
                st.success(f"Successfully cleared {res['total_deleted']} total record(s) ({res['predictions_deleted']} predictions, {res['threats_deleted']} threat analyses).")
                st.rerun()
            else:
                st.warning("Please log in to manage your stored history.")

    st.divider()

    # E. SAVE & RESET BUTTONS
    save_col, reset_col, _ = st.columns([2, 2, 4])

    with save_col:
        if st.button("SAVE SETTINGS", type="primary", use_container_width=True):
            updated_settings = {
                "default_model": selected_model,
                "confidence_threshold": conf_thresh,
                "enable_threat_intelligence": en_threat,
                "enable_url_analysis": en_urls,
                "enable_keyword_analysis": en_keywords,
                "enable_urgency_phishing_analysis": en_phish,
                "show_confidence_score": disp_conf,
                "show_probability_breakdown": disp_prob,
                "show_threat_score": disp_threat,
                "show_recommendations": disp_recs,
                "save_history": en_save_history,
            }
            if user_id:
                save_user_settings(user_id, updated_settings)
            st.session_state["app_settings"] = updated_settings
            st.success("✅ Settings saved successfully!")
            st.rerun()

    with reset_col:
        with st.popover("RESET SETTINGS"):
            st.write("Restore all configuration options to safe system defaults?")
            confirm_reset = st.checkbox("Confirm restore defaults", key="confirm_reset_settings_box")
            if st.button("CONFIRM RESET", type="primary", disabled=not confirm_reset):
                if user_id:
                    reset_user_settings(user_id)
                st.session_state["app_settings"] = dict(DEFAULT_USER_SETTINGS)
                st.success("✅ Settings restored to defaults!")
                st.rerun()

    st.divider()
    st.button("← Back to Dashboard", key="btn_back_dash_from_settings", on_click=_set_active_tab, args=("🏠 Dashboard",))


# -----------------------------------------------------------------------------
# SUB-VIEW: ℹ️ ABOUT (PHASE 9)
# -----------------------------------------------------------------------------
def render_about_page():
    st.title("ℹ️ ABOUT SPAMSHIELD AI")
    st.subheader("AI-Powered Spam & Phishing Detection System")
    st.write(
        "SpamShield AI is an intelligent message security platform combining machine learning, "
        "natural language processing, and heuristic threat intelligence to defend against email threats, "
        "credential harvesting, social engineering, and fraudulent solicitations."
    )

    st.divider()

    # 1. CORE ARCHITECTURE PILLARS
    st.markdown("### 🏛️ Core Architectural Capabilities")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("##### 🧠 Machine Learning")
        st.write("Trained Naive Bayes and Logistic Regression classifiers evaluate message tokens against learned decision boundaries.")
    with c2:
        st.markdown("##### 🔤 Natural Language Processing")
        st.write("TF-IDF vectorization extracts statistical n-gram representations, weighting discriminative words over common language tokens.")
    with c3:
        st.markdown("##### 🛡️ Threat Intelligence")
        st.write("Local heuristic inspection extracts URLs, flags shorteners, detects urgency pressure, and scores composite risk.")

    c4, c5, c6 = st.columns(3)
    with c4:
        st.markdown("##### 📜 Audit Logging & History")
        st.write("Isolated SQLite database persists user prediction scans with full telemetry for compliance and auditability.")
    with c5:
        st.markdown("##### 📊 Advanced Analytics")
        st.write("Interactive distribution charts, chronological trends, and confidence breakdowns provide threat visibility.")
    with c6:
        st.markdown("##### 🤖 Live Model Lab")
        st.write("Interactive test bench to compare classifiers side-by-side and examine real confusion matrices.")

    st.divider()

    # 2. HOW IT WORKS
    st.markdown("### ⚙️ HOW IT WORKS")
    st.write("SpamShield AI processes messages through a structured 8-stage detection pipeline:")

    steps = [
        ("1. Message Ingestion", "User submits email message text and optional sender address for inspection."),
        ("2. Text Preprocessing", "Raw text undergoes lowercase normalization, punctuation stripping, and tokenization."),
        ("3. TF-IDF Vectorization", "Tokenized text is mapped into numerical vector space using fitted TF-IDF weights."),
        ("4. ML Classification", "Trained models evaluate feature likelihoods to output a SPAM or NOT SPAM prediction."),
        ("5. Probability & Confidence Computation", "Class probabilities (Spam % vs Safe %) and confidence metrics are calculated."),
        ("6. Threat Intelligence Analysis", "Heuristic engines analyze embedded URLs, urgency phrases, phishing patterns, and sender domains."),
        ("7. Risk Scoring & Recommendations", "A transparent 0–100 heuristic SpamShield Risk Score and targeted actionable mitigations are generated."),
        ("8. Secure Audit Logging", "If enabled, prediction and threat metadata are securely recorded in the user's isolated history database.")
    ]

    for title, desc in steps:
        st.markdown(f"**{title}** — {desc}")

    st.divider()

    # 3. MODEL INFORMATION (Real Data)
    st.markdown("### 🧠 MODEL INFORMATION")
    models_info = check_models_status()
    metrics_data = models_info.get("metrics_data", {})

    nb_m = metrics_data.get("naive_bayes", {})
    lr_m = metrics_data.get("logistic_regression", {})

    m_col1, m_col2 = st.columns(2)
    with m_col1:
        st.markdown("#### 🔹 Naive Bayes")
        st.write("**Model Type:** Probabilistic Classification Model (`MultinomialNB`)")
        st.write("**Purpose:** Spam Email Classification")
        st.write("**Methodology:** Computes conditional posterior probabilities using Bayes' Theorem with word independence assumptions.")
        if nb_m:
            st.metric("Test F1 Score", f"{nb_m.get('f1_score', 0)*100:.2f}%")
            st.caption(f"Accuracy: {nb_m.get('accuracy',0)*100:.2f}% | Precision: {nb_m.get('precision',0)*100:.2f}% | Recall: {nb_m.get('recall',0)*100:.2f}%")

    with m_col2:
        st.markdown("#### 🔹 Logistic Regression")
        st.write("**Model Type:** Binary Linear Classification Model (`LogisticRegression`)")
        st.write("**Purpose:** Spam Email Classification")
        st.write("**Methodology:** Computes calibrated probabilities via a logistic sigmoid function over L2-regularized linear weights.")
        if lr_m:
            st.metric("Test F1 Score", f"{lr_m.get('f1_score', 0)*100:.2f}%")
            st.caption(f"Accuracy: {lr_m.get('accuracy',0)*100:.2f}% | Precision: {lr_m.get('precision',0)*100:.2f}% | Recall: {lr_m.get('recall',0)*100:.2f}%")

    best_name = metrics_data.get("best_model_name", "Naive Bayes")
    reason = metrics_data.get("selection_reason", "")
    st.success(f"🏆 **Recommended Production Classifier:** {best_name} — *{reason}*")

    st.divider()

    # 4. DATASET INFORMATION (Real Data)
    st.markdown("### 📊 DATASET INFORMATION")
    dataset_info = check_dataset_status()
    if dataset_info["available"]:
        d1, d2, d3, d4 = st.columns(4)
        d1.metric("Dataset File", dataset_info["filename"])
        d2.metric("Total Messages", f"{dataset_info.get('total_emails', 0):,}")
        d3.metric("Spam Count", f"{dataset_info.get('spam_emails', 0):,} ({dataset_info.get('spam_percentage', 0):.2f}%)")
        d4.metric("Safe Count", f"{dataset_info.get('safe_emails', 0):,} ({dataset_info.get('safe_percentage', 0):.2f}%)")

        st.caption("Features: TF-IDF word unigrams (7,329 vocabulary features) | Training/Test split: 80% / 20% Stratified")
    else:
        st.info("Dataset information will be displayed when the dataset is loaded.")

    st.divider()

    # 5. TECHNOLOGY STACK
    st.markdown("### 🛠️ TECHNOLOGY STACK")
    tech_data = [
        {"Technology": "Python", "Category": "Programming Language", "Role": "Core runtime & backend execution"},
        {"Technology": "Streamlit", "Category": "Frontend Framework", "Role": "Interactive web interface & UI rendering"},
        {"Technology": "Scikit-learn", "Category": "Machine Learning", "Role": "TF-IDF vectorizer, MultinomialNB, LogisticRegression"},
        {"Technology": "Pandas", "Category": "Data Analysis", "Role": "Tabular dataset management & dataframe manipulation"},
        {"Technology": "NumPy", "Category": "Numerical Computing", "Role": "Array operations & vector calculations"},
        {"Technology": "SQLite", "Category": "Database", "Role": "Embedded relational persistence for users, history, settings"},
        {"Technology": "Plotly", "Category": "Data Visualization", "Role": "Interactive charts, trend graphs, and confusion heatmaps"},
        {"Technology": "Joblib", "Category": "Serialization", "Role": "Model weight persistence and fast caching"}
    ]
    st.table(pd.DataFrame(tech_data))

    st.divider()

    # 6. SYSTEM INFORMATION
    st.markdown("### 🖥️ SYSTEM INFORMATION")
    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Application", "SpamShield AI")
    s2.metric("Current Version", "v1.0.0 (Phase 9)")
    s3.metric("ML Models", "Ready & Available" if models_info["ml_system_ready"] else "Not Ready")
    s4.metric("Database Status", "Connected (SQLite)")

    st.divider()
    nav1, nav2 = st.columns([1, 1])
    with nav1:
        st.button("← Back to Dashboard", key="btn_back_dash_from_about", on_click=_set_active_tab, args=("🏠 Dashboard",))
    with nav2:
        st.button("🔍 Analyze a Message Now", key="btn_goto_analyze_from_about", type="primary", on_click=_set_active_tab, args=("🔍 Analyze Message",))


# -----------------------------------------------------------------------------
# MAIN DASHBOARD VIEW
# -----------------------------------------------------------------------------
def render_dashboard():
    """
    Renders the functional Basic Dashboard with Phase 5 Recent Predictions.
    """
    inject_dashboard_css()
    # If OAuth redirect arrived with code, auto-select Gmail Scanner tab
    if "code" in st.query_params:
        st.session_state.active_tab = "📧 Gmail Scanner"
        st.session_state.nav_radio_key = "📧 Gmail Scanner"

    render_sidebar()
    active_tab = st.session_state.get("active_tab", "🏠 Dashboard")

    # -------------------------------------------------------------------------
    # ROUTE DISPATCHER
    # -------------------------------------------------------------------------
    if active_tab == "🔍 Analyze Message":
        render_analyze_page()
        return

    elif active_tab in ["📜 History", "🕒 History"]:
        render_history_page()
        return

    elif active_tab == "🤖 Model Lab":
        render_model_lab()
        return

    elif active_tab == "📊 Analytics":
        render_analytics_page()
        return

    elif active_tab in ["🛡️ Threat Intelligence", "🛡 Threat Intelligence"]:
        render_threat_intelligence_page()
        return

    elif active_tab in ["📧 Gmail Scanner", "✉️ Gmail Scanner"]:
        render_gmail_scanner_page()
        return

    elif active_tab == "⚙️ Settings":
        render_settings_page()
        return

    elif active_tab in ["ℹ️ About", "❓ Help"]:
        render_about_page()
        return

    # -------------------------------------------------------------------------
    # ROUTE: 🏠 MAIN DASHBOARD (EXACT REFERENCE SPECIFICATION)
    # -------------------------------------------------------------------------
    user = st.session_state.get("user", {})
    user_id = user.get("id") if user else None
    analytics_summary = get_analytics_summary(user_id, period="All Time") if user_id else {}

    render_custom_dashboard_view(user, analytics_summary, _set_active_tab, _perform_logout)
