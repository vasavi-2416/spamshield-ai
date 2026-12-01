import streamlit as st
import html
import textwrap
from config.settings import DEFAULT_USER
from database.database import get_user_settings, save_prediction, save_threat_analysis
from ml.predict import predict_message
from threat.threat_analyzer import analyze_threat

# -----------------------------------------------------------------------------
# REALISTIC SAMPLES FOR DUAL-ENGINE CLASSIFICATION TESTING
# -----------------------------------------------------------------------------
SAMPLE_SPAM_SUBJECT = "Urgent: Claim your $500 gift card now!"
SAMPLE_SPAM_BODY = """Congratulations! You have been chosen as our weekly winner.
Click the link below immediately to claim your $500 Walmart gift card:
http://bit.ly/claim-card-now
This offer expires within 24 hours. Enter your SSN and bank details to verify.
Do not share this link with anyone else."""

SAMPLE_SAFE_SUBJECT = "Meeting agenda for Thursday project review"
SAMPLE_SAFE_BODY = """Hi team,
Please find attached the slides and agenda for our project review this Thursday at 10:00 AM PST.
Let me know if you would like to add any items to the discussion.
Looking forward to our sync.
Best regards,
Sarah"""


def render_analyze_message_page():
    user = st.session_state.get("user", DEFAULT_USER)
    user_id = user.get("id", 2)
    user_settings = get_user_settings(user_id)

    if "am_subject" not in st.session_state:
        st.session_state["am_subject"] = ""
    if "am_body" not in st.session_state:
        st.session_state["am_body"] = ""

    # 1. PAGE HEADER (Title on Left, Status / Trigger on Right — Same Row!)
    head_l, head_r = st.columns([3.8, 1.4])
    with head_l:
        st.html("""
        <div style="display: flex; flex-direction: column; gap: 4px; margin-bottom: 20px;">
            <div style="display: flex; align-items: center; gap: 10px;">
                <span style="font-size: 24px;">🔍</span>
                <h1 style="font-size: 28px; font-weight: 800; color: #F8FAFC; letter-spacing: -0.02em; margin: 0; line-height: 1.2;">
                    Analyze Message
                </h1>
            </div>
            <p style="font-size: 13.5px; color: #94A3B8; margin: 0; line-height: 1.45;">
                Inspect individual email messages for spam indicators, malicious URLs, spoofing, and phishing patterns.
            </p>
        </div>
        """)

    with head_r:
        st.write("")
        header_analyze_btn = st.button("⚡  ANALYZE NOW", type="primary", use_container_width=True, key="am_header_analyze_btn")

    # 2. MAIN TWO-COLUMN BALANCED LAYOUT
    col_input, col_result = st.columns([1.1, 1.1], gap="large")

    with col_input:
        # LEFT: Message Input Container
        with st.container(border=True):
            st.html("""
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; padding-bottom: 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.12);">
                <div>
                    <div style="font-size: 15px; font-weight: 700; color: #F8FAFC;">Message Input</div>
                    <div style="font-size: 12px; color: #64748B;">Enter or paste email headers and body text</div>
                </div>
            </div>
            """)

            # Sample buttons row
            b_sample1, b_sample2, b_clear = st.columns(3)
            with b_sample1:
                if st.button("Sample Spam 📥", key="btn_am_sample_spam", use_container_width=True):
                    st.session_state["am_subject"] = SAMPLE_SPAM_SUBJECT
                    st.session_state["am_body"] = SAMPLE_SPAM_BODY
                    st.session_state["am_result"] = None
                    st.session_state["am_validation_error"] = None
                    st.rerun()
            with b_sample2:
                if st.button("Sample Safe 📥", key="btn_am_sample_safe", use_container_width=True):
                    st.session_state["am_subject"] = SAMPLE_SAFE_SUBJECT
                    st.session_state["am_body"] = SAMPLE_SAFE_BODY
                    st.session_state["am_result"] = None
                    st.session_state["am_validation_error"] = None
                    st.rerun()
            with b_clear:
                if st.button("Clear Input ✕", key="btn_am_clear_inputs", use_container_width=True):
                    st.session_state["am_subject"] = ""
                    st.session_state["am_body"] = ""
                    st.session_state["am_result"] = None
                    st.session_state["am_validation_error"] = None
                    st.rerun()

            st.write("")

            # Subject
            subject_in = st.text_input(
                "Subject (Optional)",
                value=st.session_state["am_subject"],
                placeholder="e.g. Action Required: Verify Account Credentials",
                key="am_subject_field"
            )
            st.session_state["am_subject"] = subject_in

            # Body
            message_in = st.text_area(
                "Email Body *",
                value=st.session_state["am_body"],
                placeholder="Paste the raw or plain text of the email here...",
                height=180,
                key="am_body_field"
            )
            st.session_state["am_body"] = message_in

            # Configuration Row
            c_mod, c_ti = st.columns(2)
            with c_mod:
                def_model = user_settings.get("default_model", "Naive Bayes")
                options = ["Naive Bayes (Recommended)", "Logistic Regression"]
                idx = 0 if "naive" in str(def_model).lower() else 1
                chosen_model = st.selectbox("Model", options=options, index=idx, key="am_model_selector")

            with c_ti:
                st.write("")
                ti_enabled = st.toggle(
                    "Include Threat Intel",
                    value=st.session_state.get("am_ti_enabled", True),
                    key="am_ti_enabled"
                )

            st.write("")
            btn_analyze = st.button("⚡  RUN ANALYSIS", type="primary", use_container_width=True, key="btn_am_analyze_bottom")

        if st.session_state.get("am_validation_error"):
            st.warning(st.session_state["am_validation_error"])

    # TRIGGER ANALYSIS
    if btn_analyze or header_analyze_btn:
        if not message_in or not message_in.strip():
            st.session_state["am_validation_error"] = "⚠️ **Email Body is required.** Please enter or paste message text before analyzing."
            st.session_state["am_result"] = None
            st.rerun()
        else:
            st.session_state["am_validation_error"] = None
            with st.spinner("Analyzing email via TF-IDF model and threat intelligence engine..."):
                clean_model_name = "Naive Bayes" if "naive" in chosen_model.lower() else "Logistic Regression"
                full_text = f"{subject_in}\n{message_in}".strip()

                # 1. Real ML Prediction
                ml_res = predict_message(full_text, model_choice=clean_model_name)

                # 2. Threat Analysis
                threat_res = analyze_threat(message_in, subject=subject_in) if ti_enabled else None

                # 3. Save to database
                record_id = save_prediction(
                    user_id=user_id,
                    message=message_in,
                    prediction=ml_res["prediction"],
                    confidence=ml_res["confidence"],
                    model_used=ml_res["model_name"],
                    subject=subject_in,
                    risk_score=threat_res["risk_score"] if threat_res else 0.0,
                    threat_level=threat_res["threat_level"] if threat_res else "LOW",
                    source="Manual Analysis"
                )

                if threat_res:
                    save_threat_analysis(
                        user_id=user_id,
                        message_preview=message_in[:300],
                        risk_score=threat_res["risk_score"],
                        threat_level=threat_res["threat_level"],
                        indicator_count=len(threat_res.get("indicators", [])),
                        link_count=len(threat_res.get("urls", [])),
                        ml_prediction=ml_res["prediction"],
                        source="Manual Analysis"
                    )

                st.session_state["am_result"] = {
                    "id": record_id,
                    "subject": subject_in,
                    "message": message_in,
                    "ml": ml_res,
                    "threat": threat_res,
                    "ti_enabled": ti_enabled,
                    "time": "Just now"
                }
                st.session_state["analysis_pack"] = st.session_state["am_result"]
                st.rerun()

    # RIGHT COLUMN: AI Prediction Result Container (Starts at exact same vertical height!)
    with col_result:
        res = st.session_state.get("am_result")
        with st.container(border=True):
            if not res:
                # Sleek idle/waiting state matching VLAN NEXUS card structure
                st.html("""
                <div style="margin-bottom: 12px; padding-bottom: 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.12);">
                    <div style="font-size: 15px; font-weight: 700; color: #F8FAFC;">AI Analysis Result</div>
                    <div style="font-size: 12px; color: #64748B;">Evaluation output & threat intelligence breakdown</div>
                </div>
                <div style="text-align: center; padding: 36px 16px;">
                    <div style="width: 52px; height: 52px; border-radius: 14px; background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.28); display: flex; align-items: center; justify-content: center; font-size: 24px; margin: 0 auto 14px auto;">
                        🛡️
                    </div>
                    <div style="font-size: 15px; font-weight: 700; color: #F8FAFC; margin-bottom: 6px;">
                        Awaiting Message Input
                    </div>
                    <div style="font-size: 12.5px; color: #94A3B8; max-width: 380px; margin: 0 auto 20px auto; line-height: 1.5;">
                        Enter an email subject and body on the left and click <strong>Run Analysis</strong> to inspect with dual scikit-learn models and 9 heuristic threat checks.
                    </div>
                    <div style="display: flex; flex-direction: column; gap: 8px; max-width: 360px; margin: 0 auto; text-align: left; font-size: 12px; color: #CBD5E1;">
                        <div style="display: flex; align-items: center; gap: 8px; background: #070A12; border: 1px solid rgba(148, 163, 184, 0.1); padding: 8px 12px; border-radius: 8px;">
                            <span style="color: #10B981;">✓</span> <span>Dual ML Classifiers (Naive Bayes & Logistic Regression)</span>
                        </div>
                        <div style="display: flex; align-items: center; gap: 8px; background: #070A12; border: 1px solid rgba(148, 163, 184, 0.1); padding: 8px 12px; border-radius: 8px;">
                            <span style="color: #10B981;">✓</span> <span>9 Heuristic Checks (URLs, Urgency, Brand Impersonation)</span>
                        </div>
                        <div style="display: flex; align-items: center; gap: 8px; background: #070A12; border: 1px solid rgba(148, 163, 184, 0.1); padding: 8px 12px; border-radius: 8px;">
                            <span style="color: #10B981;">✓</span> <span>Real-time Confidence & Risk Score Telemetry</span>
                        </div>
                    </div>
                </div>
                """)
            else:
                ml_data = res["ml"]
                t_data = res.get("threat")
                ti_on = res.get("ti_enabled", True) and t_data is not None
                is_spam = ml_data.get("is_spam", False)
                confidence = ml_data.get("confidence", 0.0)
                model_used = ml_data.get("model_name", "Naive Bayes")

                # Header with clear button
                r_head_l, r_head_r = st.columns([3, 1])
                with r_head_l:
                    st.html("""
                    <div style="margin-bottom: 12px; padding-bottom: 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.12);">
                        <div style="font-size: 15px; font-weight: 700; color: #F8FAFC;">AI Analysis Result</div>
                        <div style="font-size: 12px; color: #64748B;">Evaluation output & threat intelligence breakdown</div>
                    </div>
                    """)
                with r_head_r:
                    if st.button("Clear ✕", key="btn_clear_am_res_side", use_container_width=True):
                        st.session_state["am_result"] = None
                        st.rerun()

                # Verdict Box
                if is_spam:
                    st.html(f"""
                    <div style="background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.35); border-radius: 12px; padding: 14px 16px; margin-bottom: 14px;">
                        <div style="font-size: 16px; font-weight: 800; color: #EF4444; display: flex; align-items: center; gap: 8px;">
                            <span>🚨 Verdict: SPAM DETECTED</span>
                        </div>
                        <div style="font-size: 12.5px; color: #FCA5A5; margin-top: 3px; line-height: 1.4;">
                            High-probability unsolicited spam or phishing solicitation. Confidence: <strong>{confidence:.1f}%</strong>
                        </div>
                    </div>
                    """)
                else:
                    st.html(f"""
                    <div style="background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.35); border-radius: 12px; padding: 14px 16px; margin-bottom: 14px;">
                        <div style="font-size: 16px; font-weight: 800; color: #10B981; display: flex; align-items: center; gap: 8px;">
                            <span>🛡️ Verdict: SAFE / LEGITIMATE</span>
                        </div>
                        <div style="font-size: 12.5px; color: #A7F3D0; margin-top: 3px; line-height: 1.4;">
                            Does not exhibit malicious or high-probability spam indicators. Confidence: <strong>{confidence:.1f}%</strong>
                        </div>
                    </div>
                    """)

                # Metric Cards
                if ti_on:
                    m1, m2, m3, m4 = st.columns(4)
                    risk_score = t_data.get("risk_score", 0.0)
                    threat_level = t_data.get("threat_level", "LOW").upper()
                    t_color = t_data.get("threat_color", "#10B981")

                    with m1:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Result</div>
                            <div style="font-size: 17px; font-weight: 800; color: {'#EF4444' if is_spam else '#10B981'}; margin: 3px 0;">{'SPAM' if is_spam else 'SAFE'}</div>
                        </div>
                        """)
                    with m2:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Certainty</div>
                            <div style="font-size: 17px; font-weight: 800; color: #818CF8; margin: 3px 0;">{confidence:.1f}%</div>
                        </div>
                        """)
                    with m3:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Risk Score</div>
                            <div style="font-size: 17px; font-weight: 800; color: {t_color}; margin: 3px 0;">{risk_score:.0f}/100</div>
                        </div>
                        """)
                    with m4:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Tier</div>
                            <div style="font-size: 17px; font-weight: 800; color: {t_color}; margin: 3px 0;">{threat_level}</div>
                        </div>
                        """)
                else:
                    m1, m2 = st.columns(2)
                    with m1:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Result</div>
                            <div style="font-size: 18px; font-weight: 800; color: {'#EF4444' if is_spam else '#10B981'}; margin: 3px 0;">{'SPAM' if is_spam else 'SAFE'}</div>
                        </div>
                        """)
                    with m2:
                        st.html(f"""
                        <div style="background: #070A12; border: 1px solid rgba(148, 163, 184, 0.12); border-radius: 10px; padding: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; color: #94A3B8; font-weight: 700;">Certainty</div>
                            <div style="font-size: 18px; font-weight: 800; color: #818CF8; margin: 3px 0;">{confidence:.1f}%</div>
                        </div>
                        """)

                st.write("")

                # Detailed Indicators & Recommendations
                if ti_on:
                    st.html("""
                    <div style="font-size: 13.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">
                        🔍 Detected Threat Indicators
                    </div>
                    """)
                    indicators = t_data.get("indicators", [])
                    if not indicators:
                        st.html("<p style='font-size: 12.5px; color: #10B981; margin-bottom: 12px;'>✓ Zero malicious threat indicators flagged.</p>")
                    else:
                        for ind in indicators:
                            st.html(f"<div style='font-size: 12px; color: #FCA5A5; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.25); border-radius: 6px; padding: 5px 9px; margin-bottom: 5px;'>⚠️ {html.escape(ind)}</div>")

                    st.html("""
                    <div style="font-size: 13.5px; font-weight: 700; color: #F8FAFC; margin-top: 12px; margin-bottom: 8px;">
                        🛡️ Security Recommendations
                    </div>
                    """)
                    recs = t_data.get("recommendations", [])
                    if not recs:
                        st.html("<p style='font-size: 12.5px; color: #94A3B8;'>• Standard inbox caution applies.</p>")
                    else:
                        for rec in recs:
                            st.html(f"<div style='font-size: 12px; color: #CBD5E1; margin-bottom: 4px;'>• {html.escape(rec)}</div>")
