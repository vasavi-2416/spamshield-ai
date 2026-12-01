"""
SpamShield AI — Settings
Premium cybersecurity SaaS UI: organized preference sections,
structured setting rows with dedicated text and control columns,
zero text collision, and verified database persistence.
Functionality: 100% UNCHANGED.
"""

import streamlit as st
import textwrap
from config.settings import DEFAULT_USER, DEFAULT_USER_SETTINGS
from database.database import (
    get_user_settings,
    save_user_settings,
    reset_user_settings,
    clear_user_prediction_history
)
from gmail.oauth import get_google_oauth_config


# ── SCOPED CSS ─────────────────────────────────────────────────────────────────
def _inject_settings_css():
    css = textwrap.dedent("""
    <style>
        /* ── Page Header ────────────────────────────────────────────── */
        .set-header-wrap {
            margin-bottom: 6px;
        }
        .set-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 0 6px 0 !important;
            line-height: 1.15 !important;
        }
        .set-subtitle {
            font-size: 14px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            font-weight: 400 !important;
            line-height: 1.6 !important;
        }
        .set-divider {
            height: 1px;
            background: linear-gradient(90deg, rgba(124, 58, 237, 0.28) 0%, rgba(168, 85, 247, 0.06) 100%);
            margin: 16px 0 24px 0;
            border: none;
        }

        /* ── Section Headings ────────────────────────────────────────── */
        .set-section-header {
            margin-bottom: 18px;
            padding-bottom: 10px;
            border-bottom: 1px solid rgba(168, 85, 247, 0.16);
        }
        .set-section-title {
            font-size: 18px !important;
            font-weight: 700 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.01em !important;
            margin: 0 0 4px 0 !important;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .set-section-sub {
            font-size: 13px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            line-height: 1.45 !important;
        }

        /* ── Setting Row Text Container ──────────────────────────────── */
        .set-row-text {
            display: flex;
            flex-direction: column;
            justify-content: center;
            min-width: 0;
            padding: 2px 0;
        }
        .set-row-title {
            font-size: 15px !important;
            font-weight: 600 !important;
            color: #F8FAFC !important;
            margin: 0 0 4px 0 !important;
            line-height: 1.3 !important;
        }
        .set-row-desc {
            font-size: 13px !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            line-height: 1.5 !important;
        }
        .set-row-divider {
            height: 1px;
            background: rgba(168, 85, 247, 0.1);
            margin: 14px 0;
            border: none;
        }

        /* ── OAuth Status Tiles ──────────────────────────────────────── */
        .set-oauth-ok {
            background: rgba(16, 185, 129, 0.10);
            border: 1px solid rgba(16, 185, 129, 0.3);
            border-radius: 10px;
            padding: 12px 16px;
            color: #34D399;
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 12px;
        }
        .set-oauth-warn {
            background: rgba(245, 158, 11, 0.10);
            border: 1px solid rgba(245, 158, 11, 0.3);
            border-radius: 10px;
            padding: 12px 16px;
            color: #FBBF24;
            font-size: 13px;
            font-weight: 500;
        }
        .set-oauth-meta {
            font-size: 13px;
            color: #CBD5E1;
            padding: 6px 0;
            border-bottom: 1px solid rgba(168, 85, 247, 0.08);
        }
        .set-oauth-meta:last-child {
            border-bottom: none;
        }

        /* ── Danger Zone ─────────────────────────────────────────────── */
        .set-danger-badge {
            display: inline-block;
            font-size: 11px !important;
            color: #F87171 !important;
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.3);
            border-radius: 6px;
            padding: 2px 8px;
            font-weight: 700 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.08em !important;
            margin-bottom: 6px;
        }
    </style>
    """).strip()
    st.html(css)


def render_settings_page():
    _inject_settings_css()

    user     = st.session_state.get("user", DEFAULT_USER)
    user_id  = user.get("id", 2)
    settings = get_user_settings(user_id)

    # ──────────────────────────────────────────────────────────────────────────
    # 1. PAGE HEADER
    # ──────────────────────────────────────────────────────────────────────────
    st.html(
        """
        <div class="set-header-wrap">
            <h1 class="set-title">⚙️ Settings</h1>
            <p class="set-subtitle">
                Configure AI classifiers, detection thresholds, integrations, and local data persistence.
            </p>
        </div>
        <div class="set-divider"></div>
        """,
    )

    # ──────────────────────────────────────────────────────────────────────────
    # 2. SECTION 1: PREDICTION SETTINGS
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>🤖</span> Prediction Settings</div>
                <div class="set-section-sub">Configure primary machine learning classifier and confidence alert sensitivity.</div>
            </div>
            """,
        )

        # Row 1: Default Prediction Model
        r1_left, r1_right = st.columns([2.6, 1.2], gap="large")
        with r1_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Default Prediction Model</div>
                    <div class="set-row-desc">Select the primary machine learning classifier used for automated message analysis.</div>
                </div>
                """,
            )
        with r1_right:
            cur_model = settings.get("default_model", "Naive Bayes")
            idx = 0 if "naive" in str(cur_model).lower() else 1
            new_model = st.selectbox(
                "Default Prediction Model",
                options=["Naive Bayes", "Logistic Regression"],
                index=idx,
                key="set_def_model",
                label_visibility="collapsed"
            )

        st.html('<div class="set-row-divider"></div>')

        # Row 2: Confidence Alert Threshold
        r2_left, r2_right = st.columns([2.6, 1.2], gap="large")
        with r2_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Confidence Alert Threshold (%)</div>
                    <div class="set-row-desc">Classifications with confidence below this threshold will display a secondary review indicator.</div>
                </div>
                """,
            )
        with r2_right:
            cur_thresh = int(settings.get("confidence_threshold", 70))
            new_thresh = st.slider(
                "Confidence Alert Threshold (%)",
                min_value=50,
                max_value=95,
                value=cur_thresh,
                step=5,
                key="set_conf_thresh",
                label_visibility="collapsed"
            )

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 3. SECTION 2: THREAT INTELLIGENCE
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>🛡️</span> Threat Intelligence</div>
                <div class="set-section-sub">Configure heuristic security vectors, link evaluation, and spoofing detection.</div>
            </div>
            """,
        )

        # Row 3: Enable Heuristic Threat Intelligence
        r3_left, r3_right = st.columns([2.6, 1.2], gap="large")
        with r3_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Enable Threat Intelligence Engine</div>
                    <div class="set-row-desc">Evaluate 9 deterministic heuristic vectors including brand spoofing, shortened URLs, and phishing patterns.</div>
                </div>
                """,
            )
        with r3_right:
            new_ti = st.toggle(
                "Enable Heuristic Threat Intelligence",
                value=settings.get("enable_threat_intelligence", True),
                key="set_ti_toggle",
                label_visibility="collapsed"
            )

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 4. SECTION 3: SYNCHRONIZATION & BACKGROUND PROTECTION
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>🔄</span> Synchronization & Protection</div>
                <div class="set-section-sub">Configure incremental inbox scanning and background synchronization modes.</div>
            </div>
            """,
        )

        # Row 4: Automatic Sync on App Launch
        r4_left, r4_right = st.columns([2.6, 1.2], gap="large")
        with r4_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Automatic Launch Sync</div>
                    <div class="set-row-desc">Automatically inspects your connected mailbox for newly arrived messages whenever SpamShield AI is opened.</div>
                </div>
                """,
            )
        with r4_right:
            new_auto_sync = st.toggle(
                "Enable Automatic Sync on App Launch",
                value=settings.get("auto_sync_on_launch", True),
                key="set_auto_sync",
                label_visibility="collapsed"
            )

        st.html('<div class="set-row-divider"></div>')

        # Row 5: Sync Frequency / Polling Mode
        r5_left, r5_right = st.columns([2.6, 1.2], gap="large")
        with r5_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Sync Frequency / Polling Mode</div>
                    <div class="set-row-desc">Choose between session-triggered polling, hourly background intervals, or Google Cloud Pub/Sub push.</div>
                </div>
                """,
            )
        with r5_right:
            sync_opts = ["On Every Session Launch", "Incremental Hourly", "Google Cloud Pub/Sub Push (Autonomous)"]
            cur_freq = settings.get("sync_frequency", "On Every Session Launch")
            f_idx = sync_opts.index(cur_freq) if cur_freq in sync_opts else 0
            new_sync_freq = st.selectbox(
                "Sync Frequency / Polling Mode",
                options=sync_opts,
                index=f_idx,
                key="set_sync_freq",
                label_visibility="collapsed"
            )

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 5. SECTION 4: DISPLAY PREFERENCES
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>📊</span> Display & Metadata Preferences</div>
                <div class="set-section-sub">Control what additional security metadata is surfaced in analysis tables and reports.</div>
            </div>
            """,
        )

        # Row 6: Show Confidence Score
        r6_left, r6_right = st.columns([2.6, 1.2], gap="large")
        with r6_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Numeric Confidence Scores</div>
                    <div class="set-row-desc">Display exact model certainty percentages across prediction tables and scan logs.</div>
                </div>
                """,
            )
        with r6_right:
            new_show_conf = st.toggle(
                "Show Numeric Confidence Scores in Tables",
                value=settings.get("show_confidence_score", True),
                key="set_show_conf",
                label_visibility="collapsed"
            )

        st.html('<div class="set-row-divider"></div>')

        # Row 7: Show Probability Breakdown
        r7_left, r7_right = st.columns([2.6, 1.2], gap="large")
        with r7_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Detailed Probability Breakdown</div>
                    <div class="set-row-desc">Display full probability distribution between Safe and Spam classes in detailed reports.</div>
                </div>
                """,
            )
        with r7_right:
            new_show_prob = st.toggle(
                "Show Detailed Probability Breakdown in Analysis",
                value=settings.get("show_probability_breakdown", True),
                key="set_show_prob",
                label_visibility="collapsed"
            )

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 6. SECTION 5: HISTORY & DATA RETENTION
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>📜</span> History & Local Data Retention</div>
                <div class="set-section-sub">Manage local SQLite audit logs and stored prediction records.</div>
            </div>
            """,
        )

        # Row 8: Automatically Log Analyses to Local SQLite Database
        r8_left, r8_right = st.columns([2.6, 1.2], gap="large")
        with r8_left:
            st.html(
                """
                <div class="set-row-text">
                    <div class="set-row-title">Automatic History Logging</div>
                    <div class="set-row-desc">Persist all manual analyses and threat assessments in the local SQLite database.</div>
                </div>
                """,
            )
        with r8_right:
            new_save_hist = st.toggle(
                "Automatically Log Analyses to Local SQLite Database",
                value=settings.get("save_history", True),
                key="set_save_hist",
                label_visibility="collapsed"
            )

        st.html('<div class="set-row-divider"></div>')

        # Row 9: Danger Zone - Clear History
        r9_left, r9_right = st.columns([2.6, 1.2], gap="large")
        with r9_left:
            st.html(
                """
                <div class="set-row-text">
                    <span class="set-danger-badge">⚠ Danger Zone</span>
                    <div class="set-row-title" style="color: #F87171;">Clear All History Records</div>
                    <div class="set-row-desc">Permanently remove all prediction and threat intelligence records for this user profile.</div>
                </div>
                """,
            )
        with r9_right:
            st.html("<div style='padding-top: 6px;'></div>")
            if st.button("Clear History 🗑️", key="btn_clear_hist", type="secondary", use_container_width=True):
                count = clear_user_prediction_history(user_id)
                st.success(f"✓ Cleared {count} history records from database.")
                st.rerun()

    st.html("<div style='height: 18px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 7. SECTION 6: GOOGLE OAUTH INTEGRATION STATUS
    # ──────────────────────────────────────────────────────────────────────────
    with st.container(border=True):
        st.html(
            """
            <div class="set-section-header">
                <div class="set-section-title"><span>🔒</span> Google OAuth Integration Status</div>
                <div class="set-section-sub">Read-only Gmail API access configuration and credential verification.</div>
            </div>
            """,
        )

        oauth_cfg = get_google_oauth_config()
        if oauth_cfg.get("is_configured"):
            cid = oauth_cfg.get("client_id", "")
            masked_cid = cid[:12] + "…" + cid[-12:] if len(cid) > 24 else cid
            st.html('<div class="set-oauth-ok">✅ Google OAuth is configured and ready.</div>')
            st.html(
                f"""
                <div class="set-oauth-meta"><strong>Client ID:</strong> <code>{masked_cid}</code></div>
                <div class="set-oauth-meta"><strong>Redirect URI:</strong> <code>{oauth_cfg.get("redirect_uri", "http://localhost:8501")}</code></div>
                """,
            )
        else:
            st.html(
                """
                <div class="set-oauth-warn">
                    ⚠️ Google OAuth credentials not detected in secrets.toml or environment variables.
                </div>
                """,
            )

    st.html("<div style='height: 24px;'></div>")

    # ──────────────────────────────────────────────────────────────────────────
    # 8. SAVE / RESET ACTION BAR
    # ──────────────────────────────────────────────────────────────────────────
    b_save, b_reset, _ = st.columns([1.5, 1.5, 3], gap="medium")
    with b_save:
        if st.button("Save Preferences 💾", type="primary", use_container_width=True, key="btn_save_prefs"):
            updated = {
                "default_model":              new_model,
                "confidence_threshold":       new_thresh,
                "enable_threat_intelligence": new_ti,
                "auto_sync_on_launch":        new_auto_sync,
                "sync_frequency":             new_sync_freq,
                "show_confidence_score":      new_show_conf,
                "show_probability_breakdown": new_show_prob,
                "save_history":               new_save_hist,
            }
            save_user_settings(user_id, updated)
            st.success("✓ Settings saved successfully!")
            st.rerun()

    with b_reset:
        if st.button("Reset to Defaults ↺", type="secondary", use_container_width=True, key="btn_reset_prefs"):
            reset_user_settings(user_id)
            st.success("✓ Settings reset to default values.")
            st.rerun()
