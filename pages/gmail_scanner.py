import streamlit as st
import pandas as pd
import html
import textwrap
from typing import Dict, Any
from config.settings import DEFAULT_USER
from gmail.oauth import (
    is_gmail_configured,
    get_authorization_url,
    exchange_code_for_credentials,
    credentials_to_dict,
    credentials_from_dict
)
from gmail.gmail_client import get_gmail_profile_email
from gmail.scanner import scan_gmail_mailbox, sync_new_gmail_messages
from database.database import (
    get_gmail_dashboard_summary,
    get_gmail_scans,
    get_gmail_sync_state
)
from components.cards import render_stat_card
from components.tables import render_email_table
from components.security_report import render_email_security_report
from services.gmail_sync_service import get_background_sync_status


def render_gmail_scanner_page():
    user = st.session_state.get("user", DEFAULT_USER)

    # 1. Handle incoming OAuth callback code
    if "code" in st.query_params:
        auth_code = st.query_params["code"]
        state = st.query_params.get("state")
        with st.spinner("Exchanging OAuth code for read-only access token..."):
            try:
                creds = exchange_code_for_credentials(auth_code, state=state)
                creds_dict = credentials_to_dict(creds)
                st.session_state["gmail_credentials"] = creds_dict

                # Dynamically determine authenticated account (userId="me")
                connected_email = get_gmail_profile_email(creds)
                if connected_email:
                    account_name = connected_email.split("@")[0].replace(".", " ").title()
                    initials = (
                        "".join([part[0].upper() for part in account_name.split()[:2]])
                        if account_name else "GA"
                    )
                    st.session_state["user"] = {
                        "id": 2,
                        "full_name": account_name,
                        "email": connected_email,
                        "avatar": initials,
                    }

                st.query_params.clear()
                st.success(f"✓ Connected to {connected_email or 'Gmail'} successfully!")
                st.rerun()

            except ValueError as e:
                st.error(f"Gmail connection failed: {e}")
                st.info("Please click **Connect Gmail** again to restart authorization.")
                st.query_params.clear()
            except Exception as e:
                st.error(f"Unexpected OAuth error: {e}")
                st.query_params.clear()

    creds_dict = st.session_state.get("gmail_credentials")
    creds = None
    connected_email = None

    if creds_dict:
        try:
            creds = credentials_from_dict(creds_dict)
            connected_email = get_gmail_profile_email(creds)
        except Exception:
            creds = None

    # 2. PAGE HEADER (Title on Left, Scan Action Button on Right — Same Row!)
    head_col1, head_col2 = st.columns([3.8, 1.4])
    with head_col1:
        st.html("""
        <div style="display: flex; flex-direction: column; gap: 4px; margin-bottom: 20px;">
            <div style="display: flex; align-items: center; gap: 10px;">
                <span style="font-size: 24px;">✉️</span>
                <h1 style="font-size: 28px; font-weight: 800; color: #F8FAFC; letter-spacing: -0.02em; margin: 0; line-height: 1.2;">
                    Gmail Scanner
                </h1>
            </div>
            <p style="font-size: 13.5px; color: #94A3B8; margin: 0; line-height: 1.45;">
                Full mailbox scanning with pagination, duplicate prevention, HTML text cleaning, and dual ML + Threat Intelligence analysis.
            </p>
        </div>
        """)

    with head_col2:
        st.write("")
        btn_scan = st.button("🚀  SCAN EMAILS", type="primary", use_container_width=True, key="gs_main_scan_btn")

    # 3. GMAIL CONNECTION / STATUS CARD (Compact, 20-24px padding, vertically centered)
    with st.container(border=True):
        if creds and connected_email:
            c_left, c_right = st.columns([3.5, 1.5])
            with c_left:
                st.html(f"""
                <div style="display: flex; align-items: center; gap: 14px;">
                    <div style="width: 40px; height: 40px; border-radius: 10px; background: rgba(99, 102, 241, 0.15); border: 1px solid rgba(99, 102, 241, 0.3); display: flex; align-items: center; justify-content: center; font-size: 18px; flex-shrink: 0;">
                        ✉️
                    </div>
                    <div>
                        <div style="display: flex; align-items: center; gap: 8px;">
                            <span style="font-size: 14.5px; font-weight: 700; color: #F8FAFC;">Gmail Connected</span>
                            <span style="display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: #34D399; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.28); padding: 2px 8px; border-radius: 10px; font-weight: 600;">
                                <span style="width: 5px; height: 5px; border-radius: 50%; background: #10B981;"></span> ACTIVE
                            </span>
                        </div>
                        <div style="font-size: 13px; color: #94A3B8; margin-top: 2px;">
                            Connected account: <code style="color: #818CF8; background: rgba(99, 102, 241, 0.12); padding: 2px 6px; border-radius: 4px; font-size: 12.5px;">{html.escape(connected_email)}</code> &nbsp;·&nbsp;
                            <span style="color: #64748B;">🔒 Read-only access (<code style="color: #A855F7;">gmail.readonly</code>)</span>
                        </div>
                    </div>
                </div>
                """)
            with c_right:
                b_sw, b_dc = st.columns(2)
                with b_sw:
                    try:
                        switch_url, _ = get_authorization_url(prompt="select_account consent")
                        st.link_button("Switch 🔄", switch_url, use_container_width=True)
                    except Exception:
                        pass
                with b_dc:
                    if st.button("Disconnect", use_container_width=True):
                        st.session_state.pop("gmail_credentials", None)
                        st.session_state.pop("latest_scan_stats", None)
                        st.session_state["user"] = dict(DEFAULT_USER)
                        st.success("Disconnected.")
                        st.rerun()
        else:
            c_left, c_right = st.columns([3.5, 1.5])
            with c_left:
                st.html("""
                <div style="display: flex; align-items: center; gap: 14px;">
                    <div style="width: 40px; height: 40px; border-radius: 10px; background: rgba(100, 116, 139, 0.15); border: 1px solid rgba(148, 163, 184, 0.2); display: flex; align-items: center; justify-content: center; font-size: 18px; flex-shrink: 0;">
                        ✉️
                    </div>
                    <div>
                        <div style="font-size: 14.5px; font-weight: 700; color: #F8FAFC;">Gmail Not Connected</div>
                        <div style="font-size: 13px; color: #94A3B8; margin-top: 2px;">
                            SpamShield AI uses read-only Gmail access (<code style="color: #A855F7;">gmail.readonly</code>) to analyze emails. It cannot send, delete, or modify messages.
                        </div>
                    </div>
                </div>
                """)
            with c_right:
                if is_gmail_configured():
                    try:
                        auth_url, _ = get_authorization_url(prompt="select_account consent")
                        st.link_button("CONNECT GMAIL", auth_url, type="primary", use_container_width=True)
                    except Exception as e:
                        st.error(f"OAuth error: {e}")
                else:
                    st.warning("⚠️ OAuth credentials missing in secrets.toml.")

    if not creds or not connected_email:
        st.info("Connect your Gmail account above to access full mailbox scanning, automated threat triage, and real-time inbox security.")
        return

    # Compact Scan Scope & Parameters Drawer
    with st.expander("⚙️ Configure Mailbox Scan Parameters (Scope, Limit, Model)", expanded=False):
        col_s1, col_s2, col_s3 = st.columns([1.4, 1.2, 1.4])
        with col_s1:
            scope_options = ["All Inbox", "All Mail", "Unread", "Last 7 Days", "Last 30 Days", "Custom Gmail Query"]
            chosen_scope = st.selectbox("Scan Scope", scope_options, index=0)
            if chosen_scope == "All Inbox":
                query_str = "label:INBOX"
            elif chosen_scope == "All Mail":
                query_str = ""
            elif chosen_scope == "Unread":
                query_str = "is:unread"
            elif chosen_scope == "Last 7 Days":
                query_str = "newer_than:7d"
            elif chosen_scope == "Last 30 Days":
                query_str = "newer_than:30d"
            else:
                query_str = st.text_input("Custom Query", value="is:important")

        with col_s2:
            limit_options = ["25 Emails", "50 Emails", "100 Emails", "250 Emails", "500 Emails", "Full Mailbox (All)"]
            chosen_limit_str = st.selectbox("Max Emails", limit_options, index=1)
            max_emails = None if "Full Mailbox" in chosen_limit_str else int(chosen_limit_str.split()[0])

        with col_s3:
            chosen_model = st.selectbox("Classifier", ["Naive Bayes (Recommended)", "Logistic Regression"], index=0)
            clean_model = "Naive Bayes" if "naive" in chosen_model.lower() else "Logistic Regression"

        force_rescan = st.checkbox("Force re-scan already analyzed messages", value=False)
    
    if "query_str" not in locals():
        query_str = "label:INBOX"
        max_emails = 50
        clean_model = "Naive Bayes"
        force_rescan = False

    # 4. LIVE SCAN EXECUTION STATE
    if btn_scan:
        with st.container(border=True):
            st.html("""
            <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 10px;">
                <div style="font-size: 20px;">⏳</div>
                <div>
                    <div style="font-size: 14px; font-weight: 700; color: #F8FAFC;">Scanning Your Mailbox</div>
                    <div style="font-size: 12px; color: #818CF8;">Running dual scikit-learn models & 9-vector heuristic checks...</div>
                </div>
            </div>
            """)
            prog_bar = st.progress(0.0)
            status_text = st.empty()

            def update_progress(data: Dict[str, Any]):
                pct = data.get("percent", 0.0) / 100.0
                prog_bar.progress(min(1.0, max(0.0, pct)))
                status_text.markdown(
                    f"**Discovered:** `{data.get('total_discovered', 0)}` &nbsp;|&nbsp; "
                    f"**Already Analyzed:** `{data.get('already_analyzed', 0)}` &nbsp;|&nbsp; "
                    f"**Processed:** `{data.get('processed_so_far', 0)}` of `{data.get('to_process', 0)}` &nbsp;(`{data.get('percent', 0.0)}%`)"
                )

            with st.spinner("Paginating Gmail messages and running dual-engine inference..."):
                try:
                    results = scan_gmail_mailbox(
                        credentials=creds,
                        account_email=connected_email,
                        query=query_str,
                        max_emails=max_emails,
                        model_choice=clean_model,
                        force_rescan=force_rescan,
                        progress_callback=update_progress
                    )
                    st.session_state["latest_scan_stats"] = results
                    st.success(f"✓ Scan complete! Processed {results['newly_analyzed_count']} new emails ({results['already_analyzed']} already analyzed).")
                    st.rerun()
                except Exception as e:
                    st.error(f"Error during scan: {str(e)}")

    # 5. SECTION: MAILBOX TRIAGE SUMMARY (6 Equal Metric Cards Matching VLAN NEXUS)
    summary = get_gmail_dashboard_summary(connected_email)

    st.html("""
    <div style="margin-top: 24px; margin-bottom: 12px;">
        <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
            Mailbox Triage Summary
        </div>
        <div style="font-size: 12.5px; color: #64748B;">
            Live telemetry aggregated from real database scans
        </div>
    </div>
    """)

    sc1, sc2, sc3, sc4, sc5, sc6 = st.columns(6)
    with sc1:
        render_stat_card("TOTAL SCANNED", f"{summary['total']:,}", icon="📊", icon_bg="rgba(99, 102, 241, 0.18)", icon_color="#818CF8", trend_text=f"↑ {summary['total']} Messages", trend_color="#818CF8")
    with sc2:
        render_stat_card("SAFE", f"{summary['safe_count']:,}", icon="🛡️", icon_bg="rgba(16, 185, 129, 0.18)", icon_color="#34D399", trend_text=f"{summary['safe_rate']}% of total", trend_color="#34D399")
    with sc3:
        render_stat_card("SPAM", f"{summary['spam_count']:,}", icon="🚨", icon_bg="rgba(239, 68, 68, 0.18)", icon_color="#F87171", trend_text=f"{summary['spam_rate']}% of total", trend_color="#F87171")
    with sc4:
        render_stat_card("HIGH RISK", f"{summary['high_risk_count']:,}", icon="⚠️", icon_bg="rgba(249, 115, 22, 0.18)", icon_color="#FB923C", trend_text="Score ≥ 60", trend_color="#FB923C")
    with sc5:
        render_stat_card("CRITICAL", f"{summary['critical_count']:,}", icon="🔥", icon_bg="rgba(220, 38, 38, 0.18)", icon_color="#EF4444", trend_text="Score ≥ 80", trend_color="#EF4444")
    with sc6:
        render_stat_card("AVG CERTAINTY", f"{summary['avg_confidence']}%", icon="🎯", icon_bg="rgba(168, 85, 247, 0.18)", icon_color="#C084FC", trend_text="Model Confidence", trend_color="#C084FC")

    # 6. SECTION: SCANNED GMAIL MESSAGES TABLE (VLAN NEXUS Table Container Style)
    st.html("""
    <div style="margin-top: 28px; margin-bottom: 12px;">
        <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
            Scanned Gmail Messages
        </div>
        <div style="font-size: 12.5px; color: #64748B;">
            Audit Log — Recent messages analyzed by SpamShield AI.
        </div>
    </div>
    """)

    all_scans = get_gmail_scans(account_email=connected_email, limit=max(1000, summary.get("total", 100)))

    if not all_scans:
        st.html("""
        <div style="background: rgba(14, 20, 36, 0.7); border: 1px dashed rgba(148, 163, 184, 0.2); border-radius: 14px; padding: 36px 20px; text-align: center; color: #94A3B8;">
            <div style="font-size: 28px; margin-bottom: 8px;">🛡️</div>
            <div style="font-size: 14px; font-weight: 600; color: #F8FAFC;">No Scan Results Yet</div>
            <div style="font-size: 12px; color: #64748B; margin-top: 4px;">Connect Gmail and scan your mailbox to begin analyzing messages.</div>
        </div>
        """)
    else:
        # Filter controls: ALL | SAFE | SPAM on left, count on right
        f_col1, f_col2 = st.columns([3.0, 3.0])
        with f_col1:
            filter_choice = st.radio(
                "Filter Messages",
                options=["ALL", "SAFE", "SPAM"],
                index=0,
                horizontal=True,
                label_visibility="collapsed",
                key="gs_filter_choice"
            )

        choice_clean = str(filter_choice).strip().upper() if filter_choice else "ALL"

        def _is_safe(record):
            pred = str(record.get("ml_prediction", "SAFE")).strip().upper()
            return ("NOT SPAM" in pred or "SAFE" in pred) and ("SPAM" not in pred or "NOT" in pred)

        if choice_clean == "SAFE":
            displayed_scans = [r for r in all_scans if _is_safe(r)]
        elif choice_clean == "SPAM":
            displayed_scans = [r for r in all_scans if not _is_safe(r)]
        else:
            displayed_scans = all_scans

        with f_col2:
            st.html(
                f'<div style="text-align: right; padding-top: 6px; font-size: 12.5px; color: #94A3B8;">'
                f'Showing <strong style="color: #F8FAFC;">{len(displayed_scans)}</strong> of <strong style="color: #F8FAFC;">{len(all_scans)}</strong> messages'
                f'</div>'
            )

        if not displayed_scans:
            st.info(f"No messages found with status '{choice_clean}'.")
        else:
            render_email_table(displayed_scans)

    # 7. SECTION: INSPECT AN EMAIL SECURITY REPORT
    st.html("""
    <div style="margin-top: 28px; margin-bottom: 12px;">
        <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
            Inspect an Email Security Report
        </div>
        <div style="font-size: 12.5px; color: #64748B;">
            Choose an email to review complete 9-vector threat intelligence & machine learning breakdown.
        </div>
    </div>
    """)

    with st.container(border=True):
        if not all_scans:
            st.caption("No scanned emails available to inspect yet.")
        else:
            inspect_list = displayed_scans if ('displayed_scans' in locals() and displayed_scans) else all_scans
            email_map = {
                f"#{r['id']} — {r.get('subject', '(No Subject)')[:40]} ({r.get('sender', '')[:25]})": r
                for r in inspect_list
            }
            selected_email_key = st.selectbox(
                "Choose an email to review complete threat analysis",
                list(email_map.keys()),
                key="scanner_select_report",
                label_visibility="collapsed"
            )
            if selected_email_key and selected_email_key in email_map:
                with st.expander("📄 Open Detailed Security Report", expanded=False):
                    render_email_security_report(email_map[selected_email_key], show_back_button=False)

    # 8. SECTION: AUTOMATIC PROTECTION ARCHITECTURE
    st.html("""
    <div style="margin-top: 28px; margin-bottom: 12px;">
        <div style="font-size: 16px; font-weight: 700; color: #F8FAFC; letter-spacing: -0.01em;">
            Automatic Protection & Synchronization Architecture
        </div>
    </div>
    """)

    with st.container(border=True):
        bg_status = get_background_sync_status()
        st.html(f"""
        <div style="margin-bottom: 12px; display: flex; align-items: center; gap: 8px;">
            <span style="font-size: 13.5px; font-weight: 700; color: #F8FAFC;">Current Synchronization Mode:</span>
            <span style="font-size: 12px; font-family: monospace; color: #34D399; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.28); padding: 2px 8px; border-radius: 6px; font-weight: 600;">{html.escape(bg_status['mode'])}</span>
        </div>
        <div style="font-size: 12.5px; color: #94A3B8; margin-bottom: 14px; line-height: 1.5;">
            {html.escape(bg_status['message'])}
        </div>
        <div style="font-size: 13px; color: #E2E8F0; line-height: 1.6; margin-bottom: 8px;">
            <strong style="color: #818CF8;">• Level 1 (Client Sync):</strong> Automatically syncs newly arrived messages when opening or refreshing SpamShield AI.
        </div>
        <div style="font-size: 13px; color: #E2E8F0; line-height: 1.6;">
            <strong style="color: #818CF8;">• Level 2 (Cloud Background Sync):</strong> Supports Google Cloud Pub/Sub + <code style="color: #C084FC;">users.watch()</code> webhook delivery for autonomous 24/7 background inbox scanning without requiring an open browser.
        </div>
        """)
