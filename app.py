import streamlit as st
import textwrap
from config.settings import DEFAULT_USER, APP_NAME, TAGLINE
from database.database import init_db
from components.header import render_top_header
from components.sidebar import render_sidebar
from components.footer import render_footer

# Import all modular page views
from pages.dashboard import render_dashboard_page
from pages.analyze_message import render_analyze_message_page
from pages.gmail_scanner import render_gmail_scanner_page
from pages.threat_intelligence import render_threat_intelligence_page
from pages.history import render_history_page
from pages.analytics import render_analytics_page
from pages.model_evaluation import render_model_evaluation_page
from pages.settings import render_settings_page
from pages.about import render_about_page
from pages.analysis_result import render_analysis_result_page

# ─────────────────────────────────────────────────────────────────────────────
# PAGE CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title=f"{APP_NAME} — {TAGLINE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────────────────────────────────────────────────────────
# GLOBAL DARK ENTERPRISE CSS
# Rules:
#   - Only safe HTML tags in st.markdown: <div>, <span>, <p>, <h1>–<h6>,
#     <strong>, <em>, <code>, <table>, <tr>, <td>, <th>, <hr>, <br>
#   - NO <button>, <svg>, <path>, <polyline>, <line>, <circle>, or <!-- comments -->
#     (Streamlit sanitizes these and renders them as visible raw text)
# ─────────────────────────────────────────────────────────────────────────────
def inject_global_css():
    css = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

/* ── Hide Streamlit default chrome ──────────────────────────────────────── */
header[data-testid="stHeader"] { display: none !important; }
#MainMenu, footer { display: none !important; }

/* ── Dark background & Inter font ───────────────────────────────────────── */
[data-testid="stAppViewContainer"], .main, body {
    background-color: #080C14 !important;
    background-image: radial-gradient(circle at 50% -10%, rgba(99,102,241,0.12) 0%, rgba(8,12,20,0.98) 60%) !important;
    color: #F8FAFC !important;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
}
[data-testid="stAppViewContainer"] { overflow: visible !important; }
.main { overflow-y: auto !important; overflow-x: hidden !important; }

/* ── Content container: tight top padding, centred, wide ────────────────── */
.block-container {
    padding-top: 1rem !important;
    padding-bottom: 2.5rem !important;
    max-width: 1540px !important;
    padding-left: 2.5rem !important;
    padding-right: 2.5rem !important;
    margin: 0 auto !important;
    box-sizing: border-box !important;
}

/* ── SIDEBAR ─────────────────────────────────────────────────────────────── */
section[data-testid="stSidebar"] {
    width: 260px !important;
    min-width: 260px !important;
    max-width: 260px !important;
    background-color: #060911 !important;
    border-right: 1px solid rgba(255,255,255,0.06) !important;
    box-shadow: 4px 0 24px rgba(0,0,0,0.5) !important;
    height: 100vh !important;
    overflow-y: auto !important;
    overflow-x: hidden !important;
    z-index: 100 !important;
}

div[data-testid="stSidebarResizer"] { display: none !important; pointer-events: none !important; }

div[data-testid="stSidebarUserContent"] {
    padding: 1.1rem 0.9rem !important;
    box-sizing: border-box !important;
}

/* ── Sidebar nav buttons ─────────────────────────────────────────────────── */
div[data-testid="stSidebarUserContent"] .stButton {
    margin-bottom: 0 !important;
    width: 100% !important;
}
div[data-testid="stSidebarUserContent"] .stButton > button {
    width: 100% !important;
    height: 40px !important;
    min-height: 40px !important;
    max-height: 40px !important;
    padding: 0 12px !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    display: flex !important;
    flex-direction: row !important;
    align-items: center !important;
    justify-content: flex-start !important;
    border-radius: 9px !important;
    border-width: 1px !important;
    border-style: solid !important;
    text-align: left !important;
    transition: all 0.2s ease !important;
    transform: none !important;
    box-sizing: border-box !important;
    margin: 0 !important;
}
div[data-testid="stSidebarUserContent"] .stButton > button > div[data-testid="stMarkdownContainer"] {
    display: flex !important;
    align-items: center !important;
    width: 100% !important;
    height: 100% !important;
}
div[data-testid="stSidebarUserContent"] .stButton > button > div[data-testid="stMarkdownContainer"] > p {
    display: flex !important;
    align-items: center !important;
    gap: 11px !important;
    font-size: 13px !important;
    font-weight: inherit !important;
    line-height: 1 !important;
    margin: 0 !important;
    padding: 0 !important;
    white-space: nowrap !important;
    overflow: hidden !important;
    text-overflow: ellipsis !important;
}

/* Active nav item */
div[data-testid="stSidebarUserContent"] .stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #7C3AED 0%, #6366F1 100%) !important;
    color: #FFFFFF !important;
    border: 1px solid rgba(192,132,252,0.4) !important;
    box-shadow: 0 4px 14px rgba(124,58,237,0.4) !important;
    font-weight: 600 !important;
}
div[data-testid="stSidebarUserContent"] .stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #8B5CF6 0%, #7C3AED 100%) !important;
    border-color: rgba(216,180,254,0.6) !important;
    box-shadow: 0 4px 18px rgba(168,85,247,0.55) !important;
    color: #FFFFFF !important;
}

/* Inactive nav item */
div[data-testid="stSidebarUserContent"] .stButton > button[kind="secondary"] {
    background: transparent !important;
    color: #94A3B8 !important;
    border: 1px solid transparent !important;
    box-shadow: none !important;
    font-weight: 500 !important;
}
div[data-testid="stSidebarUserContent"] .stButton > button[kind="secondary"]:hover {
    background: rgba(255,255,255,0.05) !important;
    border-color: rgba(255,255,255,0.08) !important;
    color: #F8FAFC !important;
}

/* ── METRIC / CONTENT CARDS (st.container with border=True) ─────────────── */
.main div[data-testid="stVerticalBlockBorderWrapper"] > div {
    background: #0E1424 !important;
    border: 1px solid rgba(148,163,184,0.12) !important;
    border-radius: 14px !important;
    box-shadow: 0 4px 18px rgba(0,0,0,0.28) !important;
    padding: 20px 22px !important;
    box-sizing: border-box !important;
    height: auto !important;
    transition: border-color 0.2s ease, box-shadow 0.2s ease !important;
}
.main div[data-testid="stVerticalBlockBorderWrapper"] > div:hover {
    border-color: rgba(148,163,184,0.25) !important;
    box-shadow: 0 6px 22px rgba(0,0,0,0.38) !important;
}

/* ── VLAN NEXUS METRIC CARDS ────────────────────────────────────────────── */
.vn-metric-card {
    background: #0E1424 !important;
    border: 1px solid rgba(148, 163, 184, 0.12) !important;
    border-radius: 12px !important;
    padding: 16px 18px !important;
    display: flex !important;
    flex-direction: column !important;
    justify-content: space-between !important;
    min-height: 110px !important;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25) !important;
    transition: border-color 0.2s ease, transform 0.2s ease !important;
    box-sizing: border-box !important;
}
.vn-metric-card:hover {
    border-color: rgba(148, 163, 184, 0.28) !important;
    transform: translateY(-2px) !important;
}
.vn-metric-header {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    margin-bottom: 8px !important;
}
.vn-metric-title {
    font-size: 11px !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.08em !important;
    color: #64748B !important;
}
.vn-metric-icon {
    width: 32px !important;
    height: 32px !important;
    border-radius: 8px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    font-size: 15px !important;
}
.vn-metric-value {
    font-size: 26px !important;
    font-weight: 800 !important;
    color: #F8FAFC !important;
    letter-spacing: -0.02em !important;
    line-height: 1.1 !important;
    margin-bottom: 6px !important;
}
.vn-metric-footer {
    font-size: 11px !important;
    color: #94A3B8 !important;
    display: flex !important;
    align-items: center !important;
}

/* ── VLAN NEXUS DATA TABLES ─────────────────────────────────────────────── */
.vn-table-card {
    background: #0E1424 !important;
    border: 1px solid rgba(148, 163, 184, 0.12) !important;
    border-radius: 14px !important;
    box-shadow: 0 4px 18px rgba(0, 0, 0, 0.28) !important;
    overflow-x: auto !important;
    margin-top: 12px !important;
}
.vn-table {
    width: 100% !important;
    border-collapse: collapse !important;
    text-align: left !important;
}
.vn-table-thead-row th {
    background: #090D18 !important;
    color: #64748B !important;
    font-size: 11px !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.08em !important;
    border-bottom: 1px solid rgba(148, 163, 184, 0.12) !important;
}
.vn-table-row {
    border-bottom: 1px solid rgba(148, 163, 184, 0.07) !important;
    transition: background-color 0.15s ease !important;
}
.vn-table-row:hover {
    background: rgba(255, 255, 255, 0.025) !important;
}
.vn-table-row:last-child {
    border-bottom: none !important;
}


/* ── PRIMARY & SECONDARY BUTTONS ────────────────────────────────────────── */
div[data-testid="stButton"] > button[kind="primary"] {
    background: linear-gradient(135deg, #7C3AED 0%, #6366F1 100%) !important;
    color: #FFFFFF !important;
    border: 1px solid rgba(192,132,252,0.35) !important;
    border-radius: 9px !important;
    font-weight: 700 !important;
    font-size: 13.5px !important;
    letter-spacing: 0.02em !important;
    padding: 9px 18px !important;
    box-shadow: 0 4px 14px rgba(124,58,237,0.35) !important;
    transition: all 0.2s ease !important;
    height: auto !important;
}
div[data-testid="stButton"] > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #8B5CF6 0%, #7C3AED 100%) !important;
    box-shadow: 0 6px 18px rgba(124,58,237,0.5) !important;
    transform: translateY(-1px) !important;
}
div[data-testid="stButton"] > button:not([kind="primary"]) {
    background: #111728 !important;
    border: 1px solid rgba(148,163,184,0.18) !important;
    color: #E2E8F0 !important;
    border-radius: 9px !important;
    font-size: 13px !important;
    font-weight: 600 !important;
    padding: 8px 16px !important;
    transition: all 0.2s ease !important;
}
div[data-testid="stButton"] > button:not([kind="primary"]):hover {
    border-color: rgba(148,163,184,0.35) !important;
    background: #161F36 !important;
    color: #FFFFFF !important;
    transform: translateY(-1px) !important;
}

/* ── RADIO PILL FILTERS (ALL | SAFE | SPAM) ─────────────────────────────── */
div[data-testid="stRadio"] > div[role="radiogroup"] {
    display: flex !important;
    gap: 6px !important;
    background: #080C14 !important;
    padding: 4px !important;
    border-radius: 9px !important;
    border: 1px solid rgba(148,163,184,0.15) !important;
    width: fit-content !important;
}
div[data-testid="stRadio"] label {
    padding: 5px 14px !important;
    border-radius: 7px !important;
    font-size: 12px !important;
    font-weight: 700 !important;
    color: #94A3B8 !important;
    cursor: pointer !important;
    transition: all 0.15s ease !important;
    margin: 0 !important;
}
div[data-testid="stRadio"] label:has(input:checked) {
    background: linear-gradient(135deg, #7C3AED 0%, #6366F1 100%) !important;
    color: #FFFFFF !important;
    box-shadow: 0 2px 8px rgba(124,58,237,0.35) !important;
}

/* ── INPUTS & SELECTS ───────────────────────────────────────────────────── */
div[data-testid="stTextInput"] input,
div[data-testid="stTextArea"] textarea {
    background: #080C14 !important;
    border: 1px solid rgba(148,163,184,0.16) !important;
    border-radius: 8px !important;
    color: #F8FAFC !important;
    font-size: 13.5px !important;
}
div[data-testid="stTextInput"] input:focus,
div[data-testid="stTextArea"] textarea:focus {
    border-color: #818CF8 !important;
    box-shadow: 0 0 0 1px #818CF8 !important;
}
div[data-testid="stSelectbox"] > div {
    background: #080C14 !important;
    border: 1px solid rgba(148,163,184,0.16) !important;
    border-radius: 8px !important;
    font-size: 13px !important;
}

/* ── COLUMNS & LAYOUT ───────────────────────────────────────────────────── */
div[data-testid="stColumn"] { min-width: 0 !important; }
div[data-testid="stHorizontalBlock"] { gap: 1.1rem !important; align-items: stretch !important; }
.main p { word-break: break-word; overflow-wrap: break-word; line-height: 1.55; margin-bottom: 0; }
</style>
"""
    st.html(css)


# ─────────────────────────────────────────────────────────────────────────────
# APPLICATION STARTUP & INITIALIZATION
# ─────────────────────────────────────────────────────────────────────────────
def init_application():
    init_db()

    if "user" not in st.session_state:
        st.session_state.user = dict(DEFAULT_USER)

    if "authenticated" not in st.session_state:
        st.session_state.authenticated = True

    if "active_page" not in st.session_state:
        st.session_state.active_page = "Dashboard"

    if "auto_synced_this_session" not in st.session_state:
        st.session_state.auto_synced_this_session = True
        creds_dict = st.session_state.get("gmail_credentials")
        if creds_dict:
            try:
                from gmail.oauth import credentials_from_dict
                from gmail.gmail_client import get_gmail_profile_email
                from gmail.scanner import sync_new_gmail_messages
                creds = credentials_from_dict(creds_dict)
                acc_email = get_gmail_profile_email(creds)
                if acc_email:
                    sync_new_gmail_messages(creds, account_email=acc_email, limit=25)
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────────────────────
# MAIN APPLICATION ROUTER
# ─────────────────────────────────────────────────────────────────────────────
def main():
    inject_global_css()
    init_application()

    # Universal Sidebar & Top Header — rendered ONCE here, never inside pages
    render_sidebar()
    render_top_header()

    active_page = st.session_state.get("active_page", "Dashboard")

    if active_page == "Dashboard":
        render_dashboard_page()
    elif active_page == "Analyze Message":
        render_analyze_message_page()
    elif active_page == "Gmail Scanner":
        render_gmail_scanner_page()
    elif active_page == "Threat Intelligence":
        render_threat_intelligence_page()
    elif active_page == "History":
        render_history_page()
    elif active_page == "Analytics":
        render_analytics_page()
    elif active_page == "Model Evaluation":
        render_model_evaluation_page()
    elif active_page == "Settings":
        render_settings_page()
    elif active_page == "About":
        render_about_page()
    elif active_page == "Analysis Result":
        render_analysis_result_page()
    else:
        render_dashboard_page()

    # Universal Footer
    render_footer()


if __name__ == "__main__":
    main()
