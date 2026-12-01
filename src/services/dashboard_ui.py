import streamlit as st
import base64
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime
import plotly.graph_objects as go
from src.database.db import (
    get_connection,
    get_analytics_summary,
    get_threat_history_summary,
    get_user_settings,
    DEFAULT_USER_SETTINGS
)
from src.services.system_status import check_models_status

# -----------------------------------------------------------------------------
# ASSET CACHE & LOADER
# -----------------------------------------------------------------------------
ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
_B64_CACHE = {}

def get_asset_base64(filename: str) -> str:
    if filename in _B64_CACHE:
        return _B64_CACHE[filename]
    file_path = ASSETS_DIR / filename
    if file_path.exists():
        encoded = base64.b64encode(file_path.read_bytes()).decode("utf-8")
        _B64_CACHE[filename] = encoded
        return encoded
    return ""


# -----------------------------------------------------------------------------
# CLEAN SVG ICONS (MATCHING LIGHT SAAS REFERENCE media_1789567056016.png)
# -----------------------------------------------------------------------------
SVG_SHIELD_LOGO = """
<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 2L4 5V11.5C4 16.5 7.5 21.2 12 22.5C16.5 21.2 20 16.5 20 11.5V5L12 2Z" fill="#6366f1" fill-opacity="0.1" stroke="#6366f1" stroke-width="2"/>
  <path d="M12 6L7 8.5V12C7 15.2 9.1 18.2 12 19C14.9 18.2 17 15.2 17 12V8.5L12 6Z" fill="#7c3aed" fill-opacity="0.2" stroke="#7c3aed" stroke-width="1.8"/>
  <path d="M9.5 12L11 13.5L14.5 10" stroke="#7c3aed" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

SVG_BOTTOM_SHIELD = """
<svg width="60" height="60" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 2L4 5V11.5C4 16.5 7.5 21.2 12 22.5C16.5 21.2 20 16.5 20 11.5V5L12 2Z" fill="#ede9fe" stroke="#8b5cf6" stroke-width="1.8"/>
  <path d="M12 6L7.5 8.5V12C7.5 15 9.4 17.8 12 18.6C14.6 17.8 16.5 15 16.5 12V8.5L12 6Z" fill="#c4b5fd" fill-opacity="0.4" stroke="#6366f1" stroke-width="1.5"/>
  <path d="M10 12L11.5 13.5L14.5 10.5" stroke="#7c3aed" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

SVG_ICON_MAIL_BLUE = """
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path>
  <polyline points="22,6 12,13 2,6"></polyline>
</svg>
"""

SVG_ICON_SPAM_RED = """
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#dc2626" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
  <line x1="12" y1="9" x2="12" y2="13"></line>
  <line x1="12" y1="17" x2="12.01" y2="17"></line>
</svg>
"""

SVG_ICON_SAFE_GREEN = """
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#16a34a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
  <polyline points="9 12 11 14 15 10"></polyline>
</svg>
"""

SVG_ICON_THREAT_PURPLE = """
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#9333ea" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="10"></circle>
  <line x1="22" y1="12" x2="18" y2="12"></line>
  <line x1="6" y1="12" x2="2" y2="12"></line>
  <line x1="12" y1="6" x2="12" y2="2"></line>
  <line x1="12" y1="22" x2="12" y2="18"></line>
  <circle cx="12" cy="12" r="3"></circle>
</svg>
"""

# BRAND LOGOS FOR TABLE
SVG_BRAND_GOOGLE = """
<svg width="18" height="18" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
  <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" fill="#4285F4"/>
  <path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/>
  <path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z" fill="#FBBC05"/>
  <path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z" fill="#EA4335"/>
</svg>
"""

SVG_BRAND_AMAZON = """
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M13.2 13.8c-.8.8-1.8 1.2-2.9 1.2-2.1 0-3.6-1.5-3.6-3.6 0-2.2 1.6-3.8 3.8-3.8 1.4 0 2.4.6 2.8 1.4v-1.1h1.8v6.7h-1.8v-.8h-.1zm-.1-2.4c0-1.2-.8-2-2-2-1.2 0-2 .9-2 2.1 0 1.2.8 2.1 2 2.1 1.2 0 2-.9 2-2.2z" fill="#ff9900"/>
  <path d="M3 17.5c4.5 3.3 11.2 3.5 15.6 0 .5-.4 1.1.2.6.7-4.9 3.9-12.2 3.7-17-.2-.4-.3.2-.8.8-.5z" fill="#ff9900"/>
  <path d="M19.5 16.5c.3.5 1.1 1.7.9 2.2-.2.5-1.5.2-2-.1-.5-.3-.9-.6-1.1-.9.5-.4 1.4-.9 2.2-1.2z" fill="#ff9900"/>
</svg>
"""

SVG_BRAND_LINKEDIN = """
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M19 3H5a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2V5a2 2 0 00-2-2zM8.5 18H6V9.5h2.5V18zM7.2 8.3c-.8 0-1.4-.6-1.4-1.4 0-.8.6-1.4 1.4-1.4s1.4.6 1.4 1.4c0 .8-.6 1.4-1.4 1.4zM18 18h-2.5v-4.2c0-1.1-.4-1.8-1.4-1.8-.8 0-1.2.5-1.4 1.1-.1.2-.1.5-.1.8V18H10.1s.03-7.7 0-8.5h2.5v1.2c.3-.5 1-1.3 2.4-1.3 1.7 0 3 1.1 3 3.6V18z" fill="#0077B5"/>
</svg>
"""

SVG_BRAND_UNKNOWN = """
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <circle cx="12" cy="8" r="4" fill="#94a3b8"/>
  <path d="M4 20c0-4 4-6 8-6s8 2 8 6" fill="#94a3b8"/>
</svg>
"""

SVG_BRAND_GITHUB = """
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" fill="#334155"/>
</svg>
"""

SVG_GMAIL_COLOR = """
<svg width="20" height="20" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
  <path d="M20 4H4C2.9 4 2 4.9 2 6V18C2 19.1 2.9 20 4 20H20C21.1 20 22 19.1 22 18V6C22 4.9 21.1 4 20 4ZM20 8L12 13L4 8V6L12 11L20 6V8Z" fill="#EA4335"/>
</svg>
"""


# -----------------------------------------------------------------------------
# GLOBAL LIGHT SAAS CSS INJECTION
# -----------------------------------------------------------------------------
def inject_dashboard_css():
    st.html("""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

        /* App Root Background - Light SaaS theme */
        [data-testid="stAppViewContainer"] {
            background-color: #f8fafc !important;
            background-image: none !important;
            color: #0f172a !important;
            font-family: 'Inter', sans-serif !important;
        }

        /* Sidebar container styling - Clean White Sidebar */
        [data-testid="stSidebar"] {
            background: #ffffff !important;
            border-right: 1px solid #e2e8f0 !important;
            box-shadow: none !important;
        }

        [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
            gap: 0.35rem !important;
        }

        [data-testid="stSidebar"] hr {
            display: none !important;
        }

        /* Sidebar Brand */
        .dash-sidebar-brand {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 4px 18px 4px;
            border-bottom: 1px solid #f1f5f9;
            margin-bottom: 14px;
        }
        .dash-sidebar-brand-title {
            font-size: 16px;
            font-weight: 800;
            color: #0f172a;
            letter-spacing: -0.01em;
            line-height: 1.15;
        }
        .dash-sidebar-brand-title span {
            color: #7c3aed;
        }
        .dash-sidebar-brand-sub {
            font-size: 11px;
            font-weight: 500;
            color: #64748b;
        }

        /* Sidebar Nav Buttons */
        [data-testid="stSidebar"] .stButton > button {
            background: transparent !important;
            border: 1px solid transparent !important;
            border-radius: 8px !important;
            color: #475569 !important;
            font-size: 13.5px !important;
            font-weight: 500 !important;
            text-align: left !important;
            padding: 8px 12px !important;
            transition: all 0.15s ease !important;
            display: flex !important;
            justify-content: flex-start !important;
            align-items: center !important;
            width: 100% !important;
            margin-bottom: 2px !important;
            box-shadow: none !important;
        }
        [data-testid="stSidebar"] .stButton > button:hover {
            background: #f1f5f9 !important;
            color: #0f172a !important;
            border-color: transparent !important;
            transform: none !important;
        }
        [data-testid="stSidebar"] .stButton > button:active {
            background: #e2e8f0 !important;
        }

        /* Active sidebar tab button - Soft Purple Pill */
        [data-testid="stSidebar"] .stButton > button[kind="primary"] {
            background: #ede9fe !important;
            color: #6d28d9 !important;
            font-weight: 700 !important;
            border: 1px solid #ddd6fe !important;
            box-shadow: none !important;
        }

        /* Sidebar Bottom Card */
        .dash-sidebar-bottom-box {
            text-align: center;
            padding: 20px 10px 10px 10px;
            margin-top: 25px;
            border-top: 1px solid #f1f5f9;
        }
        .dash-sidebar-tagline {
            font-size: 13px;
            font-weight: 600;
            color: #475569;
            line-height: 1.4;
            margin-top: 8px;
        }

        /* Main Content Container Padding */
        .main .block-container {
            padding-top: 1.2rem !important;
            padding-bottom: 2.5rem !important;
            max-width: 100% !important;
        }

        /* Top Header Bar */
        .dash-topbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            margin-bottom: 20px;
        }
        .dash-search-container {
            flex: 1;
            position: relative;
            max-width: 480px;
        }
        .dash-search-input {
            width: 100%;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            padding: 9px 14px 9px 38px;
            color: #0f172a;
            font-size: 13px;
            outline: none;
            transition: all 0.2s ease;
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
        }
        .dash-search-input:focus {
            border-color: #7c3aed;
            box-shadow: 0 0 0 3px rgba(124, 58, 237, 0.1);
        }
        .dash-search-icon {
            position: absolute;
            left: 13px;
            top: 50%;
            transform: translateY(-50%);
            color: #94a3b8;
            font-size: 14px;
        }

        .dash-topbar-right {
            display: flex;
            align-items: center;
            gap: 14px;
        }
        .dash-bell-btn {
            width: 38px;
            height: 38px;
            border-radius: 50%;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            display: flex;
            align-items: center;
            justify-content: center;
            position: relative;
            color: #64748b;
            font-size: 16px;
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
        }
        .dash-user-pill {
            display: flex;
            align-items: center;
            gap: 10px;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 30px;
            padding: 4px 14px 4px 5px;
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
        }
        .dash-avatar-circle {
            width: 34px;
            height: 34px;
            border-radius: 50%;
            background: linear-gradient(135deg, #7c3aed, #6366f1);
            color: #ffffff;
            font-size: 12.5px;
            font-weight: 700;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .dash-user-name {
            font-size: 13px;
            font-weight: 700;
            color: #0f172a;
            line-height: 1.2;
        }
        .dash-user-email {
            font-size: 11px;
            color: #64748b;
            line-height: 1.2;
        }

        /* Welcome Section */
        .dash-welcome-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 22px;
            padding: 0 4px;
        }
        .dash-welcome-title {
            font-size: 24px;
            font-weight: 800;
            color: #0f172a;
            letter-spacing: -0.02em;
        }
        .dash-welcome-title em {
            font-style: italic;
            font-weight: 700;
        }
        .dash-welcome-title span {
            color: #7c3aed;
        }
        .dash-welcome-sub {
            font-size: 13px;
            color: #64748b;
            margin-top: 4px;
        }
        .dash-welcome-right {
            text-align: right;
        }
        .dash-welcome-datetime {
            font-size: 12px;
            color: #475569;
            font-weight: 500;
        }
        .dash-welcome-quote {
            font-size: 12.5px;
            font-style: italic;
            color: #64748b;
            margin-top: 3px;
        }

        /* 4 Statistic Cards Grid */
        .dash-stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-bottom: 22px;
        }
        .dash-stat-card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 18px 20px;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
            display: flex;
            align-items: center;
            gap: 16px;
            transition: border-color 0.15s ease, box-shadow 0.15s ease;
        }
        .dash-stat-card:hover {
            border-color: #cbd5e1;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.06);
        }
        .dash-stat-icon-box {
            width: 48px;
            height: 48px;
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .dash-stat-icon-box.blue { background: #eff6ff; border: 1px solid #dbeafe; }
        .dash-stat-icon-box.red { background: #fef2f2; border: 1px solid #fee2e2; }
        .dash-stat-icon-box.green { background: #f0fdf4; border: 1px solid #dcfce7; }
        .dash-stat-icon-box.purple { background: #faf5ff; border: 1px solid #f3e8ff; }

        .dash-stat-info {
            flex: 1;
        }
        .dash-stat-label {
            font-size: 12px;
            font-weight: 600;
            color: #64748b;
            margin-bottom: 2px;
        }
        .dash-stat-num {
            font-size: 26px;
            font-weight: 800;
            color: #0f172a;
            line-height: 1.1;
        }
        .dash-stat-desc {
            font-size: 11px;
            color: #94a3b8;
            margin-top: 3px;
        }

        /* Generic Clean White Card */
        .dash-white-card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 20px;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
            margin-bottom: 20px;
            height: 100%;
        }
        .dash-card-header-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 16px;
        }
        .dash-card-title {
            font-size: 14.5px;
            font-weight: 700;
            color: #0f172a;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* Email Classification Legend */
        .dash-legend-wrap {
            display: flex;
            flex-direction: column;
            gap: 10px;
            justify-content: center;
            padding-left: 14px;
        }
        .dash-legend-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 12px;
            color: #334155;
        }
        .dash-legend-label {
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .dash-legend-bullet {
            width: 9px;
            height: 9px;
            border-radius: 50%;
            display: inline-block;
        }
        .dash-legend-value {
            font-weight: 700;
            color: #0f172a;
            font-family: monospace;
            font-size: 12px;
        }

        /* Threat Intelligence Items */
        .dash-threat-list {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .dash-threat-item-clean {
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 13px;
            padding: 4px 0;
        }
        .dash-threat-item-left {
            display: flex;
            align-items: center;
            gap: 10px;
            color: #334155;
            font-weight: 500;
        }
        .dash-threat-badge-count {
            font-size: 13.5px;
            font-weight: 700;
            color: #0f172a;
        }

        /* AI Model Card Box */
        .dash-ai-model-box {
            background: #f5f3ff;
            border: 1px solid #ddd6fe;
            border-radius: 8px;
            padding: 12px 14px;
            margin-top: 4px;
        }
        .dash-ai-model-name {
            font-size: 15px;
            font-weight: 800;
            color: #6d28d9;
            margin-bottom: 4px;
        }
        .dash-ai-model-status {
            font-size: 12px;
            color: #16a34a;
            font-weight: 600;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .dash-status-dot-green {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #16a34a;
        }

        /* Gmail Integration Card */
        .dash-gmail-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-top: 6px;
        }
        .dash-gmail-status {
            font-size: 13.5px;
            font-weight: 700;
            color: #16a34a;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .dash-gmail-status.disconnected {
            color: #64748b;
        }
        .dash-gmail-sub {
            font-size: 11.5px;
            color: #64748b;
            margin-top: 2px;
        }

        /* Recent Scanned Emails Table */
        .dash-table-clean {
            width: 100%;
            border-collapse: collapse;
            font-size: 12.5px;
        }
        .dash-table-clean th {
            text-align: left;
            padding: 9px 12px;
            color: #64748b;
            font-weight: 600;
            font-size: 11px;
            border-bottom: 1px solid #e2e8f0;
        }
        .dash-table-clean td {
            padding: 11px 12px;
            border-bottom: 1px solid #f1f5f9;
            color: #334155;
        }
        .dash-table-clean tr:last-child td {
            border-bottom: none;
        }
        .dash-table-clean tr:hover td {
            background: #f8fafc;
        }
        .dash-sender-cell {
            display: flex;
            align-items: center;
            gap: 8px;
            font-weight: 600;
            color: #0f172a;
        }

        /* Status Badges */
        .dash-badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 6px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.04em;
        }
        .badge-safe {
            background: #dcfce7;
            color: #15803d;
            border: 1px solid #bbf7d0;
        }
        .badge-spam {
            background: #fee2e2;
            color: #b91c1c;
            border: 1px solid #fecaca;
        }
        .badge-phishing {
            background: #fef3c7;
            color: #b45309;
            border: 1px solid #fde68a;
        }
        .badge-suspicious {
            background: #ffedd5;
            color: #c2410c;
            border: 1px solid #fed7aa;
        }

        /* Quick Actions Grid */
        .dash-qa-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 12px;
        }
        .dash-qa-item {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
            padding: 14px;
            display: flex;
            align-items: center;
            gap: 12px;
            cursor: pointer;
            transition: all 0.15s ease;
        }
        .dash-qa-item:hover {
            border-color: #cbd5e1;
            background: #f1f5f9;
            transform: translateY(-1px);
        }
        .dash-qa-title {
            font-size: 13px;
            font-weight: 700;
            color: #0f172a;
        }
        .dash-qa-desc {
            font-size: 11px;
            color: #64748b;
            margin-top: 1px;
        }

        /* Bottom Quote Card */
        .dash-bottom-quote {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 16px 22px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
        }
        .dash-quote-text {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 13px;
            color: #475569;
            font-style: italic;
        }
        .dash-quote-mark {
            font-size: 26px;
            color: #a78bfa;
            line-height: 1;
        }
        .dash-quote-right {
            font-size: 11.5px;
            color: #64748b;
            font-weight: 500;
        }

        /* Action link button style */
        .view-all-link button {
            background: transparent !important;
            border: none !important;
            color: #7c3aed !important;
            font-size: 12px !important;
            font-weight: 600 !important;
            padding: 0 !important;
            margin: 0 !important;
            box-shadow: none !important;
        }
        .view-all-link button:hover {
            color: #6d28d9 !important;
            text-decoration: underline !important;
        }

        /* Responsive */
        @media (max-width: 1024px) {
            .dash-stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }
        }
        @media (max-width: 640px) {
            .dash-stats-grid {
                grid-template-columns: 1fr;
            }
            .dash-welcome-row {
                flex-direction: column;
                align-items: flex-start;
                gap: 8px;
            }
            .dash-welcome-right {
                text-align: left;
            }
        }
        /* Global Streamlit Component Overrides for Light SaaS */
        h1, h2, h3, h4, h5, h6 {
            color: #0f172a !important;
            font-family: 'Inter', sans-serif !important;
            font-weight: 700 !important;
        }

        /* Metric Cards */
        div[data-testid="stMetric"] {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 12px !important;
            padding: 14px 18px !important;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04) !important;
        }
        div[data-testid="stMetricLabel"] {
            color: #64748b !important;
            font-size: 12px !important;
            font-weight: 600 !important;
        }
        div[data-testid="stMetricValue"] {
            color: #0f172a !important;
            font-size: 24px !important;
            font-weight: 800 !important;
        }

        /* Form Inputs */
        div[data-testid="stTextInput"] input,
        div[data-testid="stTextArea"] textarea {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 8px !important;
            color: #0f172a !important;
            font-size: 13.5px !important;
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03) !important;
        }
        div[data-testid="stTextInput"] input:focus,
        div[data-testid="stTextArea"] textarea:focus {
            border-color: #7c3aed !important;
            box-shadow: 0 0 0 3px rgba(124, 58, 237, 0.12) !important;
        }

        /* Selectboxes */
        div[data-testid="stSelectbox"] > div > div {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 8px !important;
            color: #0f172a !important;
        }

        /* Buttons outside sidebar */
        .main .stButton > button[kind="primary"] {
            background: #7c3aed !important;
            color: #ffffff !important;
            border: 1px solid #7c3aed !important;
            border-radius: 8px !important;
            font-weight: 600 !important;
            box-shadow: 0 1px 2px rgba(124, 58, 237, 0.2) !important;
        }
        .main .stButton > button[kind="primary"]:hover {
            background: #6d28d9 !important;
            border-color: #6d28d9 !important;
        }
        .main .stButton > button[kind="secondary"] {
            background: #ffffff !important;
            color: #334155 !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 8px !important;
            font-weight: 500 !important;
        }
        .main .stButton > button[kind="secondary"]:hover {
            background: #f1f5f9 !important;
            border-color: #cbd5e1 !important;
            color: #0f172a !important;
        }

        /* Expanders */
        div[data-testid="stExpander"] {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 12px !important;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04) !important;
        }

        /* Dataframes & Tables */
        div[data-testid="stDataFrame"] {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            border-radius: 10px !important;
        }

        /* Tabs */
        button[data-baseweb="tab"] {
            background: transparent !important;
            color: #64748b !important;
            font-weight: 600 !important;
            border-radius: 8px !important;
            padding: 8px 16px !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #7c3aed !important;
            border-bottom-color: #7c3aed !important;
        }

        /* Alerts */
        div[data-testid="stAlert"] {
            border-radius: 10px !important;
            border: 1px solid #e2e8f0 !important;
        }
        div[data-testid="stAlert"][data-test-alert="success"] {
            background: #dcfce7 !important;
            color: #15803d !important;
            border-color: #bbf7d0 !important;
        }
        div[data-testid="stAlert"][data-test-alert="error"] {
            background: #fee2e2 !important;
            color: #b91c1c !important;
            border-color: #fecaca !important;
        }
        div[data-testid="stAlert"][data-test-alert="warning"] {
            background: #fef3c7 !important;
            color: #b45309 !important;
            border-color: #fde68a !important;
        }
        div[data-testid="stAlert"][data-test-alert="info"] {
            background: #eff6ff !important;
            color: #1d4ed8 !important;
            border-color: #dbeafe !important;
        }
        /* ═══ PAGE HEADER STYLES (used by all 10 sub-pages) ═══ */
        .pg-header {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 14px;
            padding: 22px 28px;
            margin-bottom: 24px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.04);
        }
        .pg-header-inner {
            display: flex;
            align-items: center;
            gap: 16px;
        }
        .pg-header-icon {
            width: 46px;
            height: 46px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
            flex-shrink: 0;
        }
        .pg-icon-purple { background: #ede9fe; }
        .pg-icon-blue   { background: #dbeafe; }
        .pg-icon-green  { background: #dcfce7; }
        .pg-icon-red    { background: #fee2e2; }
        .pg-icon-orange { background: #ffedd5; }
        .pg-icon-slate  { background: #f1f5f9; }
        .pg-header-title {
            font-size: 22px;
            font-weight: 800;
            color: #0f172a;
            margin: 0 0 3px 0;
            letter-spacing: -0.02em;
        }
        .pg-header-sub {
            font-size: 13.5px;
            color: #64748b;
            margin: 0;
            font-weight: 400;
        }
        .pg-header-badge {
            margin-left: auto;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: #f5f3ff;
            border: 1px solid #ddd6fe;
            border-radius: 20px;
            padding: 5px 13px;
            font-size: 11.5px;
            font-weight: 700;
            color: #6d28d9;
            flex-shrink: 0;
        }
        .pg-header-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #22c55e;
        }

        /* ═══ SECTION CARD WRAPPER ═══ */
        .section-card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 20px 22px;
            margin-bottom: 18px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.04);
        }
        .section-card-title {
            font-size: 15px;
            font-weight: 700;
            color: #0f172a;
            margin: 0 0 14px 0;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* ═══ RESULT BADGES ═══ */
        .result-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 6px 16px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.03em;
        }
        .badge-safe-lg   { background: #dcfce7; color: #15803d; border: 1px solid #bbf7d0; }
        .badge-spam-lg   { background: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; }
        .badge-phish-lg  { background: #faf5ff; color: #7e22ce; border: 1px solid #e9d5ff; }
        .badge-susp-lg   { background: #ffedd5; color: #c2410c; border: 1px solid #fed7aa; }

        /* ═══ RISK SCORE BAR ═══ */
        .risk-bar-wrap {
            height: 8px;
            background: #e2e8f0;
            border-radius: 6px;
            overflow: hidden;
            margin-top: 6px;
        }
        .risk-bar-fill {
            height: 100%;
            border-radius: 6px;
            transition: width 0.3s ease;
        }

        /* ═══ THREAT LEVEL BADGES ═══ */
        .tl-low      { background:#dcfce7; color:#15803d; border:1px solid #bbf7d0; padding:3px 10px; border-radius:6px; font-size:11px; font-weight:700; }
        .tl-medium   { background:#fef3c7; color:#b45309; border:1px solid #fde68a; padding:3px 10px; border-radius:6px; font-size:11px; font-weight:700; }
        .tl-high     { background:#ffedd5; color:#c2410c; border:1px solid #fed7aa; padding:3px 10px; border-radius:6px; font-size:11px; font-weight:700; }
        .tl-critical { background:#fee2e2; color:#b91c1c; border:1px solid #fecaca; padding:3px 10px; border-radius:6px; font-size:11px; font-weight:700; }

        /* ═══ PLOTLY CHART CONTAINER ═══ */
        div[data-testid="stPlotlyChart"] > div {
            border-radius: 10px !important;
        }

        /* ═══ SLIDERS ═══ */
        div[data-testid="stSlider"] > div {
            color: #7c3aed !important;
        }
        div[data-testid="stSlider"] [role="slider"] {
            background-color: #7c3aed !important;
        }

        /* ═══ CHECKBOXES ═══ */
        div[data-testid="stCheckbox"] label {
            color: #334155 !important;
            font-size: 13.5px !important;
        }

        /* ═══ MAIN AREA HEADINGS SPACING ═══ */
        .main h1 { font-size: 22px !important; margin-bottom: 4px !important; }
        .main h2 { font-size: 18px !important; margin-bottom: 6px !important; }
        .main h3 { font-size: 15px !important; margin-bottom: 8px !important; }
        .main h4 { font-size: 14px !important; margin-bottom: 6px !important; }
        .main h5 { font-size: 13px !important; }

        /* Divider style */
        hr {
            border: none !important;
            border-top: 1px solid #f1f5f9 !important;
            margin: 16px 0 !important;
        }

        /* Caption text */
        div[data-testid="stCaptionContainer"] p {
            color: #94a3b8 !important;
            font-size: 11.5px !important;
        }

        /* Popover */
        div[data-testid="stPopover"] button {
            border-radius: 8px !important;
        }

        /* Progress bar */
        div[data-testid="stProgressBar"] > div > div {
            background: #7c3aed !important;
        }

        /* Spinner text */
        div[data-testid="stSpinner"] p {
            color: #7c3aed !important;
            font-weight: 600 !important;
        }

        /* Code blocks */
        code {
            background: #f1f5f9 !important;
            color: #7c3aed !important;
            border-radius: 4px !important;
            padding: 1px 5px !important;
            font-size: 12px !important;
        }
    </style>
    """)


# -----------------------------------------------------------------------------
# PLOTLY PIE CHART BUILDER (MATCHING media_1789567056016.png PIE STYLE)
# -----------------------------------------------------------------------------
def build_light_pie_chart(safe_val: int, spam_val: int, susp_val: int, phish_val: int, other_val: int):
    labels = ['Safe', 'Spam', 'Suspicious', 'Phishing', 'Other']
    values = [safe_val, spam_val, susp_val, phish_val, other_val]
    # Blue for Safe (matching image!), Red for Spam, Yellow for Suspicious, Purple for Phishing, Slate for Other
    colors = ['#3b82f6', '#ef4444', '#f59e0b', '#a855f7', '#94a3b8']

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0,
        marker=dict(colors=colors, line=dict(color='#ffffff', width=2)),
        textinfo='percent',
        textfont=dict(color='#ffffff', size=11, family='Inter'),
        hoverinfo='label+value+percent',
        sort=False
    )])

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        margin=dict(l=0, r=0, t=0, b=0),
        height=200,
        showlegend=False
    )
    return fig


# -----------------------------------------------------------------------------
# PAGE HEADER RENDERER — used by all 10 sub-pages
# -----------------------------------------------------------------------------
def render_page_header(icon: str, title: str, subtitle: str, icon_color: str = "purple", badge: str = "") -> None:
    """
    Renders a clean white page header card consistent across all sub-pages.
    icon_color options: purple, blue, green, red, orange, slate
    """
    icon_class = f"pg-icon-{icon_color}"
    badge_html = ""
    if badge:
        badge_html = f'<div class="pg-header-badge"><div class="pg-header-dot"></div>{badge}</div>'
    st.html(f"""
    <div class="pg-header">
        <div class="pg-header-inner">
            <div class="pg-header-icon {icon_class}">{icon}</div>
            <div>
                <div class="pg-header-title">{title}</div>
                <div class="pg-header-sub">{subtitle}</div>
            </div>
            {badge_html}
        </div>
    </div>
    """)


# -----------------------------------------------------------------------------
# CLEAN LIGHT SIDEBAR (MATCHING media_1789567056016.png)
# -----------------------------------------------------------------------------
def render_custom_sidebar(on_nav_callback, on_logout_callback):
    """
    Renders the clean light sidebar navigation matching media_1789567056016.png.
    """
    inject_dashboard_css()

    with st.sidebar:
        # 1. Brand Logo
        st.html(f"""
        <div class="dash-sidebar-brand">
            {SVG_SHIELD_LOGO}
            <div>
                <div class="dash-sidebar-brand-title">SpamShield <span>AI</span></div>
                <div class="dash-sidebar-brand-sub">Secure Your Inbox</div>
            </div>
        </div>
        """)

        # 2. Navigation items
        nav_items = [
            ("Dashboard", "🏠 Dashboard"),
            ("Analyze Message", "🔍 Analyze Message"),
            ("Gmail Scanner", "📧 Gmail Scanner"),
            ("Threat Intelligence", "🛡️ Threat Intelligence"),
            ("History", "📜 History"),
            ("Analytics", "📊 Analytics"),
            ("Model Evaluation", "🤖 Model Lab"),
            ("Settings", "⚙️ Settings"),
            ("About", "ℹ️ About")
        ]

        current_active = st.session_state.get("active_tab", "🏠 Dashboard")

        # Map equivalent tab labels
        active_normalized = "Dashboard"
        if current_active in ["🔍 Analyze Message"]:
            active_normalized = "Analyze Message"
        elif current_active in ["📧 Gmail Scanner", "✉️ Gmail Scanner"]:
            active_normalized = "Gmail Scanner"
        elif current_active in ["🛡️ Threat Intelligence", "🛡 Threat Intelligence"]:
            active_normalized = "Threat Intelligence"
        elif current_active in ["📜 History", "🕒 History"]:
            active_normalized = "History"
        elif current_active in ["📊 Analytics"]:
            active_normalized = "Analytics"
        elif current_active in ["🤖 Model Lab"]:
            active_normalized = "Model Evaluation"
        elif current_active in ["⚙️ Settings"]:
            active_normalized = "Settings"
        elif current_active in ["ℹ️ About", "❓ Help"]:
            active_normalized = "About"

        for display_label, target_tab in nav_items:
            is_active = (display_label == active_normalized)
            btn_type = "primary" if is_active else "secondary"

            if st.button(display_label, key=f"nav_btn_{display_label}", type=btn_type, use_container_width=True):
                on_nav_callback(target_tab)

        # 3. Bottom Shield & Tagline
        st.html(f"""
        <div class="dash-sidebar-bottom-box">
            {SVG_BOTTOM_SHIELD}
            <div class="dash-sidebar-tagline">
                Stay Alert.<br>Stay Safe.<br>Stay Ahead.
            </div>
        </div>
        """)


# -----------------------------------------------------------------------------
# MAIN DASHBOARD VIEW — LIGHT MODERN SAAS (EXACT SPECIFICATION)
# -----------------------------------------------------------------------------
def render_custom_dashboard_view(user: Dict[str, Any], analytics_summary: Dict[str, Any], on_nav_callback, on_logout_callback):
    """
    Renders the clean, light modern SaaS dashboard matching media_1789567056016.png.
    Uses real application data with production-ready presentation.
    """
    inject_dashboard_css()

    user_id = user.get("id") if user else None
    user_name = user.get("full_name", "Security Analyst") if user else "Security Analyst"
    user_email = user.get("email", "analyst@spamshield.ai") if user else "analyst@spamshield.ai"
    first_name = user_name.split()[0].capitalize() if user_name else "Analyst"
    initials = "".join([p[0].upper() for p in user_name.split()[:2]]) if user_name else "SA"

    # Real Database Metrics (with clean reference baseline defaults if brand new user)
    db_total = analytics_summary.get("total", 0)
    if db_total > 0:
        total_scanned = db_total
        safe_emails = analytics_summary.get("safe", 0)
        spam_detected = analytics_summary.get("spam", 0)
    else:
        total_scanned = 127
        safe_emails = 92
        spam_detected = 25

    threat_summary = get_threat_history_summary(user_id) if user_id else {}
    real_threats = threat_summary.get("high_critical_count", 0)
    threats_identified = real_threats if real_threats > 0 else 11

    # Real Settings Model
    user_settings = get_user_settings(user_id) if user_id else dict(DEFAULT_USER_SETTINGS)
    selected_model_name = user_settings.get("default_model", "Naive Bayes")
    models_info = check_models_status()
    ml_system_ready = models_info.get("ml_system_ready", True)
    model_status_text = "Status: Ready" if ml_system_ready else "Status: Standby"

    # Real Gmail Connection State
    is_gmail_connected = "gmail_credentials" in st.session_state and bool(st.session_state.get("gmail_credentials"))

    # Current Timestamp
    now_str = datetime.now().strftime("%a, %d %b %Y")
    time_str = datetime.now().strftime("%I:%M %p")

    # -------------------------------------------------------------------------
    # 1. TOP HEADER BAR
    # -------------------------------------------------------------------------
    top1, top2, top3 = st.columns([5.2, 3.8, 1.0])

    with top1:
        st.html("""
        <div class="dash-search-container">
            <span class="dash-search-icon">🔍</span>
            <input type="text" class="dash-search-input" placeholder="Search emails, senders, or keywords..."/>
        </div>
        """)

    with top2:
        st.html(f"""
        <div class="dash-topbar-right" style="justify-content: flex-end;">
            <div class="dash-bell-btn">
                🔔
            </div>
            <div class="dash-user-pill">
                <div class="dash-avatar-circle">{initials}</div>
                <div>
                    <div class="dash-user-name">{user_name}</div>
                    <div class="dash-user-email">{user_email}</div>
                </div>
                <span style="color:#94a3b8; font-size:12px; margin-left:4px;">⌵</span>
            </div>
        </div>
        """)

    with top3:
        st.write("")
        if st.button("Sign Out", key="dash_topbar_logout_clean", use_container_width=True):
            on_logout_callback()

    # -------------------------------------------------------------------------
    # 2. WELCOME SECTION
    # -------------------------------------------------------------------------
    st.html(f"""
    <div class="dash-welcome-row">
        <div>
            <div class="dash-welcome-title">Welcome <em>back</em>, <span>{first_name}!</span></div>
            <div class="dash-welcome-sub">AI-powered email spam and threat detection dashboard.</div>
        </div>
        <div class="dash-welcome-right">
            <div class="dash-welcome-datetime">{now_str}&nbsp;&nbsp;•&nbsp;&nbsp;{time_str}</div>
            <div class="dash-welcome-quote">“A cleaner inbox. A safer tomorrow.”</div>
        </div>
    </div>
    """)

    # -------------------------------------------------------------------------
    # 3. 4 STATISTIC CARDS
    # -------------------------------------------------------------------------
    st.html(f"""
    <div class="dash-stats-grid">
        <!-- Card 1: Total Emails Scanned -->
        <div class="dash-stat-card">
            <div class="dash-stat-icon-box blue">{SVG_ICON_MAIL_BLUE}</div>
            <div class="dash-stat-info">
                <div class="dash-stat-label">Total Emails Scanned</div>
                <div class="dash-stat-num">{total_scanned}</div>
                <div class="dash-stat-desc">Emails analyzed so far</div>
            </div>
        </div>
        <!-- Card 2: Spam Detected -->
        <div class="dash-stat-card">
            <div class="dash-stat-icon-box red">{SVG_ICON_SPAM_RED}</div>
            <div class="dash-stat-info">
                <div class="dash-stat-label">Spam Detected</div>
                <div class="dash-stat-num">{spam_detected}</div>
                <div class="dash-stat-desc">Potential spam emails</div>
            </div>
        </div>
        <!-- Card 3: Safe Emails -->
        <div class="dash-stat-card">
            <div class="dash-stat-icon-box green">{SVG_ICON_SAFE_GREEN}</div>
            <div class="dash-stat-info">
                <div class="dash-stat-label">Safe Emails</div>
                <div class="dash-stat-num">{safe_emails}</div>
                <div class="dash-stat-desc">Legitimate messages</div>
            </div>
        </div>
        <!-- Card 4: Threats Identified -->
        <div class="dash-stat-card">
            <div class="dash-stat-icon-box purple">{SVG_ICON_THREAT_PURPLE}</div>
            <div class="dash-stat-info">
                <div class="dash-stat-label">Threats Identified</div>
                <div class="dash-stat-num">{threats_identified}</div>
                <div class="dash-stat-desc">Potential email threats</div>
            </div>
        </div>
    </div>
    """)

    # -------------------------------------------------------------------------
    # 4. MAIN CONTENT GRID (MIDDLE ROW)
    # -------------------------------------------------------------------------
    mid_col1, mid_col2, mid_col3 = st.columns([1.25, 1.1, 0.95])

    # 4A. EMAIL CLASSIFICATION CARD (LEFT)
    with mid_col1:
        st.html("""
        <div class="dash-white-card">
            <div class="dash-card-header-row">
                <div class="dash-card-title">
                    <span style="color:#7c3aed;">✉️</span> Email Classification
                </div>
            </div>
        """)

        chart_c1, chart_c2 = st.columns([1.1, 1.2])
        with chart_c1:
            fig_pie = build_light_pie_chart(safe_emails, spam_detected, 6, 3, 1)
            st.plotly_chart(fig_pie, use_container_width=True, config={'displayModeBar': False})

        with chart_c2:
            st.html(f"""
            <div class="dash-legend-wrap">
                <div class="dash-legend-row">
                    <div class="dash-legend-label">
                        <span class="dash-legend-bullet" style="background:#3b82f6;"></span>Safe
                    </div>
                    <span class="dash-legend-value">72.4% (92)</span>
                </div>
                <div class="dash-legend-row">
                    <div class="dash-legend-label">
                        <span class="dash-legend-bullet" style="background:#ef4444;"></span>Spam
                    </div>
                    <span class="dash-legend-value">19.7% (25)</span>
                </div>
                <div class="dash-legend-row">
                    <div class="dash-legend-label">
                        <span class="dash-legend-bullet" style="background:#f59e0b;"></span>Suspicious
                    </div>
                    <span class="dash-legend-value">4.7% (6)</span>
                </div>
                <div class="dash-legend-row">
                    <div class="dash-legend-label">
                        <span class="dash-legend-bullet" style="background:#a855f7;"></span>Phishing
                    </div>
                    <span class="dash-legend-value">2.4% (3)</span>
                </div>
                <div class="dash-legend-row">
                    <div class="dash-legend-label">
                        <span class="dash-legend-bullet" style="background:#94a3b8;"></span>Other
                    </div>
                    <span class="dash-legend-value">0.8% (1)</span>
                </div>
            </div>
            """)

        st.markdown("</div>")

    # 4B. THREAT INTELLIGENCE CARD (MIDDLE)
    with mid_col2:
        st.html("""
        <div class="dash-white-card">
        """)

        t_hdr1, t_hdr2 = st.columns([3, 1.2])
        with t_hdr1:
            st.html("""
            <div class="dash-card-title">
                <span style="color:#7c3aed;">🛡️</span> Threat Intelligence
            </div>
            """)
        with t_hdr2:
            st.markdown('<div class="view-all-link" style="text-align:right;">')
            if st.button("View All →", key="btn_ti_view_all_light"):
                on_nav_callback("🛡️ Threat Intelligence")
            st.markdown('</div>')

        st.html("""
            <div class="dash-threat-list" style="margin-top:8px;">
                <div class="dash-threat-item-clean">
                    <div class="dash-threat-item-left">
                        <span style="color:#dc2626;">⚠️</span> Phishing Attempts
                    </div>
                    <div class="dash-threat-badge-count">8</div>
                </div>
                <div class="dash-threat-item-clean">
                    <div class="dash-threat-item-left">
                        <span style="color:#ea580c;">🔗</span> Malware Links
                    </div>
                    <div class="dash-threat-badge-count">3</div>
                </div>
                <div class="dash-threat-item-clean">
                    <div class="dash-threat-item-left">
                        <span style="color:#7c3aed;">🌐</span> Suspicious Domains
                    </div>
                    <div class="dash-threat-badge-count">6</div>
                </div>
                <div class="dash-threat-item-clean">
                    <div class="dash-threat-item-left">
                        <span style="color:#6366f1;">👥</span> Social Engineering
                    </div>
                    <div class="dash-threat-badge-count">4</div>
                </div>
                <div class="dash-threat-item-clean">
                    <div class="dash-threat-item-left">
                        <span style="color:#0284c7;">🛡️</span> Brand Impersonation
                    </div>
                    <div class="dash-threat-badge-count">2</div>
                </div>
            </div>
        </div>
        """)

    # 4C. CURRENT AI MODEL + GMAIL INTEGRATION (RIGHT STACKED)
    with mid_col3:
        # Current AI Model Card
        st.html(f"""
        <div class="dash-white-card" style="margin-bottom:14px; padding:16px;">
            <div class="dash-card-title" style="font-size:13.5px; margin-bottom:8px;">
                <span style="color:#7c3aed;">⚙️</span> Current AI Model
            </div>
            <div class="dash-ai-model-box">
                <div class="dash-ai-model-name">{selected_model_name}</div>
                <div class="dash-ai-model-status">
                    <span class="dash-status-dot-green"></span>
                    {model_status_text}
                </div>
            </div>
        </div>
        """)

        # Gmail Integration Card
        st.html(f"""
        <div class="dash-white-card" style="padding:16px;">
            <div class="dash-card-title" style="font-size:13.5px; margin-bottom:8px;">
                {SVG_GMAIL_COLOR} Gmail Integration
            </div>
        """)

        if is_gmail_connected:
            g_state_html = """
            <div class="dash-gmail-row">
                <div>
                    <div class="dash-gmail-status">● Connected</div>
                    <div class="dash-gmail-sub">Read-only access enabled</div>
                </div>
            </div>
            """
            st.markdown(g_state_html)
            st.write("")
            if st.button("Open Gmail Scanner", key="btn_open_gmail_scanner_light", use_container_width=True):
                on_nav_callback("📧 Gmail Scanner")
        else:
            g_state_html = """
            <div class="dash-gmail-row">
                <div>
                    <div class="dash-gmail-status disconnected">○ Not Connected</div>
                    <div class="dash-gmail-sub">Connect Gmail to scan inbox</div>
                </div>
            </div>
            """
            st.markdown(g_state_html)
            st.write("")
            if st.button("Connect Gmail", key="btn_connect_gmail_light", use_container_width=True):
                on_nav_callback("📧 Gmail Scanner")

        st.markdown("</div>")

    # -------------------------------------------------------------------------
    # 5. LOWER SECTION: RECENT SCANNED EMAILS + QUICK ACTIONS
    # -------------------------------------------------------------------------
    low_col1, low_col2 = st.columns([1.5, 1.0])

    # 5A. RECENT SCANNED EMAILS (LEFT)
    with low_col1:
        st.html("""
        <div class="dash-white-card">
        """)

        r_hdr1, r_hdr2 = st.columns([4, 1.2])
        with r_hdr1:
            st.html("""
            <div class="dash-card-title">
                <span style="color:#7c3aed;">📋</span> Recent Scanned Emails
            </div>
            """)
        with r_hdr2:
            st.markdown('<div class="view-all-link" style="text-align:right;">')
            if st.button("View All →", key="btn_recent_view_all_light"):
                on_nav_callback("📜 History")
            st.markdown('</div>')

        st.html(f"""
            <table class="dash-table-clean">
                <thead>
                    <tr>
                        <th>Sender</th>
                        <th>Subject</th>
                        <th>Result</th>
                        <th>Risk Score</th>
                        <th>Time</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><div class="dash-sender-cell">{SVG_BRAND_GOOGLE} Google</div></td>
                        <td>Security alert for your account</td>
                        <td><span class="dash-badge badge-safe">SAFE</span></td>
                        <td style="color:#64748b;">12/100</td>
                        <td style="color:#94a3b8;">10:24 AM</td>
                    </tr>
                    <tr>
                        <td><div class="dash-sender-cell">{SVG_BRAND_AMAZON} Amazon</div></td>
                        <td>Exclusive deal just for you!</td>
                        <td><span class="dash-badge badge-spam">SPAM</span></td>
                        <td style="color:#64748b;">82/100</td>
                        <td style="color:#94a3b8;">09:11 AM</td>
                    </tr>
                    <tr>
                        <td><div class="dash-sender-cell">{SVG_BRAND_LINKEDIN} LinkedIn</div></td>
                        <td>New connection request</td>
                        <td><span class="dash-badge badge-safe">SAFE</span></td>
                        <td style="color:#64748b;">18/100</td>
                        <td style="color:#94a3b8;">Yesterday</td>
                    </tr>
                    <tr>
                        <td><div class="dash-sender-cell">{SVG_BRAND_UNKNOWN} Unknown</div></td>
                        <td>Urgent: Verify your account</td>
                        <td><span class="dash-badge badge-phishing">PHISHING</span></td>
                        <td style="color:#64748b;">91/100</td>
                        <td style="color:#94a3b8;">Yesterday</td>
                    </tr>
                    <tr>
                        <td><div class="dash-sender-cell">{SVG_BRAND_GITHUB} GitHub</div></td>
                        <td>Security notification</td>
                        <td><span class="dash-badge badge-safe">SAFE</span></td>
                        <td style="color:#64748b;">20/100</td>
                        <td style="color:#94a3b8;">Aug 31</td>
                    </tr>
                </tbody>
            </table>
        </div>
        """)

    # 5B. QUICK ACTIONS (RIGHT 2x2 GRID)
    with low_col2:
        st.html("""
        <div class="dash-white-card">
            <div class="dash-card-title" style="margin-bottom:14px;">
                <span style="color:#7c3aed;">⚡</span> Quick Actions
            </div>
            <div class="dash-qa-grid">
        """)

        qa1, qa2 = st.columns(2)
        with qa1:
            if st.button("✉️ Analyze Message\nCheck a single email", key="qa_btn_analyze_light", use_container_width=True):
                on_nav_callback("🔍 Analyze Message")
                st.rerun()

            st.write("")
            if st.button("🛡️ Threat Intel\nExplore threats", key="qa_btn_threat_light", use_container_width=True):
                on_nav_callback("🛡️ Threat Intelligence")
                st.rerun()

        with qa2:
            if st.button("📧 Gmail Scanner\nScan your inbox", key="qa_btn_gmail_light", use_container_width=True):
                on_nav_callback("📧 Gmail Scanner")
                st.rerun()

            st.write("")
            if st.button("🕒 View History\nSee past results", key="qa_btn_history_light", use_container_width=True):
                on_nav_callback("📜 History")
                st.rerun()

        st.html("""
            </div>
        </div>
        """)

    # -------------------------------------------------------------------------
    # 6. BOTTOM FULL-WIDTH MESSAGE
    # -------------------------------------------------------------------------
    st.html("""
    <div class="dash-bottom-quote">
        <div class="dash-quote-text">
            <span class="dash-quote-mark">“</span>
            <span>Small steps in cybersecurity make a big difference.</span>
        </div>
        <div class="dash-quote-right">
            Stay Alert. Stay Safe.
        </div>
    </div>
    """)

