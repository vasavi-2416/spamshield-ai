import streamlit as st
from config.settings import DEFAULT_USER


def render_top_header():
    """
    Renders the compact global application header bar.
    Uses ONLY div/span tags — Streamlit sanitizes <button>, <svg>, <path>
    and renders them as raw text. All icons use Unicode/emoji.
    """
    user = st.session_state.get("user", DEFAULT_USER)
    user_name = user.get("full_name", "Vasavi Kunchala")
    avatar_initials = user.get("avatar", "VK")

    # Dynamically reflect authenticated Gmail account in profile
    creds_dict = st.session_state.get("gmail_credentials")
    if creds_dict:
        try:
            from gmail.oauth import credentials_from_dict
            from gmail.gmail_client import get_gmail_profile_email
            c_email = get_gmail_profile_email(credentials_from_dict(creds_dict))
            if c_email:
                name_part = c_email.split("@")[0].replace(".", " ").title()
                user_name = name_part if name_part else user_name
                avatar_initials = "".join([p[0].upper() for p in user_name.split()[:2]]) or "GA"
        except Exception:
            pass

    header_html = f"""
<div style="
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: #0B0F17;
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 12px;
    padding: 0 20px;
    height: 60px;
    margin-bottom: 24px;
    box-shadow: 0 4px 18px rgba(0, 0, 0, 0.35);
    box-sizing: border-box;
">
    <div style="display: flex; align-items: center; gap: 14px;">
        <div style="
            background: #070A12;
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 8px;
            padding: 6px 12px;
            display: flex;
            align-items: center;
            gap: 8px;
            min-width: 240px;
        ">
            <span style="font-size: 13px; color: #64748B;">&#128269;</span>
            <span style="font-size: 12.5px; color: #64748B;">Search emails, senders, or threats...</span>
            <span style="
                font-size: 10px;
                background: rgba(255,255,255,0.06);
                border: 1px solid rgba(255,255,255,0.10);
                padding: 2px 5px;
                border-radius: 4px;
                color: #94A3B8;
                margin-left: auto;
            ">&#8984;K</span>
        </div>
    </div>

    <div style="display: flex; align-items: center; gap: 12px;">
        <div style="
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: rgba(16, 185, 129, 0.09);
            border: 1px solid rgba(16, 185, 129, 0.22);
            padding: 5px 14px;
            border-radius: 20px;
        ">
            <span style="
                width: 7px;
                height: 7px;
                border-radius: 50%;
                background: #10B981;
                box-shadow: 0 0 8px #10B981;
                display: inline-block;
            "></span>
            <span style="font-size: 12px; color: #CBD5E1;">System Status <strong style="color: #34D399; font-weight: 700;">Optimal</strong></span>
        </div>

        <div style="
            position: relative;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 34px;
            height: 34px;
            background: rgba(255,255,255,0.03);
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 8px;
            cursor: default;
        ">
            <span style="font-size: 15px;">&#128276;</span>
            <span style="
                position: absolute;
                top: -4px;
                right: -4px;
                background: #EF4444;
                color: #FFF;
                font-size: 9px;
                font-weight: 700;
                width: 15px;
                height: 15px;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                line-height: 1;
            ">3</span>
        </div>

        <div style="
            display: flex;
            align-items: center;
            gap: 9px;
            background: rgba(255, 255, 255, 0.02);
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 24px;
            padding: 4px 14px 4px 5px;
        ">
            <div style="
                width: 28px;
                height: 28px;
                border-radius: 50%;
                background: linear-gradient(135deg, #7C3AED, #6366F1);
                color: #FFF;
                font-size: 11px;
                font-weight: 700;
                display: flex;
                align-items: center;
                justify-content: center;
                flex-shrink: 0;
            ">{avatar_initials}</div>
            <div style="display: flex; flex-direction: column; line-height: 1.2;">
                <span style="font-size: 12px; font-weight: 700; color: #F8FAFC;">{user_name}</span>
                <span style="font-size: 10px; color: #64748B;">Security Analyst</span>
            </div>
        </div>
    </div>
</div>
"""
    st.html(header_html)
