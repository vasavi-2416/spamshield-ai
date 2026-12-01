import streamlit as st
from config.settings import NAV_ITEMS, APP_NAME

def render_sidebar():
    """
    Renders the unified SpamShield AI sidebar.
    Uses ONLY div/span — no <button>, <svg>, or HTML comments
    which Streamlit sanitizes and renders as raw visible text.
    Navigation is powered by native st.button() widgets.
    """
    if "active_page" not in st.session_state:
        st.session_state.active_page = "Dashboard"

    with st.sidebar:
        # ── Brand Header ──────────────────────────────────────────────────────
        st.html("""
<div style="
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 4px 14px 4px;
">
    <div style="
        width: 36px;
        height: 36px;
        border-radius: 10px;
        background: linear-gradient(135deg, #7C3AED 0%, #6366F1 100%);
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 0 16px rgba(124, 58, 237, 0.45);
        flex-shrink: 0;
        font-size: 18px;
    ">&#128737;</div>
    <div style="display: flex; flex-direction: column; line-height: 1.2;">
        <span style="font-size: 15px; font-weight: 800; color: #F8FAFC; letter-spacing: -0.01em;">
            SPAMSHIELD <span style="color: #818CF8;">AI</span>
        </span>
        <span style="font-size: 9.5px; font-weight: 700; color: #64748B; letter-spacing: 0.08em; margin-top: 2px;">
            AI EMAIL SECURITY
        </span>
    </div>
</div>
<div style="height: 1px; background: rgba(255,255,255,0.06); margin: 0 0 14px 0;"></div>
""")

        # ── Navigation ────────────────────────────────────────────────────────
        current_page = st.session_state.active_page
        active_nav_id = "Analyze Message" if current_page == "Analysis Result" else current_page

        for item in NAV_ITEMS:
            item_id = item["id"]
            is_active = (active_nav_id == item_id)
            btn_type = "primary" if is_active else "secondary"
            btn_label = f"{item['icon']}   {item['label']}"

            if st.button(
                btn_label,
                key=f"nav_btn_{item_id}",
                type=btn_type,
                use_container_width=True
            ):
                if st.session_state.active_page != item_id:
                    st.session_state.active_page = item_id
                    st.rerun()

        # ── Bottom Security Card ──────────────────────────────────────────────
        st.html("""
<div style="
    background: #0B0F19;
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 12px;
    padding: 14px;
    text-align: center;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.35);
    margin-top: 16px;
">
    <div style="
        width: 36px;
        height: 36px;
        border-radius: 9px;
        background: rgba(99, 102, 241, 0.15);
        border: 1px solid rgba(99, 102, 241, 0.3);
        display: flex;
        align-items: center;
        justify-content: center;
        margin: 0 auto 8px auto;
        font-size: 18px;
    ">&#128274;</div>
    <div style="font-size: 11.5px; font-weight: 700; color: #F8FAFC; margin-bottom: 3px;">
        Secure. Guard. Defend.
    </div>
    <div style="font-size: 10px; color: #64748B; margin-bottom: 8px; line-height: 1.4;">
        Enterprise Email Security<br>Real ML Inference &amp; Heuristics
    </div>
    <div style="
        display: inline-flex;
        align-items: center;
        gap: 5px;
        font-size: 10px;
        font-weight: 700;
        color: #818CF8;
        background: rgba(99, 102, 241, 0.12);
        border: 1px solid rgba(99, 102, 241, 0.28);
        padding: 3px 12px;
        border-radius: 20px;
    ">ACTIVE SHIELD v2.4 &#8594;</div>
</div>
""")
