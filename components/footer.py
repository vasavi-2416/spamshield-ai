import streamlit as st
import textwrap

def render_footer():
    """
    Renders the unified, compact global SaaS application footer matching VLAN NEXUS:
    Subtle, centered or split branding, clean typography, zero vertical sprawl.
    """
    footer_html = textwrap.dedent("""
    <div style="
        margin-top: 48px;
        padding-top: 20px;
        padding-bottom: 24px;
        border-top: 1px solid rgba(148, 163, 184, 0.12);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        font-size: 12px;
        color: #64748B;
    ">
        <div style="display: flex; align-items: center; gap: 8px;">
            <span style="font-weight: 700; color: #94A3B8; letter-spacing: 0.04em;">SPAMSHIELD AI</span>
            <span>&mdash;</span>
            <span>Enterprise AI Email Security Platform</span>
        </div>
        <div style="display: flex; align-items: center; gap: 14px; font-size: 11.5px; color: #475569;">
            <span>Dual ML Classifiers</span>
            <span>&bull;</span>
            <span>9-Vector Threat Engine</span>
            <span>&bull;</span>
            <span>Read-Only Gmail API</span>
            <span>&bull;</span>
            <span style="color: #10B981; font-weight: 600;">● System Active</span>
        </div>
    </div>
    """).strip()
    st.html(footer_html)
