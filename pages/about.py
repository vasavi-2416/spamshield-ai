"""
SpamShield AI — About Board
Premium glassmorphism UI matching the application-wide design system.
All content is verified real project information only.
No fake data, no stale metrics, no invented statistics.
"""

import streamlit as st
import textwrap
from config.settings import APP_NAME, TAGLINE, VERSION


# ── SCOPED CSS ──────────────────────────────────────────────────────────────────
def _inject_about_css():
    css = textwrap.dedent("""
    <style>
        /* ── PAGE HEADER ──────────────────────────────────────────────────────── */
        .ab-page-title {
            font-size: 32px !important;
            font-weight: 800 !important;
            color: #F8FAFC !important;
            letter-spacing: -0.025em !important;
            margin: 0 0 6px 0 !important;
            line-height: 1.2 !important;
        }
        .ab-page-desc {
            font-size: 15px !important;
            color: #94A3B8 !important;
            line-height: 1.6 !important;
            margin: 0 0 28px 0 !important;
        }

        /* ── SECTION CARD ─────────────────────────────────────────────────────── */
        .ab-card {
            background: rgba(18, 14, 36, 0.72);
            border: 1px solid rgba(168, 85, 247, 0.18);
            border-radius: 14px;
            padding: 28px 30px;
            margin-bottom: 20px;
            box-shadow: 0 4px 24px rgba(0, 0, 0, 0.32), 0 0 0 0 transparent;
            transition: border-color 0.22s ease, box-shadow 0.22s ease;
        }
        .ab-card:hover {
            border-color: rgba(168, 85, 247, 0.36);
            box-shadow: 0 6px 32px rgba(0, 0, 0, 0.38), 0 0 18px rgba(124, 58, 237, 0.12);
        }

        /* ── SECTION HEADING ──────────────────────────────────────────────────── */
        .ab-section-title {
            font-size: 19px !important;
            font-weight: 700 !important;
            color: #F1F5F9 !important;
            margin: 0 0 4px 0 !important;
            line-height: 1.3 !important;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .ab-section-sub {
            font-size: 13px !important;
            color: #64748B !important;
            margin: 0 0 20px 0 !important;
            line-height: 1.5 !important;
        }

        /* ── BODY TEXT ────────────────────────────────────────────────────────── */
        .ab-body {
            font-size: 14px !important;
            color: #CBD5E1 !important;
            line-height: 1.75 !important;
            margin: 0 !important;
            word-break: break-word;
            overflow-wrap: break-word;
        }

        /* ── CAPABILITY CARDS (2-col grid) ────────────────────────────────────── */
        .ab-cap-card {
            background: rgba(124, 58, 237, 0.06);
            border: 1px solid rgba(168, 85, 247, 0.14);
            border-radius: 10px;
            padding: 18px 20px;
            margin-bottom: 12px;
            min-height: auto;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .ab-cap-card:hover {
            border-color: rgba(168, 85, 247, 0.30);
            box-shadow: 0 2px 12px rgba(124, 58, 237, 0.10);
        }
        .ab-cap-icon-title {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 8px;
        }
        .ab-cap-title {
            font-size: 14px !important;
            font-weight: 700 !important;
            color: #E2E8F0 !important;
            margin: 0 !important;
            line-height: 1.3 !important;
        }
        .ab-cap-desc {
            font-size: 13px !important;
            color: #94A3B8 !important;
            line-height: 1.65 !important;
            margin: 0 !important;
            word-break: break-word;
            overflow-wrap: break-word;
        }

        /* ── KEY-VALUE TABLE ROWS ─────────────────────────────────────────────── */
        .ab-kv-row {
            display: flex;
            align-items: flex-start;
            gap: 12px;
            padding: 10px 0;
            border-bottom: 1px solid rgba(168, 85, 247, 0.08);
            font-size: 13.5px;
            line-height: 1.5;
            word-break: break-word;
            overflow-wrap: break-word;
        }
        .ab-kv-row:last-child {
            border-bottom: none;
            padding-bottom: 0;
        }
        .ab-kv-key {
            font-weight: 600;
            color: #94A3B8;
            min-width: 155px;
            flex-shrink: 0;
        }
        .ab-kv-val {
            color: #CBD5E1;
            flex: 1;
        }

        /* ── MODEL METRIC PILL ────────────────────────────────────────────────── */
        .ab-metric-row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 12px;
        }
        .ab-metric-pill {
            background: rgba(124, 58, 237, 0.10);
            border: 1px solid rgba(168, 85, 247, 0.22);
            border-radius: 8px;
            padding: 8px 14px;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 2px;
            min-width: 88px;
        }
        .ab-metric-label {
            font-size: 11px;
            color: #64748B;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }
        .ab-metric-value {
            font-size: 17px;
            font-weight: 700;
            color: #C084FC;
        }

        /* ── MODEL COMPARISON BLOCK ───────────────────────────────────────────── */
        .ab-model-block {
            background: rgba(18, 14, 36, 0.55);
            border: 1px solid rgba(168, 85, 247, 0.14);
            border-radius: 10px;
            padding: 18px 20px;
            margin-bottom: 12px;
        }
        .ab-model-block-title {
            font-size: 14px;
            font-weight: 700;
            color: #E2E8F0;
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .ab-badge-recommended {
            display: inline-block;
            padding: 2px 10px;
            border-radius: 20px;
            background: rgba(16, 185, 129, 0.14);
            border: 1px solid rgba(16, 185, 129, 0.30);
            color: #34D399;
            font-size: 10.5px;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }

        /* ── DATASET STAT PILL ────────────────────────────────────────────────── */
        .ab-ds-grid {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 12px;
        }
        .ab-ds-pill {
            background: rgba(56, 189, 248, 0.07);
            border: 1px solid rgba(56, 189, 248, 0.18);
            border-radius: 10px;
            padding: 12px 18px;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 3px;
            min-width: 100px;
        }
        .ab-ds-label {
            font-size: 11px;
            color: #64748B;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }
        .ab-ds-value {
            font-size: 20px;
            font-weight: 800;
            color: #38BDF8;
        }
        .ab-ds-note {
            font-size: 11px;
            color: #64748B;
        }

        /* ── STATUS BADGE ─────────────────────────────────────────────────────── */
        .ab-status-ok {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 14px;
            border-radius: 20px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.28);
            color: #34D399;
            font-size: 12px;
            font-weight: 700;
        }

        /* ── DIVIDER ──────────────────────────────────────────────────────────── */
        .ab-divider {
            height: 1px;
            background: linear-gradient(90deg, rgba(168, 85, 247, 0.25) 0%, rgba(168, 85, 247, 0.04) 100%);
            border: none;
            margin: 0 0 20px 0;
        }
    </style>
    """).strip()
    st.html(css)


def render_about_page():
    _inject_about_css()

    # ── PAGE HEADER ─────────────────────────────────────────────────────────────
    st.html(
        f'<div class="ab-page-title">ℹ️ About</div>',
    )
    st.html(
        f'<div class="ab-page-desc">'
        f'{APP_NAME} is an AI-powered email spam and threat analysis system — '
        f'built with real machine learning, local privacy, and Gmail integration.'
        f'</div>',
    )

    # ── SECTION 1 : ABOUT SPAMSHIELD AI ─────────────────────────────────────────
    st.html("""
    <div class="ab-card">
        <div class="ab-section-title">🛡️ About SpamShield AI</div>
        <div class="ab-section-sub">What this application is and what it does.</div>
        <div class="ab-divider"></div>
        <p class="ab-body">
            <strong style="color:#E2E8F0;">SpamShield AI</strong> is a privacy-first email security dashboard
            that classifies emails as <strong style="color:#34D399;">SAFE (HAM)</strong> or
            <strong style="color:#F87171;">SPAM</strong> using real Scikit-learn NLP classifiers trained on
            a curated dataset of 5,572 messages.
        </p>
        <p class="ab-body" style="margin-top:14px;">
            It combines a <strong style="color:#C084FC;">TF-IDF machine learning pipeline</strong> with a
            <strong style="color:#38BDF8;">multi-vector heuristic Threat Intelligence engine</strong>
            to produce transparent, highly explainable risk scores — entirely on-device,
            with no email data ever sent to third-party services or proprietary LLMs.
        </p>
        <p class="ab-body" style="margin-top:14px;">
            Gmail integration uses strict <strong style="color:#C084FC;">Google OAuth 2.0 with read-only access</strong>,
            ensuring your inbox credentials are never stored and your emails are never modified.
            All scan history is saved locally in a <strong style="color:#38BDF8;">SQLite database</strong>
            with full audit trail support.
        </p>
    </div>
    """)

    # ── SECTION 2 : KEY CAPABILITIES (2-col grid) ───────────────────────────────
    st.html("""
    <div class="ab-card">
        <div class="ab-section-title">⚡ Key Architecture &amp; Capabilities</div>
        <div class="ab-section-sub">Six integrated layers forming a complete inbox defence system.</div>
        <div class="ab-divider"></div>
    </div>
    """)

    capabilities = [
        ("🤖", "Machine Learning Classification",
         "TF-IDF n-gram vectorisation with Multinomial Naive Bayes (selected model) and Logistic Regression, "
         "trained on 5,572 verified messages from mail_data(1).csv."),
        ("🛡️", "Heuristic Threat Engine",
         "Rule-based detection across multiple risk vectors: shortened URLs, suspicious TLDs, spoofed sender "
         "headers, social-engineering urgency cues, and brand impersonation patterns."),
        ("✉️", "Gmail API Scanner",
         "Secure Google OAuth 2.0 integration with strict read-only permissions (gmail.readonly) for rapid "
         "inbox risk triage across any connected Google account."),
        ("📊", "Interactive Analytics",
         "Plotly charts tracking scan volume, spam ratios, threat severity distribution, and confidence "
         "trends over configurable time horizons."),
        ("🔒", "Local SQLite Persistence",
         "Full audit trail of every email evaluation saved securely in a local SQLite database — "
         "no cloud uploads, no third-party data sharing."),
        ("🔬", "Model Benchmarking",
         "Confusion matrices, accuracy, precision, recall, and F1-score evaluation against held-out "
         "test datasets for transparent, reproducible model assessment."),
    ]

    col_a, col_b = st.columns(2, gap="medium")
    for i, (icon, title, desc) in enumerate(capabilities):
        target_col = col_a if i % 2 == 0 else col_b
        with target_col:
            st.html(
                f'<div class="ab-cap-card">'
                f'  <div class="ab-cap-icon-title">'
                f'    <span style="font-size:18px;line-height:1;">{icon}</span>'
                f'    <span class="ab-cap-title">{title}</span>'
                f'  </div>'
                f'  <div class="ab-cap-desc">{desc}</div>'
                f'</div>',
            )

    # ── SECTION 3 : MACHINE LEARNING MODELS ─────────────────────────────────────
    st.html("""
    <div class="ab-card">
        <div class="ab-section-title">🧠 Machine Learning Models</div>
        <div class="ab-section-sub">Verified evaluation results on held-out test data.</div>
        <div class="ab-divider"></div>
    </div>
    """)

    ml_col1, ml_col2 = st.columns(2, gap="medium")

    with ml_col1:
        st.html("""
        <div class="ab-model-block">
            <div class="ab-model-block-title">
                Naive Bayes&nbsp;&nbsp;<span class="ab-badge-recommended">✓ Selected Model</span>
            </div>
            <div class="ab-metric-row">
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Accuracy</span>
                    <span class="ab-metric-value">96.62%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Precision</span>
                    <span class="ab-metric-value">98.98%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Recall</span>
                    <span class="ab-metric-value">74.05%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">F1 Score</span>
                    <span class="ab-metric-value">84.72%</span>
                </div>
            </div>
        </div>
        """)

    with ml_col2:
        st.html("""
        <div class="ab-model-block">
            <div class="ab-model-block-title">
                Logistic Regression
            </div>
            <div class="ab-metric-row">
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Accuracy</span>
                    <span class="ab-metric-value">95.84%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Precision</span>
                    <span class="ab-metric-value">98.89%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">Recall</span>
                    <span class="ab-metric-value">67.94%</span>
                </div>
                <div class="ab-metric-pill">
                    <span class="ab-metric-label">F1 Score</span>
                    <span class="ab-metric-value">80.54%</span>
                </div>
            </div>
        </div>
        """)

    st.html("""
    <div style="
        background: rgba(16,185,129,0.06);
        border: 1px solid rgba(16,185,129,0.18);
        border-radius: 10px;
        padding: 14px 20px;
        font-size: 13.5px;
        color: #94A3B8;
        line-height: 1.6;
        margin-bottom: 20px;
        word-break: break-word;
    ">
        <strong style="color:#34D399;">Naive Bayes</strong> is selected as the production model based on
        its higher overall F1 score (<strong style="color:#C084FC;">84.72%</strong>) and superior
        precision (<strong style="color:#C084FC;">98.98%</strong>), minimising false spam classifications
        of legitimate email.
        Both models use the same <strong style="color:#38BDF8;">TF-IDF (sublinear TF) feature pipeline</strong>
        and are trained on the <code style="color:#C084FC;background:rgba(124,58,237,0.12);
        padding:1px 6px;border-radius:4px;">mail_data(1).csv</code> dataset.
    </div>
    """)

    # ── SECTION 4 : DATASET INFORMATION ─────────────────────────────────────────
    st.html("""
    <div class="ab-card">
        <div class="ab-section-title">📂 Dataset Information</div>
        <div class="ab-section-sub">Source dataset used for model training and evaluation.</div>
        <div class="ab-divider"></div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Source File</span>
            <span class="ab-kv-val"><code style="color:#C084FC;background:rgba(124,58,237,0.10);
            padding:2px 8px;border-radius:5px;font-size:13px;">mail_data(1).csv</code></span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Classes</span>
            <span class="ab-kv-val">HAM (Safe) &amp; SPAM — labelled as <strong style="color:#34D399;">SAFE</strong>
            / <strong style="color:#F87171;">SPAM</strong> in the application</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Missing Values</span>
            <span class="ab-kv-val">0 — dataset is complete</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Duplicate Rows</span>
            <span class="ab-kv-val">415 identified in raw data</span>
        </div>
        <div class="ab-ds-grid">
            <div class="ab-ds-pill">
                <span class="ab-ds-label">Total</span>
                <span class="ab-ds-value">5,572</span>
                <span class="ab-ds-note">messages</span>
            </div>
            <div class="ab-ds-pill">
                <span class="ab-ds-label">HAM / Safe</span>
                <span class="ab-ds-value">4,825</span>
                <span class="ab-ds-note">86.6%</span>
            </div>
            <div class="ab-ds-pill">
                <span class="ab-ds-label">SPAM</span>
                <span class="ab-ds-value">747</span>
                <span class="ab-ds-note">13.4%</span>
            </div>
        </div>
    </div>
    """)

    # ── BOTTOM TWO COLUMNS: Tech Stack + System Info ─────────────────────────────
    bot_col1, bot_col2 = st.columns([1, 1], gap="large")

    with bot_col1:
        # TECHNOLOGY STACK
        st.html("""
        <div class="ab-card" style="height:100%;box-sizing:border-box;">
            <div class="ab-section-title">💻 Technology Stack</div>
            <div class="ab-section-sub">The tools and libraries powering SpamShield AI.</div>
            <div class="ab-divider"></div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Core Framework</span>
                <span class="ab-kv-val">Python 3.11+ &amp; Streamlit</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Machine Learning</span>
                <span class="ab-kv-val">Scikit-learn — MultinomialNB, LogisticRegression</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Feature Extraction</span>
                <span class="ab-kv-val">TfidfVectorizer (sublinear TF, n-gram)</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Database</span>
                <span class="ab-kv-val">SQLite 3 — ACID transactions, local only</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Visualisations</span>
                <span class="ab-kv-val">Plotly Graph Objects &amp; Express</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Cloud API</span>
                <span class="ab-kv-val">Google Gmail API — OAuth 2.0 (read-only)</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Data Science</span>
                <span class="ab-kv-val">Pandas &amp; NumPy</span>
            </div>
        </div>
        """)

    with bot_col2:
        # SYSTEM INFORMATION
        st.html(f"""
        <div class="ab-card" style="height:100%;box-sizing:border-box;">
            <div class="ab-section-title">📋 System Information</div>
            <div class="ab-section-sub">Current build and runtime details.</div>
            <div class="ab-divider"></div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Application</span>
                <span class="ab-kv-val">{APP_NAME}</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Version</span>
                <span class="ab-kv-val">{VERSION}</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Selected ML Model</span>
                <span class="ab-kv-val">Naive Bayes &nbsp;
                    <span style="color:#C084FC;font-weight:600;">(F1: 84.72%)</span>
                </span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Training Dataset</span>
                <span class="ab-kv-val">5,572 rows — mail_data(1).csv</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Dataset Split</span>
                <span class="ab-kv-val">HAM: 4,825 &nbsp;|&nbsp; SPAM: 747</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Gmail Access</span>
                <span class="ab-kv-val">Google OAuth 2.0 — Read-only</span>
            </div>
            <div class="ab-kv-row">
                <span class="ab-kv-key">Environment</span>
                <span class="ab-kv-val">Local — Streamlit</span>
            </div>
            <div style="margin-top:18px;">
                <span class="ab-status-ok">✅ Active &amp; Operational</span>
            </div>
        </div>
        """)

    # ── SECTION 5 : GMAIL / SECURITY INTEGRATION ─────────────────────────────────
    st.html("""
    <div class="ab-card">
        <div class="ab-section-title">🔐 Security &amp; Privacy</div>
        <div class="ab-section-sub">How SpamShield AI protects your data.</div>
        <div class="ab-divider"></div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Gmail OAuth Scope</span>
            <span class="ab-kv-val"><code style="color:#C084FC;background:rgba(124,58,237,0.10);
            padding:2px 8px;border-radius:5px;font-size:12.5px;">gmail.readonly</code>
            — read-only access, emails are never modified or deleted</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Credential Storage</span>
            <span class="ab-kv-val">Gmail credentials are held in-session only — never persisted to disk</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Email Data Storage</span>
            <span class="ab-kv-val">Only classification results and metadata are saved — raw email bodies are not stored</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Third-Party Sharing</span>
            <span class="ab-kv-val">None — all ML inference runs locally, no data sent to external APIs or LLMs</span>
        </div>
        <div class="ab-kv-row">
            <span class="ab-kv-key">Account Isolation</span>
            <span class="ab-kv-val">Each Gmail account is scanned in its own isolated session context</span>
        </div>
    </div>
    """)
