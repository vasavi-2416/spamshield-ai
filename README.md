# SpamShield AI — Secure Your Inbox 🛡️

**SpamShield AI** is an enterprise-grade AI email security application designed to protect personal and organizational inboxes against spam, fraudulent phishing solicitations, malicious URLs, domain spoofing, and social engineering attacks.

Built with a clean, modern SaaS visual design, SpamShield AI provides real statistical machine learning and deterministic 9-vector heuristic threat intelligence.

---

## 🚀 Key Features

1. **AI Spam Detection Engine**:
   - TF-IDF feature extraction.
   - Dual trained scikit-learn classifiers: **Multinomial Naive Bayes** and **Logistic Regression**.
   - Generates prediction labels (`SAFE` or `SPAM`), real confidence scores (50–100%), and granular class probabilities.

2. **Heuristic Threat Intelligence**:
   - 9 security check vectors:
     1. Suspicious Keywords (Urgency, Financial, Credentials, Security)
     2. Urgency Indicators (Pressure tactics, time limits)
     3. Phishing Patterns (Credential harvesting, OTP interception, deactivation threats)
     4. Suspicious URLs (IP hostnames, high-risk TLDs like `.xyz`, `.tk`)
     5. Shortened Links (`bit.ly`, `tinyurl.com`, `t.co`, etc.)
     6. Suspicious Domains (Typosquatting & unverified hosts)
     7. Sender Analysis (Display name spoofing & free webmail abuse)
     8. Social Engineering Tactics (Authority pretexting, greed/opportunity)
     9. Brand Impersonation (PayPal, Amazon, Apple, Microsoft, Netflix, Google, Chase, etc.)
   - Deterministic 0–100 Risk Score.
   - Categorical Threat Levels: `LOW` (0–29), `MEDIUM` (30–59), `HIGH` (60–79), `CRITICAL` (80–100).
   - Contextual security recommendations.

3. **Gmail Integration (Read-Only)**:
   - Google OAuth 2.0 with strict read-only scope (`https://www.googleapis.com/auth/gmail.readonly`).
   - Zero credential or password storage in code.
   - One-click inbox scanning with custom search filters (excluding spam/promotions/social or custom limits).
   - Real-time email triage table with status badges.

4. **Persistent Prediction History**:
   - Local SQLite database (`data/spamshield.db`).
   - Full-text search by sender, subject, or message content.
   - Multi-parameter filters: Result type (`All`, `Safe`, `Spam`, `Suspicious`, `Phishing`), date range (`All Time`, `Last 7 Days`, `Last 30 Days`), and source (`Manual Analysis`, `Gmail Scanner`).
   - Pagination and individual record inspection.

5. **Analytics & Insights**:
   - Interactive Plotly charts:
     - Email Classification Donut Chart
     - Threat Categories Bar Chart
     - Daily Scan & Spam Timeline Trend
     - Confidence Score Distribution Histogram
     - Model Usage Split
   - Automated factual insights derived strictly from recorded data.

6. **Model Evaluation & Comparison**:
   - Real metrics evaluated on 20% stratified test split (1,034 samples):
     - Accuracy
     - Precision
     - Recall
     - F1 Score
   - Full 2x2 Confusion Matrices for both Naive Bayes and Logistic Regression.
   - Recommended model determination with objective justification.
   - On-demand retraining pipeline.

7. **User Preferences & Security**:
   - Default classifier selection.
   - Configurable confidence alert threshold (50–95%).
   - Threat intelligence toggle.
   - Data retention controls and history purge.
   - Clear privacy and security guarantees.

---

## 📁 Architecture & Modular Directory Structure

```
spamshield_ai/
│
├── app.py                         # Master application entrypoint (router, CSS, session init)
│
├── pages/                         # Core page views
│   ├── dashboard.py               # Welcome banner, KPI cards, donut chart, threats, recent scans
│   ├── analyze_message.py         # Email analysis form & AI Analysis Result card
│   ├── gmail_scanner.py           # Read-only Gmail connection, scan controls, and results
│   ├── threat_intelligence.py     # 9-vector heuristic threat inspection & recommendations
│   ├── history.py                 # SQLite prediction history with search, filters & pagination
│   ├── analytics.py               # Plotly charts, trends, distributions & factual insights
│   ├── model_evaluation.py        # Naive Bayes vs Logistic Regression comparison & confusion matrices
│   ├── settings.py                # Scanning preferences, display, history, Gmail, privacy
│   └── about.py                   # System overview, capabilities, and version metadata
│
├── ml/                            # Machine learning pipeline
│   ├── preprocessing.py           # Text cleaning, normalization, duplicate handling
│   ├── train.py                   # TF-IDF vectorizer + MultinomialNB + LogisticRegression training
│   ├── predict.py                 # Feature extraction, inference, confidence & probabilities
│   └── evaluate.py                # Real scikit-learn metrics & confusion matrix computation
│
├── threat/                        # Threat Intelligence engine
│   └── threat_analyzer.py         # 0-100 risk scoring, threat levels, 9 heuristic checks
│
├── gmail/                         # Gmail API & OAuth integration
│   ├── oauth.py                   # Google OAuth 2.0 flow (gmail.readonly scope)
│   ├── gmail_client.py            # Gmail API client builder & profile fetching
│   └── scanner.py                 # Inbox retrieval, message parsing, and batch AI triage
│
├── database/                      # Persistent SQLite storage
│   └── database.py                # SQLite connection, schemas, migrations & CRUD queries
│
├── components/                    # Reusable UI component layer
│   ├── header.py                  # Global top header (search bar, notifications, user avatar VK)
│   ├── sidebar.py                 # Standardized sidebar (logo, nav items with active purple state)
│   ├── cards.py                   # Reusable stat cards, threat level badges, status tags
│   ├── charts.py                  # Plotly donut, trend lines, threat bars, confusion heatmaps
│   └── tables.py                  # Styled email tables with status badges & responsive layout
│
├── data/                          # Dataset & SQLite DB
│   ├── spam.csv                   # SMS/email spam dataset (5,572 records)
│   └── spamshield.db              # SQLite database (history, users, settings)
│
├── models/                        # Serialized ML artifacts
│   ├── tfidf_vectorizer.pkl
│   ├── naive_bayes_model.pkl
│   ├── logistic_regression_model.pkl
│   └── model_metrics.json
│
├── config/                        # Theme tokens, constants, defaults
│   └── settings.py
│
├── requirements.txt               # Dependencies
├── test_pipeline.py               # Automated pipeline verification test script
└── README.md                      # Documentation
```

---

## 🛠️ Running the Application

1. **Environment & Dependencies**:
   Ensure dependencies from `requirements.txt` are installed:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run Pipeline Tests**:
   Verify database, ML models, threat intelligence, and analytics:
   ```bash
   python test_pipeline.py
   ```

3. **Launch SpamShield AI**:
   ```bash
   streamlit run app.py
   ```
   Open your browser at `http://localhost:8501`. The application opens directly on the SpamShield AI dashboard.