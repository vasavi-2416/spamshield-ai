# SpamShield AI — AI-Powered Email Spam Detection

SpamShield AI is a machine learning-based email security application designed to identify spam, suspicious messages, phishing patterns and potentially malicious URLs.

The application combines TF-IDF feature extraction, Multinomial Naive Bayes, Logistic Regression and a rule-based threat intelligence engine. It also provides Gmail read-only integration, email analysis, prediction history and interactive analytics.

## Key Features

### 1. Machine Learning-Based Spam Detection
- TF-IDF text feature extraction.
- Multinomial Naive Bayes classifier.
- Logistic Regression classifier.
- SAFE and SPAM prediction labels.
- Confidence scores and class probabilities.

### 2. Threat Intelligence Analysis
The application uses nine heuristic security checks:

1. Suspicious keywords
2. Urgency indicators
3. Phishing patterns
4. Suspicious URLs
5. Shortened links
6. Suspicious domains
7. Sender analysis
8. Social engineering tactics
9. Brand impersonation

It generates a risk score, threat classification and contextual security recommendations.

### 3. Gmail Integration
- Google OAuth 2.0 authentication.
- Gmail read-only API scope.
- Inbox scanning and email classification.
- Email triage and risk identification.

**Privacy:** Gmail access uses the `gmail.readonly` scope. OAuth credentials and tokens should be configured locally and must not be committed to the repository.

### 4. Prediction History
- SQLite-based local prediction history.
- Search and filtering of previous analyses.
- Date and source-based filters.
- Individual prediction record inspection.

### 5. Analytics Dashboard
Interactive visualizations using Plotly:
- Email classification distribution.
- Threat category analysis.
- Daily scanning trends.
- Confidence score distribution.
- Model usage comparison.

### 6. Model Evaluation
## Model Evaluation and Performance

SpamShield AI evaluates two machine learning classifiers using TF-IDF feature extraction and a stratified train-test split.

**Dataset Details**
- Total samples: 5,572
- Unique samples: 5,158
- Training samples: 4,126
- Testing samples: 1,032

### Performance Comparison

| Evaluation Metric | Multinomial Naive Bayes | Logistic Regression |
|---|---:|---:|
| Accuracy | 96.41% | 95.74% |
| Precision | 100.00% | 98.84% |
| Recall | 71.09% | 66.41% |
| F1-score | 83.11% | 79.44% |

### Best Model

Multinomial Naive Bayes achieved the higher F1-score of 83.11%, compared with 79.44% for Logistic Regression. It was selected as the best-performing model based on this evaluation.

The project also includes confusion matrix analysis and model comparison.

### 7. User Settings
- Default classifier selection.
- Confidence alert threshold.
- Threat intelligence settings.
- Data retention and history controls.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn |
| Feature Extraction | TF-IDF |
| Models | Naive Bayes, Logistic Regression |
| Data Processing | Pandas, NumPy |
| Frontend | Streamlit |
| Data Visualization | Plotly |
| Database | SQLite |
| Gmail Integration | Gmail API, Google OAuth 2.0 |
| Model Serialization | Joblib |

## Project Structure

```text
spamshield-ai/
│
├── .streamlit/
├── app.py
├── components/
├── database/
├── gmail/
├── ml/
├── models/
│   ├── logistic_regression_model.pkl
│   ├── model_metrics.json
│   ├── naive_bayes_model.pkl
│   └── tfidf_vectorizer.pkl
├── pages/
├── services/
├── src/
├── threat/
│
├── test_gmail_scanner_ui.py
├── test_oauth_state_regression.py
├── test_pipeline.py
├── requirements.txt
├── GOOGLE_OAUTH_SETUP.md
├── .gitignore
└── README.md
```

*Private credentials, OAuth tokens, local databases and personal email data are excluded from the public repository.*


*Note: This structure describes the main application modules. Local databases, private credentials, OAuth tokens and personal email data are excluded from the public repository.*

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/vasavi-2416/spamshield-ai.git
cd spamshield-ai
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Gmail Integration (Optional)

To use Gmail scanning:

1. Create a Google Cloud project.
2. Enable the Gmail API.
3. Configure Google OAuth 2.0 credentials.
4. Add the required credentials to your local `.streamlit/secrets.toml`.
5. Follow `GOOGLE_OAUTH_SETUP.md` for configuration instructions.

Never upload `secrets.toml`, OAuth tokens or private credentials.

### 4. Run the Application

```bash
streamlit run app.py
```

Open the application in your browser:

```text
http://localhost:8501
```

## Research Contribution

A research manuscript based on SpamShield AI was submitted to the *Journal of Intelligent Systems and Applied Data Science (JISADS)* in October 2026.

The work focuses on:
- Email spam classification using TF-IDF.
- Comparison of Multinomial Naive Bayes and Logistic Regression.
- Evaluation using standard classification metrics.

**Manuscript status:** Submitted; editorial decision pending.

## Author

**Vasavi Kunchala**

- GitHub: https://github.com/vasavi-2416
- Project: https://github.com/vasavi-2416/spamshield-ai

---

*SpamShield AI — Combining machine learning and heuristic threat analysis for email security.*
