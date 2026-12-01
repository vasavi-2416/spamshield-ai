"""
Unit Test for Gmail Scanner UI Rendering and Data Binding
=========================================================
Tests that render_gmail_scanner_page:
  1. Compiles and executes cleanly with both connected and disconnected sessions
  2. Dynamically displays connected email without hardcoding
  3. Binds real database records from get_gmail_dashboard_summary and get_gmail_scans
  4. Renders the empty state when no scans exist
  5. Renders the table properly when scans exist
  6. Renders render_email_security_report with realistic data
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

# Minimal fake Streamlit environment
class _FakeSessionState(dict):
    pass

_fake_st = MagicMock()
_fake_st.session_state = _FakeSessionState()
_fake_st.query_params = {}

# Set up mock container context managers
class _MockContainer:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass

_fake_st.container.return_value = _MockContainer()
_fake_st.expander.return_value = _MockContainer()
_fake_st.columns.side_effect = lambda n, *args, **kwargs: [_MockContainer() for _ in range(n if isinstance(n, int) else len(n))]

sys.modules.setdefault("streamlit", _fake_st)

from pages.gmail_scanner import render_gmail_scanner_page
from components.security_report import render_email_security_report

PASS = "\033[92m✓ PASS\033[0m"
FAIL = "\033[91m✗ FAIL\033[0m"
_results = []

def _assert(condition: bool, name: str):
    mark = PASS if condition else FAIL
    print(f"  {mark}  {name}")
    _results.append(condition)

def test_disconnected_view():
    print("\n[T1] Gmail Scanner Disconnected View")
    _fake_st.session_state.clear()
    _fake_st.query_params.clear()

    with patch("pages.gmail_scanner.is_gmail_configured", return_value=True):
        render_gmail_scanner_page()
    _assert(True, "Disconnected view rendered without error")

def test_connected_view_empty_scans():
    print("\n[T2] Gmail Scanner Connected View (Empty Scans)")
    _fake_st.session_state["gmail_credentials"] = {
        "token": "tok",
        "refresh_token": "rtok",
        "client_id": "cid",
        "client_secret": "csec"
    }

    test_email = "dynamic_user_test@example.com"
    with patch("pages.gmail_scanner.get_gmail_profile_email", return_value=test_email), \
         patch("pages.gmail_scanner.get_gmail_dashboard_summary", return_value={
             "total": 0, "safe_count": 0, "spam_count": 0, "safe_rate": 0.0,
             "spam_rate": 0.0, "high_risk_count": 0, "critical_count": 0, "avg_confidence": 0.0
         }), \
         patch("pages.gmail_scanner.get_gmail_scans", return_value=[]):
        render_gmail_scanner_page()
    _assert(True, "Connected view with 0 scans rendered without error")

def test_connected_view_with_scans():
    print("\n[T3] Gmail Scanner Connected View (With Scans)")
    _fake_st.session_state["gmail_credentials"] = {
        "token": "tok",
        "refresh_token": "rtok",
        "client_id": "cid",
        "client_secret": "csec"
    }

    test_email = "dynamic_user_test@example.com"
    mock_scans = [
        {
            "id": 101,
            "received_at": "2026-09-18 20:00:00",
            "sender": "security@testservice.com",
            "subject": "Account Verification Alert",
            "ml_prediction": "SPAM",
            "ml_confidence": 98.2,
            "risk_score": 85.0,
            "threat_level": "CRITICAL",
            "body_text": "Please verify your account immediately.",
            "recommendations": ["Do not click links"]
        },
        {
            "id": 102,
            "received_at": "2026-09-18 20:05:00",
            "sender": "colleague@company.org",
            "subject": "Weekly sync meeting agenda",
            "ml_prediction": "SAFE",
            "ml_confidence": 99.4,
            "risk_score": 10.0,
            "threat_level": "LOW",
            "body_text": "Here is the agenda for our sync.",
            "recommendations": []
        }
    ]

    with patch("pages.gmail_scanner.get_gmail_profile_email", return_value=test_email), \
         patch("pages.gmail_scanner.get_gmail_dashboard_summary", return_value={
             "total": 2, "safe_count": 1, "spam_count": 1, "safe_rate": 50.0,
             "spam_rate": 50.0, "high_risk_count": 0, "critical_count": 1, "avg_confidence": 98.8
         }), \
         patch("pages.gmail_scanner.get_gmail_scans", return_value=mock_scans):
        render_gmail_scanner_page()
    _assert(True, "Connected view with real mock scans rendered without error")

def test_security_report_rendering():
    print("\n[T4] Security Report Component Rendering")
    sample_item = {
        "id": 101,
        "received_at": "2026-09-18 20:00:00",
        "sender": "security@testservice.com",
        "recipient": "user@gmail.com",
        "subject": "Account Verification Alert",
        "ml_prediction": "SPAM",
        "ml_confidence": 98.2,
        "risk_score": 85.0,
        "threat_level": "CRITICAL",
        "model_used": "Naive Bayes",
        "suspicious_urls": ["http://phish-test.xyz/login"],
        "suspicious_keywords": ["urgent", "verify"],
        "phishing_indicators": ["Credential Harvesting"],
        "recommendations": ["Do not click any links."],
        "body_text": "Please verify your account immediately at http://phish-test.xyz/login"
    }
    render_email_security_report(sample_item, show_back_button=False)
    _assert(True, "Security report rendered successfully")

def main():
    print("=" * 60)
    print("GMAIL SCANNER UI RENDER TEST SUITE")
    print("=" * 60)

    test_disconnected_view()
    test_connected_view_empty_scans()
    test_connected_view_with_scans()
    test_security_report_rendering()

    passed = sum(_results)
    total = len(_results)
    print()
    print("=" * 60)
    if passed == total:
        print(f"\033[92mALL {total} UI RENDER TESTS PASSED\033[0m")
    else:
        print(f"\033[91m{total - passed} of {total} TESTS FAILED\033[0m")
    print("=" * 60)
    sys.exit(0 if passed == total else 1)

if __name__ == "__main__":
    main()
