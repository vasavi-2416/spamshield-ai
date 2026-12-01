"""
Comprehensive Test Suite for SpamShield AI Threat Intelligence
==============================================================
Verifies:
  1. TEST A — SAFE MESSAGE evaluation via heuristic engine:
     - Low risk score (< 30)
     - Threat level LOW
     - No false positive indicators
     - Routine security recommendations
  2. TEST B — SUSPICIOUS MESSAGE evaluation via heuristic engine:
     - High/Critical risk score (>= 60)
     - Threat level HIGH or CRITICAL
     - Phishing patterns, urgency, and URL shortener indicators triggered
     - Specific actionable mitigation recommendations
  3. TEST C — URL extraction and classification (shorteners, IPs, TLDs)
  4. TEST D — UI Rendering of Threat Intelligence page without exceptions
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

_fake_st.button.return_value = False
_fake_st.text_input.side_effect = lambda lbl, value="", *args, **kwargs: value
_fake_st.text_area.side_effect = lambda lbl, value="", *args, **kwargs: value
_fake_st.selectbox.side_effect = lambda lbl, options, *args, **kwargs: options[0] if options else ""

class _MockContainer:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass

_fake_st.container.return_value = _MockContainer()
_fake_st.expander.return_value = _MockContainer()
_fake_st.columns.side_effect = lambda n, *args, **kwargs: [_MockContainer() for _ in range(n if isinstance(n, int) else len(n))]

sys.modules.setdefault("streamlit", _fake_st)

from threat.threat_analyzer import analyze_threat, extract_urls, check_brand_impersonation
from pages.threat_intelligence import render_threat_intelligence_page

PASS = "\033[92m✓ PASS\033[0m"
FAIL = "\033[91m✗ FAIL\033[0m"
_results = []

def _assert(condition: bool, name: str, detail: str = ""):
    mark = PASS if condition else FAIL
    msg = f"  {mark}  {name}"
    if not condition and detail:
        msg += f"\n         Detail: {detail}"
    print(msg)
    _results.append(condition)
    return condition


def test_safe_message():
    print("\n[TEST A] Normal Safe Email Evaluation")
    safe_body = "Hi team, please find attached the agenda for our project review meeting this Thursday at 10 AM. Let me know if you have any questions."
    safe_sender = "sarah.chen@innovatech.io"
    safe_subject = "Team Sync Agenda"

    res = analyze_threat(safe_body, sender=safe_sender, subject=safe_subject)

    _assert(res["risk_score"] < 30.0, f"Safe message risk score is low (got {res['risk_score']})")
    _assert(res["threat_level"] == "LOW", f"Safe message threat level is LOW (got {res['threat_level']})")
    _assert(len(res["indicators"]) == 0, f"No threat indicators for safe message (got {len(res['indicators'])})")
    _assert(len(res["recommendations"]) > 0, "Recommendations provided for safe message")


def test_suspicious_message():
    print("\n[TEST B] Suspicious / Phishing Email Evaluation")
    susp_body = "URGENT: Your PayPal account has been restricted! Verify your password and identity within 24 hours at http://bit.ly/paypal-verify or account will be permanently closed."
    susp_sender = "security-notice@paypal-alerts.xyz"
    susp_subject = "Urgent: PayPal Account Security Notice"

    res = analyze_threat(susp_body, sender=susp_sender, subject=susp_subject)

    _assert(res["risk_score"] >= 60.0, f"Suspicious message risk score is high (got {res['risk_score']})")
    _assert(res["threat_level"] in ("HIGH", "CRITICAL"), f"Threat level is HIGH or CRITICAL (got {res['threat_level']})")
    _assert(len(res["indicators"]) >= 3, f"Multiple threat indicators detected (got {len(res['indicators'])})")

    # Check specific indicators
    ind_str = " ".join(res["indicators"]).lower()
    _assert("urgency" in ind_str, "Urgency detected in indicators")
    _assert("phishing" in ind_str or "credential" in ind_str, "Phishing/credential pattern detected")
    _assert("shortened" in ind_str or "bit.ly" in ind_str, "Shortened link detected")
    _assert(len(res["recommendations"]) >= 2, f"Actionable recommendations provided (got {len(res['recommendations'])})")


def test_url_extraction():
    print("\n[TEST C] URL Extraction & Detection")
    text_with_urls = "Click http://bit.ly/test and check http://192.168.1.1/admin and http://malicious.xyz/update"
    urls = extract_urls(text_with_urls)

    domains = [u["domain"] for u in urls]
    _assert("bit.ly" in domains, "bit.ly extracted")
    _assert("192.168.1.1" in domains, "IP hostname extracted")
    _assert("malicious.xyz" in domains, "high-risk TLD domain extracted")

    shortened = [u for u in urls if u["is_shortened"]]
    ips = [u for u in urls if u["is_ip"]]
    tlds = [u for u in urls if u["is_suspicious_tld"]]

    _assert(len(shortened) == 1, "Correctly flagged shortened URL")
    _assert(len(ips) == 1, "Correctly flagged IP URL")
    _assert(len(tlds) == 1, "Correctly flagged suspicious TLD URL")


def test_ui_page_rendering():
    print("\n[TEST D] Threat Intelligence UI Page Rendering")
    _fake_st.session_state.clear()
    _fake_st.query_params.clear()

    # 1. Default load
    render_threat_intelligence_page()
    _assert(True, "Default Threat Intelligence view renders without error")

    # 2. Render with Safe Active Report
    safe_res = analyze_threat("Hello, are we having lunch?", sender="friend@example.com", subject="Lunch")
    _fake_st.session_state["current_threat_report"] = {
        "sender": "friend@example.com",
        "subject": "Lunch",
        "body": "Hello, are we having lunch?",
        "result": safe_res
    }
    render_threat_intelligence_page()
    _assert(True, "Safe report view renders without error")

    # 3. Render with Suspicious Active Report
    phish_res = analyze_threat("URGENT: Verify password at http://bit.ly/phish", sender="fake@paypal-alert.xyz", subject="Notice")
    _fake_st.session_state["current_threat_report"] = {
        "sender": "fake@paypal-alert.xyz",
        "subject": "Notice",
        "body": "URGENT: Verify password at http://bit.ly/phish",
        "result": phish_res
    }
    render_threat_intelligence_page()
    _assert(True, "Suspicious report view renders without error")


def main():
    print("=" * 65)
    print("SPAMSHIELD AI — THREAT INTELLIGENCE TEST SUITE")
    print("=" * 65)

    test_safe_message()
    test_suspicious_message()
    test_url_extraction()
    test_ui_page_rendering()

    passed = sum(_results)
    total = len(_results)
    print()
    print("=" * 65)
    if passed == total:
        print(f"\033[92mALL {total} TESTS PASSED SUCCESSFULLY!\033[0m")
    else:
        failed = total - passed
        print(f"\033[91m{failed} of {total} TESTS FAILED\033[0m")
    print("=" * 65)
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
