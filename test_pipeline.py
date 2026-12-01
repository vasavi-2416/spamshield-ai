import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DEFAULT_USER
from database.database import (
    init_db,
    save_prediction,
    get_user_history_summary,
    get_user_prediction_history,
    get_analytics_summary,
    get_user_settings,
    save_user_settings
)
from ml.predict import predict_message, get_loaded_models
from threat.threat_analyzer import analyze_threat
from ml.train import train_and_evaluate_models

def run_tests():
    print("=" * 60)
    print("RUNNING SPAMSHIELD AI PIPELINE TESTS")
    print("=" * 60)

    # 1. Database Test
    print("\n[1/5] Testing SQLite Database...")
    init_db()
    summary = get_user_history_summary(DEFAULT_USER["id"])
    print(f"✓ Database initialized. Total records for user {DEFAULT_USER['id']}: {summary['total']}")
    assert summary["total"] >= 0, "Summary total should be non-negative"

    # 2. ML Prediction Test
    print("\n[2/5] Testing ML Inference...")
    models_bundle = get_loaded_models()
    print(f"✓ Models loaded: Naive Bayes & Logistic Regression. Metrics best model: {models_bundle['metrics'].get('best_model_name')}")

    # Test safe message
    safe_text = "Hey Vasavi, let's meet tomorrow at 10 AM to discuss the quarterly project roadmap."
    pred_safe = predict_message(safe_text, model_choice="Naive Bayes")
    print(f"✓ Safe message prediction: {pred_safe['prediction']} (Confidence: {pred_safe['confidence_str']}, Model: {pred_safe['model_name']})")
    assert pred_safe["prediction"] == "SAFE", f"Expected SAFE, got {pred_safe['prediction']}"

    # Test spam message
    spam_text = "URGENT! You have won a 1000 cash prize guaranteed! Call 09061701461 to claim your reward immediately!"
    pred_spam = predict_message(spam_text, model_choice="Naive Bayes")
    print(f"✓ Spam message prediction: {pred_spam['prediction']} (Confidence: {pred_spam['confidence_str']}, Model: {pred_spam['model_name']})")
    assert pred_spam["prediction"] == "SPAM", f"Expected SPAM, got {pred_spam['prediction']}"

    # Test Logistic Regression
    pred_lr = predict_message(spam_text, model_choice="Logistic Regression")
    print(f"✓ Logistic Regression prediction: {pred_lr['prediction']} (Confidence: {pred_lr['confidence_str']}, Model: {pred_lr['model_name']})")

    # 3. Threat Intelligence Test
    print("\n[3/5] Testing Threat Intelligence Engine...")
    phish_email = """
    URGENT NOTICE: Your PayPal Account Has Been Suspended!
    Unauthorized activity detected. You must confirm your password and login credentials within 24 hours.
    Click http://bit.ly/paypal-urgent-update to verify your identity now.
    """
    threat_res = analyze_threat(phish_email, sender="support@paypal-notice.xyz", subject="Account Suspended")
    print(f"✓ Threat Risk Score: {threat_res['risk_score']}/100")
    print(f"✓ Threat Level: {threat_res['threat_level']}")
    print(f"✓ Indicator Count: {threat_res['indicator_count']}")
    print(f"✓ Indicators: {threat_res['indicators']}")
    assert threat_res["risk_score"] >= 60.0, f"Expected HIGH or CRITICAL score, got {threat_res['risk_score']}"
    assert threat_res["threat_level"] in ("HIGH", "CRITICAL"), f"Expected HIGH/CRITICAL, got {threat_res['threat_level']}"

    # 4. Analytics Test
    print("\n[4/5] Testing Analytics & Aggregations...")
    analytics = get_analytics_summary(DEFAULT_USER["id"], date_range="All Time")
    print(f"✓ Analytics Total: {analytics['total']}, Spam Rate: {analytics['spam_rate']}%, Safe Rate: {analytics['safe_rate']}%, Avg Conf: {analytics['avg_confidence']}%")

    # 5. Settings Test
    print("\n[5/5] Testing User Settings Persistence...")
    settings = get_user_settings(DEFAULT_USER["id"])
    print(f"✓ Retrieved user settings: default_model={settings.get('default_model')}, threshold={settings.get('confidence_threshold')}")
    settings["confidence_threshold"] = 75
    save_user_settings(DEFAULT_USER["id"], settings)
    updated = get_user_settings(DEFAULT_USER["id"])
    assert updated["confidence_threshold"] == 75, "Settings save failed"
    print("✓ User settings updated and verified successfully.")

    print("\n" + "=" * 60)
    print("ALL TESTS PASSED SUCCESSFULLY!")
    print("=" * 60)

if __name__ == "__main__":
    run_tests()
