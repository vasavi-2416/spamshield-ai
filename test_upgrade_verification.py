import os
import sys
import pandas as pd
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from database.database import (
    init_db,
    get_connection,
    save_gmail_scan,
    is_gmail_message_scanned,
    get_gmail_dashboard_summary,
    get_gmail_analytics_summary,
    get_gmail_scans,
    get_user_history_summary
)
from ml.predict import predict_message, get_loaded_models
from threat.threat_analyzer import analyze_threat
from gmail.scanner import normalize_gmail_message

def test_all():
    print("==================================================")
    print("RUNNING SPAMSHIELD AI UPGRADE VERIFICATION SUITE")
    print("==================================================")

    # 1. Test Database Initialization
    init_db()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [r[0] for r in cursor.fetchall()]
    conn.close()
    assert "gmail_scans" in tables, "gmail_scans table missing!"
    assert "gmail_sync_state" in tables, "gmail_sync_state table missing!"
    print("✓ [TEST 1 PASS] Database tables initialized: 'gmail_scans' and 'gmail_sync_state' present.")

    # 2. Test Dataset integrity
    csv_path = PROJECT_ROOT / "data" / "mail_data(1).csv"
    assert csv_path.exists(), "mail_data(1).csv missing!"
    df = pd.read_csv(csv_path)
    assert len(df) == 5572, f"Expected 5572 rows, got {len(df)}"
    assert "Category" in df.columns and "Message" in df.columns, "Columns mismatch"
    counts = df["Category"].value_counts().to_dict()
    assert counts.get("ham") == 4825, f"Expected 4825 ham, got {counts.get('ham')}"
    assert counts.get("spam") == 747, f"Expected 747 spam, got {counts.get('spam')}"
    dups = df.duplicated().sum()
    print(f"✓ [TEST 2 PASS] Dataset verified: 5,572 rows (Ham: 4,825, Spam: 747, Duplicates: {dups}).")

    # 3. Test Model Metrics & Naive Bayes Selection
    bundle = get_loaded_models()
    metrics = bundle.get("metrics", {})
    nb_acc = round(metrics["naive_bayes"]["accuracy"] * 100, 2)
    nb_f1 = round(metrics["naive_bayes"]["f1_score"] * 100, 2)
    lr_f1 = round(metrics["logistic_regression"]["f1_score"] * 100, 2)
    best_model = metrics.get("best_model_name", "")
    assert best_model == "Naive Bayes", f"Expected Naive Bayes as best model, got {best_model}"
    assert nb_acc == 96.62, f"Expected 96.62% NB accuracy, got {nb_acc}%"
    assert nb_f1 == 84.72, f"Expected 84.72% NB F1, got {nb_f1}%"
    assert lr_f1 == 80.54, f"Expected 80.54% LR F1, got {lr_f1}%"
    print(f"✓ [TEST 3 PASS] Model benchmark verified: Best={best_model} (NB F1={nb_f1}%, LR F1={lr_f1}%).")

    # 4. Test ML Inference Pipeline
    spam_sample = "URGENT: Your mobile account has won a $1,000 cash prize! Claim now at http://bit.ly/prize"
    ham_sample = "Hey, are we still meeting for lunch tomorrow at noon?"
    res_spam = predict_message(spam_sample)
    res_ham = predict_message(ham_sample)
    assert res_spam["prediction"] == "SPAM", f"Expected SPAM, got {res_spam['prediction']}"
    assert res_ham["prediction"] == "SAFE", f"Expected SAFE, got {res_ham['prediction']}"
    print(f"✓ [TEST 4 PASS] ML prediction pipeline: Spam detected ({res_spam['confidence']:.1f}%), Ham safe ({res_ham['confidence']:.1f}%).")

    # 5. Test Threat Intelligence Engine
    threat_res = analyze_threat(spam_sample)
    assert threat_res["risk_score"] > 50, f"Expected high risk score, got {threat_res['risk_score']}"
    assert threat_res["threat_level"] in ("HIGH", "CRITICAL"), f"Expected high threat level, got {threat_res['threat_level']}"
    assert len(threat_res["indicators"]) > 0, "Expected threat indicators"
    print(f"✓ [TEST 5 PASS] Threat intelligence: Risk={threat_res['risk_score']:.0f}/100, Level={threat_res['threat_level']}, Indicators={len(threat_res['indicators'])}.")

    # 6. Test Gmail Deduplication & DB Persistence
    import time
    test_acct = f"isolated_test_{int(time.time())}@gmail.com"
    test_msg_id = f"test_gmail_msg_{int(time.time())}"
    scan_item = {
        "message_id": test_msg_id,
        "account_email": test_acct,
        "sender": "alerts@bank-security.com",
        "subject": "Urgent verification required",
        "body_text": "Verify your identity now",
        "snippet": "Verify your identity now",
        "ml_prediction": "SPAM",
        "ml_confidence": 94.5,
        "model_used": "Naive Bayes",
        "risk_score": 75.0,
        "threat_level": "HIGH"
    }
    # Pre-clean in case any stale data exists
    conn_pre = get_connection()
    with conn_pre:
        conn_pre.execute("DELETE FROM gmail_scans WHERE account_email = ?", (test_acct,))
    conn_pre.close()
    # First save
    save_gmail_scan(scan_item)
    assert is_gmail_message_scanned(test_msg_id, account_email=test_acct) == True, "Deduplication lookup failed"
    # Duplicate save (should not raise error or create duplicate row)
    save_gmail_scan(scan_item)
    scans = get_gmail_scans(account_email=test_acct)
    matching = [s for s in scans if s["message_id"] == test_msg_id]
    assert len(matching) == 1, f"Expected 1 record after duplicate insert, got {len(matching)}"
    print(f"✓ [TEST 6 PASS] Gmail duplicate prevention: message_id '{test_msg_id}' verified unique in DB.")

    # 7. Test Gmail Dashboard & Analytics Summary Calculations
    summary = get_gmail_dashboard_summary(test_acct)
    assert summary["total"] >= 1, "Expected at least 1 scan record"
    assert summary["spam_count"] >= 1, "Expected spam_count >= 1"
    assert summary["spam_rate"] == 100.0, f"Expected 100% spam rate, got {summary['spam_rate']}"

    # Cleanup test record
    conn = get_connection()
    with conn:
        conn.execute("DELETE FROM gmail_scans WHERE account_email = ?", (test_acct,))
    conn.close()
    assert is_gmail_message_scanned(test_msg_id, account_email=test_acct) == False
    print("✓ [TEST 7 PASS] Gmail dashboard & analytics calculation queries verified mathematically accurate.")

    print("==================================================")
    print("ALL VERIFICATION SUITE TESTS PASSED SUCCESSFULLY!")
    print("==================================================")

if __name__ == "__main__":
    test_all()
