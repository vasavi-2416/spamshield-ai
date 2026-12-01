import json
import sys
from pathlib import Path
from typing import Dict, Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
from src.ml.preprocessing import clean_text

MODELS_DIR = PROJECT_ROOT / "models"

# Global model cache to avoid re-reading disk constantly
_MODEL_CACHE = {}

def get_loaded_models() -> Dict[str, Any]:
    """
    Loads and caches TF-IDF vectorizer, models, and evaluation metrics.
    """
    if "tfidf" in _MODEL_CACHE and "nb" in _MODEL_CACHE and "lr" in _MODEL_CACHE:
        return _MODEL_CACHE

    tfidf_path = MODELS_DIR / "tfidf_vectorizer.pkl"
    nb_path = MODELS_DIR / "naive_bayes_model.pkl"
    lr_path = MODELS_DIR / "logistic_regression_model.pkl"
    metrics_path = MODELS_DIR / "model_metrics.json"

    if not tfidf_path.exists() or not nb_path.exists() or not lr_path.exists():
        raise FileNotFoundError("Model artifacts not found. Please train models first.")

    _MODEL_CACHE["tfidf"] = joblib.load(tfidf_path)
    _MODEL_CACHE["nb"] = joblib.load(nb_path)
    _MODEL_CACHE["lr"] = joblib.load(lr_path)

    if metrics_path.exists():
        with open(metrics_path, "r", encoding="utf-8") as f:
            _MODEL_CACHE["metrics"] = json.load(f)
    else:
        _MODEL_CACHE["metrics"] = {}

    return _MODEL_CACHE


def predict_message(message: str, model_choice: str = "auto") -> Dict[str, Any]:
    """
    Performs real machine learning spam prediction on an email message:
    - Preprocesses text
    - Vectorizes via fitted TF-IDF
    - Evaluates via selected model (Auto / Naive Bayes / Logistic Regression)
    - Computes real probability confidence
    """
    if not message or not message.strip():
        raise ValueError("Message content cannot be empty.")

    models = get_loaded_models()
    tfidf = models["tfidf"]
    metrics = models.get("metrics", {})

    # Determine which model to use
    best_key = metrics.get("best_model", "naive_bayes")
    
    choice_normalized = model_choice.lower().strip()
    if choice_normalized in ["auto", "auto / best model", "best"]:
        active_key = best_key
    elif "naive" in choice_normalized:
        active_key = "naive_bayes"
    elif "logistic" in choice_normalized:
        active_key = "logistic_regression"
    else:
        active_key = best_key

    if active_key == "naive_bayes":
        model = models["nb"]
        model_display_name = "Naive Bayes"
    else:
        model = models["lr"]
        model_display_name = "Logistic Regression"

    # Preprocess and vectorize
    cleaned = clean_text(message)
    features = tfidf.transform([cleaned])

    # Real prediction and probabilities
    pred_label = int(model.predict(features)[0])
    probabilities = model.predict_proba(features)[0]

    # Calculate confidence for the predicted class
    prob_val = probabilities[pred_label]
    confidence_percent = round(float(prob_val) * 100, 2)

    is_spam = bool(pred_label == 1)
    prediction_str = "SPAM" if is_spam else "NOT SPAM"

    return {
        "prediction": prediction_str,
        "is_spam": is_spam,
        "confidence": confidence_percent,
        "confidence_str": f"{confidence_percent:.2f}%",
        "model_name": model_display_name,
        "model_key": active_key,
        "spam_probability": round(float(probabilities[1]) * 100, 2),
        "safe_probability": round(float(probabilities[0]) * 100, 2),
    }

if __name__ == "__main__":
    t1 = "Congratulations! You have won a free prize. Click now to claim your reward!"
    t2 = "Hi, are we still meeting tomorrow at 10 AM?"
    print("Test 1:", predict_message(t1))
    print("Test 2:", predict_message(t2))
