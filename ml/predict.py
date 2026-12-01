import json
from pathlib import Path
from typing import Dict, Any, Optional
import joblib

from config.settings import MODELS_DIR

_MODELS_CACHE = {}

def get_loaded_models() -> Dict[str, Any]:
    """
    Caches and returns the loaded TF-IDF vectorizer, classification models,
    and evaluation metrics from models/ directory.
    """
    global _MODELS_CACHE
    if _MODELS_CACHE:
        return _MODELS_CACHE

    tfidf_path = MODELS_DIR / "tfidf_vectorizer.pkl"
    nb_path = MODELS_DIR / "naive_bayes_model.pkl"
    lr_path = MODELS_DIR / "logistic_regression_model.pkl"
    metrics_path = MODELS_DIR / "model_metrics.json"

    if not (tfidf_path.exists() and nb_path.exists() and lr_path.exists()):
        raise FileNotFoundError("Trained models not found. Please train models first.")

    tfidf = joblib.load(tfidf_path)
    nb = joblib.load(nb_path)
    lr = joblib.load(lr_path)

    metrics = {}
    if metrics_path.exists():
        try:
            with open(metrics_path, "r", encoding="utf-8") as f:
                metrics = json.load(f)
        except Exception:
            metrics = {}

    _MODELS_CACHE = {
        "tfidf": tfidf,
        "naive_bayes": nb,
        "logistic_regression": lr,
        "metrics": metrics
    }
    return _MODELS_CACHE

def predict_message(message: str, model_choice: str = "Auto / Best Model") -> Dict[str, Any]:
    """
    Performs real ML prediction on a given email text message:
    1. Extracts TF-IDF features using the trained vectorizer.
    2. Runs inference through the chosen model (Naive Bayes, Logistic Regression, or Auto).
    3. Calculates real class probability distributions and confidence score.
    """
    if not message or not message.strip():
        raise ValueError("Cannot predict on empty text.")

    models_bundle = get_loaded_models()
    tfidf = models_bundle["tfidf"]
    nb_model = models_bundle["naive_bayes"]
    lr_model = models_bundle["logistic_regression"]
    metrics = models_bundle.get("metrics", {})

    # Determine which model to invoke
    choice_clean = model_choice.strip().lower()
    if "naive" in choice_clean:
        active_model = nb_model
        active_model_name = "Naive Bayes"
    elif "logistic" in choice_clean:
        active_model = lr_model
        active_model_name = "Logistic Regression"
    else:
        # Auto / Best Model
        best_key = metrics.get("best_model", "naive_bayes")
        if best_key == "logistic_regression":
            active_model = lr_model
            active_model_name = "Logistic Regression"
        else:
            active_model = nb_model
            active_model_name = "Naive Bayes"

    # Transform text to TF-IDF feature space
    X_input = tfidf.transform([message.strip()])

    # Predict class and probabilities
    prediction_raw = int(active_model.predict(X_input)[0])
    probabilities = active_model.predict_proba(X_input)[0]

    # Index 0: Safe (Ham), Index 1: Spam
    safe_prob = round(float(probabilities[0]) * 100, 2)
    spam_prob = round(float(probabilities[1]) * 100, 2)

    is_spam = (prediction_raw == 1)
    prediction_label = "SPAM" if is_spam else "SAFE"
    confidence_val = spam_prob if is_spam else safe_prob

    return {
        "prediction": prediction_label,
        "is_spam": is_spam,
        "confidence": confidence_val,
        "confidence_str": f"{confidence_val:.1f}%",
        "safe_probability": safe_prob,
        "spam_probability": spam_prob,
        "model_name": active_model_name,
        "model_choice_used": model_choice
    }
