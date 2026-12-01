import sys
import json
from pathlib import Path
from typing import Dict, Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.linear_model import LogisticRegression

from src.ml.preprocessing import preprocess_dataset
from src.ml.evaluation import evaluate_classifier

DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"

def train_and_evaluate_models() -> Dict[str, Any]:
    """
    Orchestrates the entire training pipeline:
    1. Loads dataset from data/
    2. Preprocesses text and handles class labels
    3. Splits into train/test with stratification
    4. Fits TF-IDF on training data only
    5. Trains Naive Bayes & Logistic Regression
    6. Evaluates both models
    7. Saves models, vectorizer, and metrics
    """
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Locate dataset
    csv_files = list(DATA_DIR.glob("*.csv")) + list(DATA_DIR.glob("*.tsv"))
    if not csv_files:
        raise FileNotFoundError("Email spam dataset not found. Please place the dataset in the data folder.")

    dataset_path = csv_files[0]
    try:
        df = pd.read_csv(dataset_path, encoding="utf-8", on_bad_lines="skip")
    except UnicodeDecodeError:
        df = pd.read_csv(dataset_path, encoding="latin-1", on_bad_lines="skip")

    # 2. Preprocess dataset
    X_texts, y_labels, meta = preprocess_dataset(df)

    # 3. Train/test split with stratification
    X_train, X_test, y_train, y_test = train_test_split(
        X_texts,
        y_labels,
        test_size=0.2,
        random_state=42,
        stratify=y_labels
    )

    # 4. TF-IDF vectorization (fit strictly on training data)
    tfidf = TfidfVectorizer(min_df=1, stop_words="english", lowercase=True)
    X_train_tfidf = tfidf.fit_transform(X_train)
    X_test_tfidf = tfidf.transform(X_test)

    # 5. Train Naive Bayes
    nb = MultinomialNB()
    nb.fit(X_train_tfidf, y_train)
    y_pred_nb = nb.predict(X_test_tfidf)
    nb_metrics = evaluate_classifier(y_test, y_pred_nb)

    # 6. Train Logistic Regression
    lr = LogisticRegression(max_iter=1000, random_state=42)
    lr.fit(X_train_tfidf, y_train)
    y_pred_lr = lr.predict(X_test_tfidf)
    lr_metrics = evaluate_classifier(y_test, y_pred_lr)

    # 7. Model comparison & selection (preferring F1 Score for spam classification)
    if lr_metrics["f1_score"] >= nb_metrics["f1_score"]:
        best_key = "logistic_regression"
        best_name = "Logistic Regression"
        selection_reason = f"Selected based on higher F1-Score ({lr_metrics['f1_score']:.4f} vs {nb_metrics['f1_score']:.4f})."
    else:
        best_key = "naive_bayes"
        best_name = "Naive Bayes"
        selection_reason = f"Selected based on higher F1-Score ({nb_metrics['f1_score']:.4f} vs {lr_metrics['f1_score']:.4f})."

    # 8. Save models & artifacts
    joblib.dump(tfidf, MODELS_DIR / "tfidf_vectorizer.pkl")
    joblib.dump(nb, MODELS_DIR / "naive_bayes_model.pkl")
    joblib.dump(lr, MODELS_DIR / "logistic_regression_model.pkl")

    metrics_payload = {
        "dataset_filename": dataset_path.name,
        "dataset_total_samples": meta["initial_rows"],
        "dataset_unique_samples": meta["unique_rows"],
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "naive_bayes": nb_metrics,
        "logistic_regression": lr_metrics,
        "best_model": best_key,
        "best_model_name": best_name,
        "selection_reason": selection_reason
    }

    with open(MODELS_DIR / "model_metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    return metrics_payload

if __name__ == "__main__":
    results = train_and_evaluate_models()
    print("Training Complete!")
    print(json.dumps(results, indent=2))
