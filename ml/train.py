import json
from pathlib import Path
from typing import Dict, Any, Optional
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.linear_model import LogisticRegression

from config.settings import DATA_DIR, MODELS_DIR
from ml.preprocessing import preprocess_dataset
from ml.evaluate import evaluate_classifier

def train_and_evaluate_models(custom_dataset_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Executes the end-to-end Machine Learning pipeline:
    1. Loads dataset from data/ directory
    2. Cleans text and normalizes labels
    3. Stratified 80/20 train/test split
    4. Fits TF-IDF strictly on train split
    5. Trains Naive Bayes and Logistic Regression
    6. Evaluates both models on unseen test split
    7. Selects recommended model based on F1-Score
    8. Persists models and metric summary to models/
    """
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Locate dataset
    if custom_dataset_path and Path(custom_dataset_path).exists():
        dataset_path = Path(custom_dataset_path)
    else:
        csv_files = list(DATA_DIR.glob("*.csv")) + list(DATA_DIR.glob("*.tsv"))
        if not csv_files:
            raise FileNotFoundError("Email spam dataset not found. Please place mail_data(1).csv in the data folder.")
        # Prefer mail_data(1).csv if present
        mail_data = [p for p in csv_files if "mail_data" in p.name.lower()]
        dataset_path = mail_data[0] if mail_data else csv_files[0]

    try:
        df = pd.read_csv(dataset_path, encoding="utf-8", on_bad_lines="skip")
    except UnicodeDecodeError:
        df = pd.read_csv(dataset_path, encoding="latin-1", on_bad_lines="skip")

    # 2. Preprocess dataset
    X_texts, y_labels, meta = preprocess_dataset(df)

    # 3. Train/Test split with stratification
    X_train, X_test, y_train, y_test = train_test_split(
        X_texts,
        y_labels,
        test_size=0.2,
        random_state=42,
        stratify=y_labels
    )

    # 4. TF-IDF vectorization (fit strictly on training data to prevent data leakage)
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

    # 7. Model comparison & selection (preferring higher F1-Score)
    if lr_metrics["f1_score"] >= nb_metrics["f1_score"]:
        best_key = "logistic_regression"
        best_name = "Logistic Regression"
        selection_reason = f"Selected based on higher F1-Score ({lr_metrics['f1_score']:.4f} vs {nb_metrics['f1_score']:.4f})."
    else:
        best_key = "naive_bayes"
        best_name = "Naive Bayes"
        selection_reason = f"Selected based on higher F1-Score ({nb_metrics['f1_score']:.4f} vs {lr_metrics['f1_score']:.4f})."

    # 8. Save models and metrics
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
    res = train_and_evaluate_models()
    print("Training Complete! Metrics:")
    print(json.dumps(res, indent=2))
