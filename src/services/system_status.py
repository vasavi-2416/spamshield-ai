import json
import os
from pathlib import Path
from typing import Dict, Any, Optional
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"

def check_dataset_status() -> Dict[str, Any]:
    """
    Scans the data/ directory for real dataset files (.csv, .tsv, etc.).
    Returns actual counts and calculated percentages if available.
    """
    if not DATA_DIR.exists():
        return {"available": False, "message": "Email spam dataset not found. Please place the dataset in the data folder."}

    csv_files = [f for f in DATA_DIR.glob("*.csv")] + [f for f in DATA_DIR.glob("*.tsv")]
    if not csv_files:
        return {"available": False, "message": "Email spam dataset not found. Please place the dataset in the data folder."}

    dataset_file = csv_files[0]
    try:
        df = pd.read_csv(dataset_file, encoding="utf-8", on_bad_lines="skip")
    except UnicodeDecodeError:
        try:
            df = pd.read_csv(dataset_file, encoding="latin-1", on_bad_lines="skip")
        except Exception as e:
            return {"available": False, "message": f"Dataset file found ({dataset_file.name}) but could not be read: {str(e)}"}
    except Exception as e:
        return {"available": False, "message": f"Dataset file found ({dataset_file.name}) but could not be read: {str(e)}"}

    total_emails = len(df)
    columns = list(df.columns)

    label_col = None
    for col in columns:
        col_lower = str(col).lower().strip()
        if col_lower in ["category", "label", "v1", "target", "class", "spam"]:
            label_col = col
            break

    spam_count = None
    safe_count = None
    spam_pct = None
    safe_pct = None

    if label_col is not None:
        normalized_labels = df[label_col].astype(str).str.lower().str.strip()
        spam_count = int(normalized_labels.isin(["spam", "1", "true", "yes"]).sum())
        safe_count = int(normalized_labels.isin(["ham", "safe", "0", "false", "no", "not spam"]).sum())
        
        if total_emails > 0:
            spam_pct = round((spam_count / total_emails) * 100, 2)
            safe_pct = round((safe_count / total_emails) * 100, 2)

    return {
        "available": True,
        "filename": dataset_file.name,
        "total_emails": total_emails,
        "spam_emails": spam_count,
        "safe_emails": safe_count,
        "spam_percentage": spam_pct,
        "safe_percentage": safe_pct,
        "columns": columns,
        "message": f"Loaded {dataset_file.name}"
    }

def check_models_status() -> Dict[str, Any]:
    """
    Checks the models/ directory for actual serialized models, vectorizers, and metrics.
    Only returns Ready when files physically exist.
    """
    tfidf_exists = (MODELS_DIR / "tfidf_vectorizer.pkl").exists()
    nb_exists = (MODELS_DIR / "naive_bayes_model.pkl").exists()
    lr_exists = (MODELS_DIR / "logistic_regression_model.pkl").exists()

    ml_ready = tfidf_exists and nb_exists and lr_exists

    metrics_path = MODELS_DIR / "model_metrics.json"
    metrics_data = None
    if metrics_path.exists():
        try:
            with open(metrics_path, "r", encoding="utf-8") as f:
                metrics_data = json.load(f)
        except Exception:
            metrics_data = None

    return {
        "ml_system_ready": ml_ready,
        "tfidf_available": tfidf_exists,
        "naive_bayes_available": nb_exists,
        "logistic_regression_available": lr_exists,
        "metrics_data": metrics_data
    }
