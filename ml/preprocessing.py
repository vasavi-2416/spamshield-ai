import re
import pandas as pd
from typing import Tuple, List, Dict, Any

def clean_text(text: str) -> str:
    """
    Cleans raw email or SMS text while preserving critical spam signals
    such as currency symbols, exclamation marks, and URL indicators.
    """
    if not isinstance(text, str):
        return ""
    
    # Strip leading/trailing whitespaces
    cleaned = text.strip()
    # Normalize multiple whitespace chars into single space
    cleaned = re.sub(r'\s+', ' ', cleaned)
    return cleaned

def normalize_label(label: Any) -> int:
    """
    Converts various spam/safe label formats to standard binary integers:
    0 = SAFE (ham), 1 = SPAM
    """
    if pd.isna(label):
        return 0
    str_lbl = str(label).strip().lower()
    if str_lbl in ("spam", "1", "true", "positive"):
        return 1
    elif str_lbl in ("ham", "safe", "0", "false", "negative"):
        return 0
    return 0

def preprocess_dataset(df: pd.DataFrame) -> Tuple[List[str], List[int], Dict[str, Any]]:
    """
    Intelligently identifies message and label columns, cleans nulls,
    removes duplicates, and prepares stratified data for training.
    """
    initial_rows = len(df)

    # Detect text and category/label columns dynamically
    text_col = None
    label_col = None

    possible_text_cols = ["message", "text", "v2", "email", "sms", "content", "body"]
    possible_label_cols = ["category", "label", "v1", "class", "target", "type"]

    for col in df.columns:
        c_lower = str(col).lower().strip()
        if c_lower in possible_text_cols and text_col is None:
            text_col = col
        if c_lower in possible_label_cols and label_col is None:
            label_col = col

    # Fallback to positional columns if named matches not found
    if text_col is None or label_col is None:
        if len(df.columns) >= 2:
            label_col = df.columns[0]
            text_col = df.columns[1]
        else:
            raise ValueError(f"Dataset must have at least 2 columns (labels and messages). Found: {list(df.columns)}")

    # Drop missing values in text or label
    clean_df = df.dropna(subset=[text_col, label_col]).copy()

    # Clean text column
    clean_df["clean_text"] = clean_df[text_col].astype(str).apply(clean_text)
    # Remove empty messages
    clean_df = clean_df[clean_df["clean_text"].str.len() > 0]

    # Normalize labels
    clean_df["normalized_label"] = clean_df[label_col].apply(normalize_label)

    # Remove exact duplicate texts
    dedup_df = clean_df.drop_duplicates(subset=["clean_text"]).copy()
    unique_rows = len(dedup_df)

    texts = dedup_df["clean_text"].tolist()
    labels = dedup_df["normalized_label"].tolist()

    spam_cnt = sum(labels)
    safe_cnt = len(labels) - spam_cnt

    meta = {
        "text_column": text_col,
        "label_column": label_col,
        "initial_rows": initial_rows,
        "unique_rows": unique_rows,
        "spam_count": spam_cnt,
        "safe_count": safe_cnt,
        "spam_ratio": round((spam_cnt / unique_rows * 100), 2) if unique_rows > 0 else 0.0
    }

    return texts, labels, meta
