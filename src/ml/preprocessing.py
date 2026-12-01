import re
from typing import Tuple
import pandas as pd

def clean_text(text: str) -> str:
    """
    Cleans and normalizes email text:
    - Converts to lowercase
    - Normalizes extra whitespace
    - Preserves key semantic words and symbols for classification
    """
    if not isinstance(text, str):
        return ""
    
    # Lowercase
    text = text.lower()
    # Replace multiple whitespaces and newlines with a single space
    text = re.sub(r"\s+", " ", text).strip()
    return text

def preprocess_dataset(df: pd.DataFrame) -> Tuple[pd.Series, pd.Series, dict]:
    """
    Preprocesses the raw dataset:
    - Automatically identifies text and label columns
    - Drops missing values and duplicate messages
    - Normalizes text and encodes labels (spam=1, ham=0)
    Returns (cleaned_texts, encoded_labels, metadata).
    """
    # 1. Identify label and text columns
    label_col = None
    text_col = None

    for col in df.columns:
        col_lower = str(col).lower().strip()
        if col_lower in ["category", "label", "v1", "target", "class", "spam"]:
            label_col = col
        elif col_lower in ["message", "text", "v2", "email", "content", "body"]:
            text_col = col

    # Fallback to positional columns if names not matched
    if label_col is None:
        label_col = df.columns[0]
    if text_col is None:
        text_col = df.columns[1] if len(df.columns) > 1 else df.columns[0]

    # 2. Drop NA
    df_clean = df.dropna(subset=[label_col, text_col]).copy()
    
    # 3. Handle duplicates
    initial_count = len(df_clean)
    df_clean = df_clean.drop_duplicates(subset=[text_col]).copy()
    deduped_count = len(df_clean)

    # 4. Normalize text
    df_clean["cleaned_text"] = df_clean[text_col].astype(str).apply(clean_text)

    # 5. Encode labels: 1 for spam, 0 for ham
    def encode_label(val):
        s = str(val).lower().strip()
        if s in ["spam", "1", "true", "yes"]:
            return 1
        return 0

    df_clean["encoded_label"] = df_clean[label_col].apply(encode_label)

    metadata = {
        "label_col": label_col,
        "text_col": text_col,
        "initial_rows": initial_count,
        "unique_rows": deduped_count,
        "spam_count": int((df_clean["encoded_label"] == 1).sum()),
        "safe_count": int((df_clean["encoded_label"] == 0).sum()),
    }

    return df_clean["cleaned_text"], df_clean["encoded_label"], metadata
