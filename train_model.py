"""
train_model.py
--------------
Offline training script for the Cyber Crime Message Classifier.
Loads the two existing CSV datasets in the project folder, combines them
in memory (without creating any extra CSV files), trains a
TfidfVectorizer + MultinomialNB pipeline on an 80/20 split, prints
evaluation metrics, and saves the fitted pipeline to `model.pkl`.

Usage:
    python train_model.py
"""

from pathlib import Path
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

# Resolve paths relative to this script's directory
BASE_DIR = Path(__file__).resolve().parent
CSV_PRIMARY = BASE_DIR / "cybersecurity_message_monitoring_dataset.csv"
CSV_SECONDARY = BASE_DIR / "threat_classification_dataset (1).csv"
MODEL_PATH = BASE_DIR / "model.pkl"


def load_combined_dataset() -> pd.DataFrame:
    """Load and merge the two existing CSV datasets into a single DataFrame."""
    df_primary = pd.read_csv(CSV_PRIMARY)
    df_secondary = pd.read_csv(CSV_SECONDARY).rename(columns={"label": "category"})

    # Keep only the required columns and combine
    combined = pd.concat(
        [df_primary[["text", "category"]], df_secondary[["text", "category"]]],
        ignore_index=True,
    )

    # Clean whitespace and drop any empty rows
    combined = combined.dropna(subset=["text", "category"]).copy()
    combined["text"] = combined["text"].astype(str).str.strip()
    combined["category"] = combined["category"].astype(str).str.strip().str.lower()
    combined = combined[(combined["text"] != "") & (combined["category"] != "")]
    return combined


def main() -> None:
    df = load_combined_dataset()
    print(f"Loaded {len(df)} total rows across {df['category'].nunique()} categories.")
    print("Category distribution:")
    print(df["category"].value_counts().to_string())
    print("-" * 50)

    X = df["text"]
    y = df["category"]

    # 80/20 stratified train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # Build TF-IDF + Multinomial Naive Bayes pipeline
    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), stop_words="english")),
            ("nb", MultinomialNB(alpha=0.5)),
        ]
    )

    # Train and evaluate
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print(f"Test Accuracy (80/20 split): {acc:.4f} ({acc * 100:.2f}%)")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))

    # Persist the trained pipeline for Flask startup loading
    joblib.dump(pipeline, MODEL_PATH)
    print(f"Saved trained model pipeline to: {MODEL_PATH}")


if __name__ == "__main__":
    main()

