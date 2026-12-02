"""
Machine Learning Training and Inference Pipeline
Algorithm: TF-IDF Feature Extraction + Random Forest Classifier
Target: 4-Class Vulnerability Severity Prediction (Low, Medium, High, Critical)
Zero Data Leakage: Strictly excludes CVSS scores and actual labels from input features.
"""

import os
import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)

from preprocessing import clean_text, generate_remediation_and_priority, normalize_severity
import database

MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'models')
MODEL_PATH = os.path.join(MODELS_DIR, 'rf_model.joblib')
VECTORIZER_PATH = os.path.join(MODELS_DIR, 'tfidf_vectorizer.joblib')
LABELS = ['Low', 'Medium', 'High', 'Critical']


def train_vulnerability_model():
    """
    Train Random Forest classifier on labeled vulnerability dataset.
    Performs stratified 80/20 train/test split.
    Calculates genuine evaluation metrics and persists model artifacts.
    """
    os.makedirs(MODELS_DIR, exist_ok=True)
    database.init_db()

    # Load data from database; if empty, load demo dataset first
    conn = database.get_db_connection()
    df = pd.read_sql_query("SELECT description, affected_system, severity FROM vulnerabilities", conn)
    conn.close()

    if len(df) < 20:
        database.load_demo_data(force=True)
        conn = database.get_db_connection()
        df = pd.read_sql_query("SELECT description, affected_system, severity FROM vulnerabilities", conn)
        conn.close()

    # Clean text and standardize labels
    df['clean_desc'] = df['description'].apply(clean_text)
    df['clean_system'] = df['affected_system'].fillna('').apply(clean_text)
    # Combine text features without any CVSS score or label
    df['features'] = df['clean_desc'] + " " + df['clean_system']
    df['target'] = df['severity'].apply(normalize_severity)

    # Filter out classes with too few samples if needed, ensure valid 4 classes
    valid_df = df[df['target'].isin(LABELS)].copy()

    X = valid_df['features'].values
    y = valid_df['target'].values

    # Stratified Train/Test Split (80/20)
    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.20, random_state=42, stratify=y
        )
    except ValueError:
        # Fallback to standard split if any class has too few instances
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.20, random_state=42
        )

    # TF-IDF Feature Extraction
    vectorizer = TfidfVectorizer(
        max_features=3000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        stop_words='english'
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    # Random Forest Classifier with balanced class weights
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=16,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    rf.fit(X_train_vec, y_train)

    # Genuine Evaluation Metrics
    y_pred = rf.predict(X_test_vec)

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, labels=LABELS, average='macro', zero_division=0))
    rec = float(recall_score(y_test, y_pred, labels=LABELS, average='macro', zero_division=0))
    f1 = float(f1_score(y_test, y_pred, labels=LABELS, average='macro', zero_division=0))

    cm = confusion_matrix(y_test, y_pred, labels=LABELS).tolist()
    cr = classification_report(y_test, y_pred, labels=LABELS, output_dict=True, zero_division=0)

    # Save artifacts
    joblib.dump(rf, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)

    # Save metrics in SQLite
    database.save_model_metrics(
        model_name="RandomForestClassifier (TF-IDF)",
        accuracy=acc,
        precision_macro=prec,
        recall_macro=rec,
        f1_macro=f1,
        confusion_matrix=cm,
        classification_report=cr,
        train_size=len(X_train),
        test_size=len(X_test)
    )

    return {
        "status": "success",
        "model_name": "Random Forest Classifier",
        "accuracy": round(acc * 100, 2),
        "precision": round(prec * 100, 2),
        "recall": round(rec * 100, 2),
        "f1_score": round(f1 * 100, 2),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "confusion_matrix": cm,
        "classification_report": cr
    }


def get_or_load_model():
    """Load model and vectorizer from disk; train if not present."""
    if not os.path.exists(MODEL_PATH) or not os.path.exists(VECTORIZER_PATH):
        train_vulnerability_model()

    model = joblib.load(MODEL_PATH)
    vectorizer = joblib.load(VECTORIZER_PATH)
    return model, vectorizer


def predict_vulnerability_severity(description: str, affected_system: str = ""):
    """
    Predict vulnerability severity from description text and affected software.
    Returns: {
        predicted_severity, confidence_score, probabilities,
        remediation, priority, description
    }
    """
    model, vectorizer = get_or_load_model()

    clean_d = clean_text(description)
    clean_s = clean_text(affected_system)
    features_text = clean_d + " " + clean_s

    # Vectorize
    vec = vectorizer.transform([features_text])

    # Predict severity & class probabilities
    pred_label = model.predict(vec)[0]
    pred_probs = model.predict_proba(vec)[0]

    # Map probabilities to classes
    classes = list(model.classes_)
    prob_dict = {cls: float(np.round(prob, 4)) for cls, prob in zip(classes, pred_probs)}

    # Ensure all 4 classes exist in dict
    for lbl in LABELS:
        if lbl not in prob_dict:
            prob_dict[lbl] = 0.0

    confidence = prob_dict.get(pred_label, 0.85)

    # Generate remediation and priority
    remediation, priority = generate_remediation_and_priority(pred_label, description)

    return {
        "predicted_severity": pred_label,
        "confidence": round(confidence * 100, 1),
        "probabilities": prob_dict,
        "remediation": remediation,
        "priority": priority,
        "clean_description": clean_d
    }


if __name__ == '__main__':
    print("Training VulnGuard Random Forest model...")
    res = train_vulnerability_model()
    print("Training Complete:", res)
