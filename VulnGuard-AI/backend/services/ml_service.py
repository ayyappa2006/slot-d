"""VulnGuard AI - Machine Learning & Severity Prediction Service
Provides text preprocessing, model training, evaluation, and inference for CVE severity classification.
Includes explainable AI summaries and remediation recommendations.
"""
import os
import re
import json
import logging
import joblib
import numpy as np
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from config import Config
from database.models import db, Vulnerability, ModelMetrics, PreprocessingHistory

logger = logging.getLogger(__name__)

SEVERITY_CLASSES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

# Baseline corpus to bootstrap model training when database has few records
BOOTSTRAP_CORPUS = [
    # CRITICAL
    ("Remote code execution vulnerability allows unauthenticated attackers to execute arbitrary system commands via crafted payload.", "CRITICAL"),
    ("Apache Log4j JNDI remote code execution vulnerability flaw allows full server takeover without authentication.", "CRITICAL"),
    ("Unauthenticated remote code execution in web management interface allowing root access via buffer overflow.", "CRITICAL"),
    ("Critical authentication bypass vulnerability allows remote unauthenticated users to gain administrative control.", "CRITICAL"),
    ("Pre-auth remote command injection vulnerability in SSL VPN gateway appliance allows root execution.", "CRITICAL"),
    ("Critical zero-day vulnerability in kernel allows arbitrary code execution with kernel ring-0 privileges.", "CRITICAL"),
    ("Heap-based buffer overflow in memory allocator enables remote code execution over network without credentials.", "CRITICAL"),
    ("Deserialization of untrusted data in enterprise message broker leads to remote code execution.", "CRITICAL"),
    ("Critical hardcoded cryptographic keys allow unauthenticated remote attackers to decrypt admin sessions and execute code.", "CRITICAL"),
    ("Critical privilege escalation and arbitrary file write leading to remote shell execution as system.", "CRITICAL"),

    # HIGH
    ("SQL injection vulnerability in customer search portal allows unauthorized extraction of sensitive database records.", "HIGH"),
    ("Improper privilege management allows authenticated local users to elevate privileges to administrator.", "HIGH"),
    ("Stored cross-site scripting flaw leads to administrative account session takeover in management console.", "HIGH"),
    ("Server-Side Request Forgery SSRF flaw enables attackers to scan internal infrastructure and leak metadata tokens.", "HIGH"),
    ("Insecure direct object reference IDOR vulnerability allows users to view and modify other customers accounts.", "HIGH"),
    ("XML External Entity XXE injection vulnerability allows arbitrary file disclosure and denial of service.", "HIGH"),
    ("Path traversal vulnerability in download endpoint allows authenticated users to read arbitrary configuration files.", "HIGH"),
    ("Denial of service vulnerability causes persistent server crash via memory exhaustion in HTTP parser.", "HIGH"),
    ("Cross-site request forgery CSRF enables attacker to trigger unauthorized password change operations.", "HIGH"),
    ("Missing authorization checks allow read access to restricted financial and user personal data endpoints.", "HIGH"),

    # MEDIUM
    ("Reflected cross-site scripting vulnerability in error parameter allows attacker to execute script in browser.", "MEDIUM"),
    ("Improper certificate validation allows adversary on local network to perform man-in-the-middle attacks.", "MEDIUM"),
    ("Information disclosure vulnerability exposes internal IP addresses and server stack trace in response.", "MEDIUM"),
    ("Clickjacking vulnerability due to missing X-Frame-Options headers on sensitive web pages.", "MEDIUM"),
    ("Weak password hashing algorithm MD5 used for storing legacy credentials.", "MEDIUM"),
    ("Session fixation vulnerability allows attacker to reuse predictable session identifier.", "MEDIUM"),
    ("Denial of service through regular expression catastrophic backtracking ReDoS in input validation.", "MEDIUM"),
    ("Open redirect vulnerability in login redirect parameter directs users to phishing sites.", "MEDIUM"),
    ("Verbose error messages expose software component versions and database schema details.", "MEDIUM"),
    ("Rate limiting missing on password reset request endpoint allowing volume flooding.", "MEDIUM"),

    # LOW
    ("Software reveals web server version string in HTTP Server header response.", "LOW"),
    ("Cookie missing HttpOnly and Secure security flags on non-sensitive tracking cookie.", "LOW"),
    ("Cross-site script inclusion on public telemetry asset with no sensitive data access.", "LOW"),
    ("Weak cipher suites supported in TLS negotiation allowing downgrade to legacy 3DES.", "LOW"),
    ("Absence of Content-Security-Policy CSP header on static informational marketing pages.", "LOW"),
    ("Time-based enumeration of usernames possible through login response latency differences.", "LOW"),
    ("Public robots.txt file reveals directory naming structure of staging endpoints.", "LOW"),
    ("HTML comment contains developer debug notes and timestamp without credentials.", "LOW"),
    ("Cacheable HTTPS response for public documentation pages.", "LOW"),
    ("Minor resource consumption issue in logging subsystem during high throughput logging.", "LOW")
]


def preprocess_text(text: Optional[str]) -> str:
    """
    Clean and normalize security description text.
    Removes URLs, non-alphanumeric noise, and standardizes spacing.
    """
    if not text:
        return ""
    # Convert to lowercase
    text = text.lower()
    # Remove URLs
    text = re.sub(r'https?://\S+|www\.\S+', ' ', text)
    # Remove file paths and hex codes
    text = re.sub(r'0x[a-f0-9]+', ' ', text)
    # Remove special punctuation but keep hyphenated CVEs/CWEs words
    text = re.sub(r'[^a-z0-9\s-]', ' ', text)
    # Standardize whitespace
    text = re.sub(r'\s+', ' ', text).strip()
    return text


def _generate_explanation(text: str, severity: str, confidence: float) -> str:
    """Generate human-readable cybersecurity risk explanation."""
    text_lower = text.lower()
    indicators = []

    if any(k in text_lower for k in ["remote code execution", "rce", "arbitrary code", "command injection"]):
        indicators.append("remote code execution capability")
    if any(k in text_lower for k in ["unauthenticated", "pre-auth", "without authentication", "no authentication"]):
        indicators.append("lack of authentication requirement")
    if any(k in text_lower for k in ["privilege escalation", "root", "administrator", "elevation"]):
        indicators.append("privilege escalation to administrative level")
    if any(k in text_lower for k in ["sql injection", "sqli", "data exfiltration", "database dump"]):
        indicators.append("database compromise and data exfiltration")
    if any(k in text_lower for k in ["buffer overflow", "heap", "memory corruption", "use-after-free"]):
        indicators.append("critical memory corruption vector")
    if any(k in text_lower for k in ["denial of service", "dos", "crash", "exhaustion"]):
        indicators.append("service availability disruption")
    if any(k in text_lower for k in ["xss", "cross-site scripting", "csrf", "clickjacking"]):
        indicators.append("client-side browser exploitation")
    if any(k in text_lower for k in ["information disclosure", "leak", "stack trace", "banner"]):
        indicators.append("reconnaissance and metadata disclosure")

    if indicators:
        reasons = ", ".join(indicators)
        return (f"Classified as {severity} (confidence {confidence*100:.1f}%) due to detected high-impact risk indicators: "
                f"{reasons}. The vulnerability presents substantial operational threat to targeted environments.")
    else:
        return (f"Classified as {severity} with {confidence*100:.1f}% confidence based on semantic similarity "
                f"to historical {severity.lower()} severity CVE patterns and attack vector characteristics.")


def _generate_remediation(severity: str, text: str) -> str:
    """Generate tailored, actionable remediation recommendations."""
    text_lower = text.lower()
    steps = [
        "1. Apply official vendor security patches and upgrade to the latest stable release.",
        "2. If patching cannot be performed immediately, restrict network access via firewalls and ingress filtering."
    ]

    if "remote code" in text_lower or "injection" in text_lower:
        steps.append("3. Implement strict input validation, parameter binding, and deploy Web Application Firewall (WAF) virtual patching rules.")
    if "unauthenticated" in text_lower or "auth" in text_lower:
        steps.append("3. Enforce Multi-Factor Authentication (MFA) and place administration interfaces behind a secure VPN.")
    if "buffer overflow" in text_lower or "memory" in text_lower:
        steps.append("3. Ensure compiler security mitigations (ASLR, DEP/NX, Stack Canaries) are enabled on host endpoints.")
    if "xss" in text_lower or "cross-site" in text_lower:
        steps.append("3. Implement robust Content-Security-Policy (CSP) headers and context-aware output encoding.")

    if severity == "CRITICAL":
        steps.append("4. Immediate action required (SLA: 24-48 hours). Isolate affected systems pending mitigation verification.")
    elif severity == "HIGH":
        steps.append("4. Remediate within standard high-priority window (SLA: 7 days). Monitor intrusion detection logs.")
    else:
        steps.append("4. Schedule remediation during regular maintenance cycle. Conduct routine vulnerability scanning.")

    return "\n".join(steps)


def train_model() -> Dict[str, Any]:
    """
    Train TF-IDF + Classifier model using database records supplemented by bootstrap corpus.
    Evaluates metrics, saves artifacts to disk, and updates ModelMetrics in DB.

    Returns:
        Dict containing training metrics and results.
    """
    texts = []
    labels = []

    # 1. Fetch labeled vulnerabilities from DB
    try:
        db_vulns = Vulnerability.query.filter(
            Vulnerability.description != '',
            Vulnerability.cvss_severity != ''
        ).all()
        for v in db_vulns:
            sev = (v.cvss_severity or '').strip().upper()
            if sev in SEVERITY_CLASSES and v.description and len(v.description) > 15:
                texts.append(preprocess_text(v.description))
                labels.append(sev)
    except Exception as e:
        logger.warning("Could not read training samples from DB: %s", str(e))

    # 2. Add bootstrap corpus to ensure solid distribution across all 4 classes
    for t, l in BOOTSTRAP_CORPUS:
        texts.append(preprocess_text(t))
        labels.append(l)

    # 3. Fit Vectorizer and Classifier
    vectorizer = TfidfVectorizer(max_features=3000, ngram_range=(1, 2), stop_words='english')
    X = vectorizer.fit_transform(texts)
    y = np.array(labels)

    # Split train/test
    if len(texts) >= 20:
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    else:
        X_train, X_test, y_train, y_test = X, X, y, y

    classifier = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')
    classifier.fit(X_train, y_train)

    # Predictions for evaluation
    y_pred = classifier.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, average='macro', zero_division=0))
    rec = float(recall_score(y_test, y_pred, average='macro', zero_division=0))
    f1 = float(f1_score(y_test, y_pred, average='macro', zero_division=0))

    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=SEVERITY_CLASSES).tolist()

    # Save artifacts
    os.makedirs(Config.ML_MODEL_DIR, exist_ok=True)
    joblib.dump(classifier, Config.ML_MODEL_PATH)
    joblib.dump(vectorizer, Config.ML_VECTORIZER_PATH)

    metrics_dict = {
        "model_name": "TFIDF-RandomForest-v1",
        "accuracy": round(acc, 4),
        "precision_macro": round(prec, 4),
        "recall_macro": round(rec, 4),
        "f1_macro": round(f1, 4),
        "classification_report": json.dumps(report),
        "confusion_matrix": json.dumps(cm),
        "training_samples": int(X_train.shape[0]),
        "test_samples": int(X_test.shape[0]),
        "feature_count": int(X.shape[1]),
        "is_active": True,
        "trained_at": datetime.now(timezone.utc)
    }

    # Save to disk metrics file
    with open(Config.ML_METRICS_PATH, 'w') as mf:
        json.dump(metrics_dict, mf, default=str)

    # Save to DB ModelMetrics table
    try:
        # Mark other records inactive
        ModelMetrics.query.update({'is_active': False})
        record = ModelMetrics(
            model_name=metrics_dict["model_name"],
            accuracy=metrics_dict["accuracy"],
            precision_macro=metrics_dict["precision_macro"],
            recall_macro=metrics_dict["recall_macro"],
            f1_macro=metrics_dict["f1_macro"],
            classification_report=metrics_dict["classification_report"],
            confusion_matrix=metrics_dict["confusion_matrix"],
            training_samples=metrics_dict["training_samples"],
            test_samples=metrics_dict["test_samples"],
            feature_count=metrics_dict["feature_count"],
            is_active=True,
            trained_at=metrics_dict["trained_at"]
        )
        db.session.add(record)
        db.session.commit()
    except Exception as e:
        logger.error("Failed to commit ModelMetrics to DB: %s", str(e))
        db.session.rollback()

    logger.info("ML model training completed with accuracy: %.4f", acc)
    return metrics_dict


def predict_severity(text: str) -> Dict[str, Any]:
    """
    Predict severity class and probabilities for a vulnerability text description.
    Auto-trains baseline model if none is present on disk.

    Args:
        text: Vulnerability description or combined text

    Returns:
        Dict with predicted_severity, confidence, probabilities, risk_explanation, remediation_advice
    """
    if not text or not text.strip():
        return {
            "predicted_severity": "MEDIUM",
            "confidence": 0.5,
            "probabilities": {"CRITICAL": 0.1, "HIGH": 0.2, "MEDIUM": 0.5, "LOW": 0.2},
            "risk_explanation": "Insufficient description provided for deep ML analysis. Defaulted to MEDIUM baseline.",
            "remediation_advice": "Provide detailed vulnerability description and apply standard security patching."
        }

    # Ensure model and vectorizer exist
    if not os.path.exists(Config.ML_MODEL_PATH) or not os.path.exists(Config.ML_VECTORIZER_PATH):
        logger.info("Model artifacts not found on disk. Auto-training baseline model...")
        train_model()

    try:
        classifier = joblib.load(Config.ML_MODEL_PATH)
        vectorizer = joblib.load(Config.ML_VECTORIZER_PATH)

        cleaned_text = preprocess_text(text)
        X_vec = vectorizer.transform([cleaned_text])

        # Probabilities
        proba = classifier.predict_proba(X_vec)[0]
        classes = list(classifier.classes_)

        prob_dict = {}
        for cls in SEVERITY_CLASSES:
            if cls in classes:
                idx = classes.index(cls)
                prob_dict[cls] = round(float(proba[idx]), 4)
            else:
                prob_dict[cls] = 0.0

        # Predicted class and confidence
        best_class = max(prob_dict, key=prob_dict.get)
        confidence = prob_dict[best_class]

        explanation = _generate_explanation(text, best_class, confidence)
        advice = _generate_remediation(best_class, text)

        return {
            "predicted_severity": best_class,
            "confidence": confidence,
            "probabilities": prob_dict,
            "risk_explanation": explanation,
            "remediation_advice": advice
        }

    except Exception as e:
        logger.error("Error during ML severity prediction: %s", str(e))
        # Rule-based fallback
        text_lower = text.lower()
        if any(w in text_lower for w in ["remote code", "rce", "unauthenticated", "buffer overflow", "root"]):
            sev = "CRITICAL"
            conf = 0.88
        elif any(w in text_lower for w in ["sql injection", "privilege escalation", "ssrf", "xxe"]):
            sev = "HIGH"
            conf = 0.80
        elif any(w in text_lower for w in ["xss", "cross-site", "csrf", "disclosure"]):
            sev = "MEDIUM"
            conf = 0.72
        else:
            sev = "LOW"
            conf = 0.65

        prob_fallback = {"CRITICAL": 0.05, "HIGH": 0.15, "MEDIUM": 0.20, "LOW": 0.60}
        prob_fallback[sev] = conf

        return {
            "predicted_severity": sev,
            "confidence": conf,
            "probabilities": prob_fallback,
            "risk_explanation": _generate_explanation(text, sev, conf),
            "remediation_advice": _generate_remediation(sev, text)
        }


def run_preprocessing_pipeline() -> Dict[str, Any]:
    """
    Execute data hygiene and preprocessing pipeline across the database.
    Detects duplicates, imputes missing fields, normalizes text descriptions,
    and logs run stats in PreprocessingHistory.

    Returns:
        Dict with summary counts and status.
    """
    total = Vulnerability.query.count()
    if total == 0:
        return {
            "total_records": 0,
            "duplicates_removed": 0,
            "missing_handled": 0,
            "valid_records": 0,
            "records_ready": 0,
            "status": "success",
            "message": "No vulnerability records found in database to process."
        }

    missing_handled = 0
    duplicates_removed = 0
    valid_records = 0

    seen_cves = set()
    all_vulns = Vulnerability.query.all()

    for v in all_vulns:
        # Check duplicate CVE
        if v.cve_id:
            cve_clean = v.cve_id.strip().upper()
            if cve_clean in seen_cves:
                # Mark duplicate for deletion
                db.session.delete(v)
                duplicates_removed += 1
                continue
            seen_cves.add(cve_clean)

        # Impute missing values
        modified = False
        if not v.title and v.cve_id:
            v.title = f"{v.cve_id} Vulnerability"
            modified = True
        if not v.vendor:
            v.vendor = "Unknown"
            modified = True
        if not v.product:
            v.product = "General"
            modified = True
        if not v.asset_criticality:
            v.asset_criticality = "Medium"
            modified = True
        if not v.cvss_severity and v.cvss_score is not None:
            if v.cvss_score >= 9.0:
                v.cvss_severity = "CRITICAL"
            elif v.cvss_score >= 7.0:
                v.cvss_severity = "HIGH"
            elif v.cvss_score >= 4.0:
                v.cvss_severity = "MEDIUM"
            else:
                v.cvss_severity = "LOW"
            modified = True

        if modified:
            missing_handled += 1
        valid_records += 1

    try:
        db.session.commit()
    except Exception as e:
        logger.error("Failed to commit preprocessing updates: %s", str(e))
        db.session.rollback()

    records_ready = valid_records

    # Save to PreprocessingHistory
    try:
        history = PreprocessingHistory(
            total_records=total,
            duplicates_removed=duplicates_removed,
            missing_handled=missing_handled,
            valid_records=valid_records,
            records_ready=records_ready,
            status="success",
            details=json.dumps({"pipeline": "standard_cleaning_v1"})
        )
        db.session.add(history)
        db.session.commit()
    except Exception as e:
        logger.error("Failed to log PreprocessingHistory: %s", str(e))
        db.session.rollback()

    return {
        "total_records": total,
        "duplicates_removed": duplicates_removed,
        "missing_handled": missing_handled,
        "valid_records": valid_records,
        "records_ready": records_ready,
        "status": "success"
    }
