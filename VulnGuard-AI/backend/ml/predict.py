"""VulnGuard AI - Severity Prediction and Risk Assessment Service"""
import json
import logging
import os
import joblib
import numpy as np

from config import Config
from services.preprocessing import clean_text
from services.remediation import generate_recommendations

logger = logging.getLogger(__name__)


class SeverityPredictor:
    """Service for loading trained models and performing vulnerability severity predictions."""

    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.model_name = ''
        self.metadata = {}
        self._load_model()

    def _load_model(self):
        """Load trained model, vectorizer, and metrics metadata from disk."""
        model_path = Config.ML_MODEL_PATH
        vectorizer_path = Config.ML_VECTORIZER_PATH
        metrics_path = Config.ML_METRICS_PATH

        if os.path.exists(model_path) and os.path.exists(vectorizer_path):
            try:
                self.model = joblib.load(model_path)
                self.vectorizer = joblib.load(vectorizer_path)
                logger.info(f"Loaded ML model from {model_path} and vectorizer from {vectorizer_path}")

                if os.path.exists(metrics_path):
                    with open(metrics_path, 'r', encoding='utf-8') as f:
                        self.metadata = json.load(f)
                        self.model_name = self.metadata.get('model_name', self.model.__class__.__name__)
                else:
                    self.model_name = self.model.__class__.__name__

            except Exception as e:
                logger.error(f"Failed to load ML artifacts: {str(e)}", exc_info=True)
                self.model = None
                self.vectorizer = None
                self.model_name = ''
        else:
            logger.warning(
                f"ML model artifacts not found at {model_path} or {vectorizer_path}. "
                "The model must be trained before ML predictions can run."
            )
            self.model = None
            self.vectorizer = None
            self.model_name = ''

    def reload_model(self):
        """Force reload model and vectorizer from disk."""
        self._load_model()
        return self.is_loaded()

    def is_loaded(self):
        """Check if model and vectorizer are currently loaded in memory."""
        return self.model is not None and self.vectorizer is not None

    def _fallback_predict(self, text):
        """
        Rule-based heuristic fallback predictor used when ML model is not yet trained.
        Uses vulnerability domain keywords to estimate severity.
        """
        t = (text or '').lower()

        critical_keywords = [
            'remote code execution', 'arbitrary code execution', 'rce', 'unauthenticated',
            'pre-auth', 'pre-authentication', 'buffer overflow', 'zero-day', 'root access',
            'command injection', 'deserialization of untrusted', 'sql injection remote shell'
        ]
        high_keywords = [
            'privilege escalation', 'elevation of privilege', 'arbitrary file upload',
            'sql injection', 'sqli', 'ssrf', 'server-side request forgery',
            'xxe', 'xml external entity', 'unauthorized access', 'account takeover',
            'memory corruption', 'bypass authorization', 'hard-coded credential'
        ]
        medium_keywords = [
            'cross-site scripting', 'xss', 'cross-site request forgery', 'csrf',
            'path traversal', 'directory traversal', 'information disclosure',
            'denial of service', 'dos', 'insecure direct object', 'idor', 'null pointer',
            'open redirect', 'weak cryptography', 'session fixation'
        ]

        if any(kw in t for kw in critical_keywords):
            pred = 'CRITICAL'
            conf = 0.78
            probs = {'CRITICAL': 0.78, 'HIGH': 0.14, 'MEDIUM': 0.05, 'LOW': 0.03}
        elif any(kw in t for kw in high_keywords):
            pred = 'HIGH'
            conf = 0.72
            probs = {'CRITICAL': 0.12, 'HIGH': 0.72, 'MEDIUM': 0.12, 'LOW': 0.04}
        elif any(kw in t for kw in medium_keywords):
            pred = 'MEDIUM'
            conf = 0.70
            probs = {'CRITICAL': 0.05, 'HIGH': 0.15, 'MEDIUM': 0.70, 'LOW': 0.10}
        else:
            pred = 'LOW'
            conf = 0.60
            probs = {'CRITICAL': 0.05, 'HIGH': 0.10, 'MEDIUM': 0.25, 'LOW': 0.60}

        return {
            'predicted_severity': pred,
            'confidence': conf,
            'probabilities': probs,
            'model_name': 'Heuristic_Rule_Fallback (ML model not yet trained)'
        }

    def predict(self, text, cwe_id='', vendor='', product='', attack_vector='', attack_complexity=''):
        """
        Predict vulnerability severity from text description and contextual attributes.

        Args:
            text (str): Vulnerability description
            cwe_id (str, optional): Common Weakness Enumeration ID
            vendor (str, optional): Target vendor
            product (str, optional): Target product
            attack_vector (str, optional): Attack vector (e.g., NETWORK)
            attack_complexity (str, optional): Attack complexity (e.g., LOW, HIGH)

        Returns:
            dict: {
                'predicted_severity': str ('LOW'|'MEDIUM'|'HIGH'|'CRITICAL'),
                'confidence': float (0.0 to 1.0),
                'probabilities': dict of class probabilities,
                'model_name': str
            }
        """
        raw_text = text or ''
        cleaned_text = clean_text(raw_text)

        # Build feature text consistent with training feature pipeline
        feature_parts = [cleaned_text]
        if cwe_id:
            feature_parts.append(str(cwe_id).strip().lower())
        if vendor:
            feature_parts.append(str(vendor).strip().lower())
        if product:
            feature_parts.append(str(product).strip().lower())
        if attack_vector:
            feature_parts.append(str(attack_vector).strip().lower())
        if attack_complexity:
            feature_parts.append(str(attack_complexity).strip().lower())

        feature_string = " ".join(feature_parts).strip()

        # Check if model is loaded; if not, attempt lazy load
        if not self.is_loaded():
            self._load_model()

        # If still not loaded, fallback to heuristic predictor
        if not self.is_loaded():
            return self._fallback_predict(feature_string)

        try:
            # Transform text through TF-IDF vectorizer
            X_vec = self.vectorizer.transform([feature_string])

            # Class prediction
            pred_class = self.model.predict(X_vec)[0]

            # Probabilities calculation
            if hasattr(self.model, "predict_proba"):
                probs_raw = self.model.predict_proba(X_vec)[0]
                classes = list(self.model.classes_)
                probabilities = {cls: round(float(prob), 4) for cls, prob in zip(classes, probs_raw)}
                confidence = round(float(max(probs_raw)), 4)
            else:
                classes = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
                probabilities = {cls: (1.0 if cls == pred_class else 0.0) for cls in classes}
                confidence = 1.0

            return {
                'predicted_severity': str(pred_class).upper(),
                'confidence': confidence,
                'probabilities': probabilities,
                'model_name': self.model_name or self.model.__class__.__name__
            }

        except Exception as e:
            logger.error(f"Error during ML prediction: {str(e)}", exc_info=True)
            return self._fallback_predict(feature_string)


# Global default predictor instance
_predictor = SeverityPredictor()


def predict_severity(text, cwe_id='', vendor='', product='', attack_vector='', attack_complexity=''):
    """
    Convenience function to predict severity using default singleton predictor.
    """
    return _predictor.predict(
        text=text,
        cwe_id=cwe_id,
        vendor=vendor,
        product=product,
        attack_vector=attack_vector,
        attack_complexity=attack_complexity
    )


def generate_risk_explanation(severity, confidence, vuln_dict=None):
    """
    Generate a clear, human-readable risk explanation based on severity level,
    model confidence, and contextual vulnerability details.

    Args:
        severity (str): Predicted severity ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
        confidence (float): Model confidence score (0.0 to 1.0)
        vuln_dict (dict, optional): Additional contextual metadata

    Returns:
        str: Human-readable narrative explaining risk implications and recommended response timeframe.
    """
    sev = str(severity).strip().upper()
    conf_pct = round(float(confidence or 0.0) * 100, 1)

    if conf_pct >= 85:
        conf_qualifier = f"high confidence ({conf_pct}%)"
    elif conf_pct >= 65:
        conf_qualifier = f"moderate confidence ({conf_pct}%)"
    else:
        conf_qualifier = f"lower confidence ({conf_pct}%), manual review is advised"

    vuln_dict = vuln_dict or {}
    product_name = vuln_dict.get('product') or 'the affected system'
    cwe_id = vuln_dict.get('cwe_id', '')
    attack_vector = vuln_dict.get('attack_vector', '').upper()

    vector_note = ""
    if attack_vector == 'NETWORK':
        vector_note = " The vulnerability is remotely exploitable over network channels without requiring physical access."
    elif attack_vector in ['LOCAL', 'PHYSICAL']:
        vector_note = f" Exploitation requires {attack_vector.lower()} access to the underlying infrastructure."

    cwe_note = f" (classified under {cwe_id})" if cwe_id else ""

    explanations = {
        'CRITICAL': (
            f"This vulnerability in {product_name}{cwe_note} is classified as CRITICAL with {conf_qualifier}. "
            f"It poses a severe and immediate threat to system confidentiality, integrity, and operational availability. "
            f"Exploitation typically enables unauthenticated remote code execution, complete authentication bypass, "
            f"or root-level administrative takeover.{vector_note} "
            f"Mandatory action: Initiate emergency incident response protocol and deploy mitigation within 24 hours."
        ),
        'HIGH': (
            f"This vulnerability in {product_name}{cwe_note} is classified as HIGH with {conf_qualifier}. "
            f"It presents a substantial security risk capable of causing significant business disruption, unauthorized "
            f"privilege escalation, or large-scale data exfiltration.{vector_note} "
            f"Recommended action: Prioritize remediation within 72 hours to prevent adversary exploitation."
        ),
        'MEDIUM': (
            f"This vulnerability in {product_name}{cwe_note} is classified as MEDIUM with {conf_qualifier}. "
            f"It poses moderate risk, typically requiring user interaction (such as phishing for XSS), existing "
            f"low-privilege credentials, or specific uncommon application states to trigger.{vector_note} "
            f"Recommended action: Schedule remediation in the upcoming development sprint (within 14 to 30 days)."
        ),
        'LOW': (
            f"This vulnerability in {product_name}{cwe_note} is classified as LOW with {conf_qualifier}. "
            f"It represents minimal immediate threat to core assets, commonly relating to verbose diagnostic banners, "
            f"minor configuration hardening deviations, or informational findings.{vector_note} "
            f"Recommended action: Address during scheduled maintenance cycles or regular codebase hygiene updates."
        )
    }

    return explanations.get(sev, (
        f"This vulnerability in {product_name} is classified as {sev} with {conf_qualifier}. "
        f"Assess organizational exposure and review remediation recommendations."
    ))


def generate_remediation_advice(vuln_dict):
    """
    Generate actionable remediation advice for a vulnerability.

    Args:
        vuln_dict (dict or object): Vulnerability attributes

    Returns:
        list of dict: Ordered remediation recommendations from services.remediation
    """
    return generate_recommendations(vuln_dict)
