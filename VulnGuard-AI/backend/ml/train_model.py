"""VulnGuard AI - Machine Learning Model Training Pipeline"""
import json
import logging
import os
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

from config import Config
from database.models import db, Vulnerability, ModelMetrics
from ml.evaluate import evaluate_model, compare_models
from services.preprocessing import clean_text, standardize_severity

logger = logging.getLogger(__name__)

# Severity class labels in standard order
SEVERITY_CLASSES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']


def generate_bootstrap_dataset():
    """
    Generate realistic synthetic cybersecurity vulnerability data across all 4 severity levels.
    Clearly marked as bootstrap data for training when fewer than 50 real records exist in database.

    Generates 250+ diverse, realistic vulnerability samples covering top CWEs, vendors, and products.
    """
    vendors_and_products = [
        ("Apache", "HTTP Server"),
        ("Microsoft", "Windows Server"),
        ("Linux", "Kernel"),
        ("OpenSSL", "Cryptographic Library"),
        ("Cisco", "IOS XE"),
        ("Oracle", "WebLogic Server"),
        ("Google", "Chrome"),
        ("Adobe", "Acrobat Reader"),
        ("VMware", "vCenter Server"),
        ("WordPress", "Core CMS"),
        ("Nginx", "Reverse Proxy"),
        ("PostgreSQL", "Database Server"),
        ("Redis", "In-Memory Store"),
        ("Jenkins", "Automation Server"),
        ("Grafana", "Dashboard Platform"),
        ("Node.js", "Runtime Environment"),
    ]

    templates_critical = [
        ("A heap-based buffer overflow in {vendor} {product} allows remote unauthenticated attackers to execute arbitrary code via crafted network packets sent to the management port.",
         "CWE-119", "NETWORK", "LOW", "NONE", "NONE", 9.8, "Heap Buffer Overflow Remote Code Execution"),
        ("Unauthenticated remote code execution vulnerability in {vendor} {product} due to unsafe deserialization of untrusted Java objects in the HTTP listener.",
         "CWE-502", "NETWORK", "LOW", "NONE", "NONE", 9.8, "Unsafe Deserialization Arbitrary Code Execution"),
        ("Command injection flaw in {vendor} {product} web interface allows remote attackers to execute arbitrary system commands as root without authentication.",
         "CWE-78", "NETWORK", "LOW", "NONE", "NONE", 9.9, "Pre-Auth OS Command Injection"),
        ("Critical zero-day memory corruption in {vendor} {product} core daemon allows remote code execution via an out-of-bounds write in the TLS handshake parser.",
         "CWE-787", "NETWORK", "LOW", "NONE", "NONE", 9.6, "Out-of-Bounds Memory Corruption in Handshake"),
        ("Pre-authentication remote code execution vulnerability in {vendor} {product} REST API allowing remote attackers to trigger arbitrary execution via malicious payload.",
         "CWE-94", "NETWORK", "LOW", "NONE", "NONE", 9.8, "Pre-Authentication Arbitrary Code Execution in REST API"),
        ("Authentication bypass and remote shell execution in {vendor} {product} gateway allowing unauthorized threat actors to take full administrative control.",
         "CWE-287", "NETWORK", "LOW", "NONE", "NONE", 9.8, "Authentication Bypass Remote Administrative Takeover"),
        ("SQL injection vulnerability in {vendor} {product} authentication portal allowing remote unauthenticated attackers to execute arbitrary shell commands via database hooks.",
         "CWE-89", "NETWORK", "LOW", "NONE", "NONE", 9.8, "Unauthenticated SQL Injection Leading to Shell"),
        ("JNDI lookup injection vulnerability in {vendor} {product} logging subsystem allowing remote attackers to execute arbitrary Java code via formatted log message strings.",
         "CWE-502", "NETWORK", "LOW", "NONE", "NONE", 10.0, "JNDI Lookup Injection Remote Code Execution"),
    ]

    templates_high = [
        ("A privilege escalation vulnerability in {vendor} {product} allows an authenticated local user to gain root or SYSTEM privileges via improper DLL search path hijacking.",
         "CWE-269", "LOCAL", "LOW", "LOW", "NONE", 7.8, "Local Privilege Escalation to SYSTEM"),
        ("SQL injection vulnerability in {vendor} {product} allows authenticated users to extract sensitive database contents including password hashes and user records.",
         "CWE-89", "NETWORK", "LOW", "LOW", "NONE", 8.2, "Authenticated SQL Injection Data Exfiltration"),
        ("Arbitrary file upload vulnerability in {vendor} {product} administrative console allows an attacker to upload malicious PHP web shells.",
         "CWE-434", "NETWORK", "LOW", "HIGH", "NONE", 7.2, "Arbitrary File Upload Leading to Web Shell"),
        ("Server-Side Request Forgery (SSRF) vulnerability in {vendor} {product} webhook handler allows attackers to access internal cloud instance metadata and private APIs.",
         "CWE-918", "NETWORK", "LOW", "LOW", "NONE", 8.5, "Server-Side Request Forgery to Cloud Metadata"),
        ("XML External Entity (XXE) injection in {vendor} {product} document parser enables attackers to read arbitrary files from the server filesystem.",
         "CWE-611", "NETWORK", "LOW", "LOW", "NONE", 7.5, "XML External Entity Injection Arbitrary File Read"),
        ("Improper access control in {vendor} {product} API allows low-privileged users to modify organization-wide configuration and elevate privileges to administrator.",
         "CWE-862", "NETWORK", "LOW", "LOW", "NONE", 8.1, "Missing Authorization Administrative Account Elevation"),
        ("Memory corruption vulnerability in {vendor} {product} service allows local authenticated attackers to crash the service or execute code with elevated daemon rights.",
         "CWE-125", "LOCAL", "LOW", "LOW", "NONE", 7.1, "Local Memory Corruption Daemon Compromise"),
        ("Hardcoded cryptographic secret in {vendor} {product} allows attackers with local network access to forge administrative session tokens.",
         "CWE-798", "NETWORK", "LOW", "NONE", "NONE", 8.2, "Hardcoded Secret Session Token Forgery"),
    ]

    templates_medium = [
        ("Cross-site scripting (XSS) vulnerability in {vendor} {product} allows authenticated users to inject arbitrary web script or HTML via user profile fields.",
         "CWE-79", "NETWORK", "LOW", "LOW", "REQUIRED", 5.4, "Stored Cross-Site Scripting in User Profile"),
        ("Reflected cross-site scripting (XSS) in {vendor} {product} search functionality allows remote attackers to execute malicious scripts in victim browser sessions.",
         "CWE-79", "NETWORK", "LOW", "NONE", "REQUIRED", 6.1, "Reflected Cross-Site Scripting in Search Query"),
        ("Cross-site request forgery (CSRF) in {vendor} {product} allows remote attackers to perform unauthorized actions such as modifying user account email addresses.",
         "CWE-352", "NETWORK", "LOW", "NONE", "REQUIRED", 5.8, "Cross-Site Request Forgery Account Modification"),
        ("Path traversal vulnerability in {vendor} {product} static asset handler allows attackers to read arbitrary non-sensitive files outside the web directory.",
         "CWE-22", "NETWORK", "LOW", "NONE", "NONE", 5.3, "Path Traversal Arbitrary Static File Read"),
        ("Insecure Direct Object Reference (IDOR) in {vendor} {product} billing module enables users to view billing records and invoices of other customers.",
         "CWE-863", "NETWORK", "LOW", "LOW", "NONE", 6.5, "Insecure Direct Object Reference Invoice Disclosure"),
        ("Denial of service (DoS) vulnerability in {vendor} {product} due to catastrophic backtracking in regular expression processing (ReDoS).",
         "CWE-400", "NETWORK", "LOW", "NONE", "NONE", 5.3, "Algorithmic Complexity Regular Expression DoS"),
        ("Weak cipher suite configuration in {vendor} {product} TLS implementation allows man-in-the-middle attackers to downgrade cryptographic connections.",
         "CWE-327", "NETWORK", "HIGH", "NONE", "NONE", 5.9, "Weak Cryptographic Cipher Suite Downgrade"),
        ("Session fixation vulnerability in {vendor} {product} web login flow allows attackers to hijack authenticated user sessions.",
         "CWE-384", "NETWORK", "LOW", "NONE", "REQUIRED", 5.4, "Session Fixation Authentication Flaw"),
    ]

    templates_low = [
        ("Information disclosure vulnerability in {vendor} {product} exposes server version numbers and internal IP addresses in HTTP response headers.",
         "CWE-200", "NETWORK", "LOW", "NONE", "NONE", 3.1, "Server Banner Information Disclosure in Headers"),
        ("Missing HTTP Strict Transport Security (HSTS) header in {vendor} {product} allows potential man-in-the-middle downgrade attacks on insecure subdomains.",
         "CWE-319", "NETWORK", "HIGH", "NONE", "REQUIRED", 2.6, "Missing HSTS Security Header on Subdomain"),
        ("Missing X-Frame-Options or Content-Security-Policy frame-ancestors header in {vendor} {product} allows clickjacking on informational pages.",
         "CWE-1021", "NETWORK", "LOW", "NONE", "REQUIRED", 3.3, "Missing Anti-Clickjacking Frame Headers"),
        ("Session cookie created without HttpOnly and Secure flags in {vendor} {product} marketing portal, exposing it to client-side scripts.",
         "CWE-1004", "NETWORK", "LOW", "NONE", "NONE", 3.5, "Cookie Missing HttpOnly and Secure Attribute"),
        ("Verbose error messages in {vendor} {product} reveal software stack traces and internal file paths when malformed requests are submitted.",
         "CWE-209", "NETWORK", "LOW", "NONE", "NONE", 3.7, "Verbose Stack Trace Information Leak"),
        ("Open redirect vulnerability in {vendor} {product} login redirect parameter, redirecting users to arbitrary external domains after login.",
         "CWE-601", "NETWORK", "LOW", "NONE", "REQUIRED", 3.4, "Open Redirect on Authentication Landing"),
        ("Weak password policy enforcement in {vendor} {product} allows users to configure simple six-character passwords without complexity requirements.",
         "CWE-521", "NETWORK", "LOW", "LOW", "NONE", 2.9, "Weak Password Policy Enforcement"),
        ("Timing attack vulnerability in {vendor} {product} string comparison routine allows attackers to infer non-critical token lengths.",
         "CWE-208", "NETWORK", "HIGH", "NONE", "NONE", 2.1, "Non-Constant Time String Comparison Flaw"),
    ]

    groups = [
        ("CRITICAL", templates_critical),
        ("HIGH", templates_high),
        ("MEDIUM", templates_medium),
        ("LOW", templates_low),
    ]

    bootstrap_data = []
    sample_counter = 1

    for severity, template_list in groups:
        for template, cwe, av, ac, pr, ui, score, title_pattern in template_list:
            for vendor, product in vendors_and_products:
                desc = template.format(vendor=vendor, product=product)
                title = f"{vendor} {product} - {title_pattern}"
                cve_id = f"CVE-2024-BOOTSTRAP-{sample_counter:04d}"

                bootstrap_data.append({
                    'cve_id': cve_id,
                    'title': title,
                    'description': desc,
                    'vendor': vendor,
                    'product': product,
                    'cwe_id': cwe,
                    'cvss_severity': severity,
                    'cvss_score': score,
                    'attack_vector': av,
                    'attack_complexity': ac,
                    'privileges_required': pr,
                    'user_interaction': ui,
                    'source': 'synthetic',
                    'is_analyzed': True
                })
                sample_counter += 1

    logger.info(f"Generated {len(bootstrap_data)} synthetic bootstrap vulnerability records across 4 severity tiers.")
    return bootstrap_data


def seed_bootstrap_data_to_db(bootstrap_data):
    """
    Seed generated bootstrap records into database if table has fewer than 50 records.
    Ensures the system and dashboard have immediate baseline data to interact with.
    """
    seeded_count = 0
    for item in bootstrap_data:
        existing = Vulnerability.query.filter_by(cve_id=item['cve_id']).first()
        if not existing:
            vuln = Vulnerability(
                cve_id=item['cve_id'],
                title=item['title'],
                description=clean_text(item['description']),
                vendor=item['vendor'],
                product=item['product'],
                cwe_id=item['cwe_id'],
                cvss_severity=item['cvss_severity'],
                cvss_score=item['cvss_score'],
                attack_vector=item['attack_vector'],
                attack_complexity=item['attack_complexity'],
                privileges_required=item['privileges_required'],
                user_interaction=item['user_interaction'],
                source='synthetic',
                is_analyzed=True,
                remediation_status='Open',
                asset_criticality='Medium'
            )
            db.session.add(vuln)
            seeded_count += 1

    if seeded_count > 0:
        db.session.commit()
        logger.info(f"Successfully seeded {seeded_count} synthetic bootstrap records into database.")


def prepare_features(records):
    """
    Prepare feature text matrix and target severity labels.

    CRITICAL SECURITY & ML REQUIREMENT:
    CVSS score and CVSS severity are STRICTLY EXCLUDED from input features
    to avoid data leakage! Only description text and contextual attributes are used.

    Feature text format:
        f"{description} {cwe_id} {vendor} {product} {attack_vector} {attack_complexity}"

    Args:
        records: List of dicts or SQLAlchemy Vulnerability objects

    Returns:
        tuple: (X_texts, y_labels)
    """
    X_texts = []
    y_labels = []

    for r in records:
        if hasattr(r, 'to_dict'):
            d = r.to_dict()
        elif isinstance(r, dict):
            d = r
        else:
            d = {
                'description': getattr(r, 'description', ''),
                'cvss_severity': getattr(r, 'cvss_severity', ''),
                'cwe_id': getattr(r, 'cwe_id', ''),
                'vendor': getattr(r, 'vendor', ''),
                'product': getattr(r, 'product', ''),
                'attack_vector': getattr(r, 'attack_vector', ''),
                'attack_complexity': getattr(r, 'attack_complexity', '')
            }

        raw_sev = str(d.get('cvss_severity', '') or '').strip().upper()
        norm_sev = standardize_severity(raw_sev)

        if norm_sev not in SEVERITY_CLASSES:
            continue

        raw_desc = str(d.get('description', '') or '')
        clean_desc = clean_text(raw_desc)

        if len(clean_desc) < 5:
            continue

        cwe = str(d.get('cwe_id', '') or '').strip().lower()
        vendor = str(d.get('vendor', '') or '').strip().lower()
        product = str(d.get('product', '') or '').strip().lower()
        av = str(d.get('attack_vector', '') or '').strip().lower()
        ac = str(d.get('attack_complexity', '') or '').strip().lower()

        # Combine text features without any CVSS metrics
        feature_parts = [clean_desc]
        if cwe:
            feature_parts.append(cwe)
        if vendor:
            feature_parts.append(vendor)
        if product:
            feature_parts.append(product)
        if av:
            feature_parts.append(av)
        if ac:
            feature_parts.append(ac)

        combined_text = " ".join(feature_parts)
        X_texts.append(combined_text)
        y_labels.append(norm_sev)

    return X_texts, y_labels


def train_model(app):
    """
    Train vulnerability severity prediction models using data from the database.

    Pipeline Steps:
    1. Query vulnerabilities from DB with valid cvss_severity labels.
    2. If fewer than 50 records exist, generate synthetic bootstrap data (200+ samples).
    3. Prepare features: Combine description text and metadata (strictly no CVSS scores!).
    4. Apply TF-IDF vectorization (max_features=5000).
    5. Perform stratified train/test split (80/20).
    6. Train LogisticRegression(max_iter=1000, class_weight='balanced').
    7. Train RandomForestClassifier(n_estimators=100, class_weight='balanced').
    8. Evaluate both models with accuracy, precision, recall, and F1 (macro).
    9. Compare models and select the best one.
    10. Save best model and vectorizer to disk using joblib.
    11. Save evaluation metrics to ModelMetrics table and metrics.json.
    12. Return comprehensive training results dict.

    Args:
        app: Flask application instance

    Returns:
        dict: Training run results including metrics, comparison, and active model status.
    """
    with app.app_context():
        logger.info("Initiating VulnGuard AI ML training pipeline...")

        # 1. Query vulnerabilities from database that have severity labels
        db_records = Vulnerability.query.filter(
            Vulnerability.cvss_severity.isnot(None),
            Vulnerability.cvss_severity != ''
        ).all()

        is_bootstrap = False
        training_records = []

        # 2. Check if records count < 50; if so, generate synthetic bootstrap dataset
        if len(db_records) < 50:
            logger.warning(
                f"Only {len(db_records)} labeled records found in DB (minimum required: 50). "
                "Generating realistic synthetic bootstrap vulnerability dataset for training..."
            )
            is_bootstrap = True
            bootstrap_data = generate_bootstrap_dataset()

            # Seed into database for future persistence
            try:
                seed_bootstrap_data_to_db(bootstrap_data)
            except Exception as e:
                logger.warning(f"Could not seed bootstrap data to DB: {e}")

            # Combine existing DB records with bootstrap records
            training_records = list(db_records) + bootstrap_data
        else:
            training_records = list(db_records)

        # 3. Prepare features and target labels (No CVSS leakage)
        X_texts, y_labels = prepare_features(training_records)

        if len(X_texts) < 20:
            raise ValueError(f"Insufficient training samples ({len(X_texts)}) after preprocessing.")

        # Verify class distribution
        unique_classes, counts = np.unique(y_labels, return_counts=True)
        class_distribution = dict(zip(unique_classes, [int(c) for c in counts]))
        logger.info(f"Dataset prepared with {len(X_texts)} samples. Distribution: {class_distribution}")

        # Ensure all 4 severity classes are represented
        for cls in SEVERITY_CLASSES:
            if cls not in class_distribution:
                raise ValueError(f"Class '{cls}' is missing from training data.")

        # 4 & 5. TF-IDF vectorization and stratified train/test split (80/20)
        X_train_text, X_test_text, y_train, y_test = train_test_split(
            X_texts,
            y_labels,
            test_size=0.20,
            random_state=42,
            stratify=y_labels
        )

        vectorizer = TfidfVectorizer(
            max_features=5000,
            ngram_range=(1, 2),
            stop_words='english',
            sublinear_tf=True
        )

        X_train_vec = vectorizer.fit_transform(X_train_text)
        X_test_vec = vectorizer.transform(X_test_text)
        feature_count = int(X_train_vec.shape[1])

        # 6. Train Logistic Regression
        logger.info("Training LogisticRegression (max_iter=1000, class_weight='balanced')...")
        lr_model = LogisticRegression(
            max_iter=1000,
            class_weight='balanced',
            random_state=42,
            solver='lbfgs'
        )
        lr_model.fit(X_train_vec, y_train)

        # 7. Train Random Forest Classifier
        logger.info("Training RandomForestClassifier (n_estimators=100, class_weight='balanced')...")
        rf_model = RandomForestClassifier(
            n_estimators=100,
            class_weight='balanced',
            random_state=42,
            n_jobs=-1
        )
        rf_model.fit(X_train_vec, y_train)

        # 8. Evaluate both models
        lr_metrics = evaluate_model(
            model=lr_model,
            X_test=X_test_vec,
            y_test=y_test,
            model_name='LogisticRegression',
            labels=SEVERITY_CLASSES
        )

        rf_metrics = evaluate_model(
            model=rf_model,
            X_test=X_test_vec,
            y_test=y_test,
            model_name='RandomForestClassifier',
            labels=SEVERITY_CLASSES
        )

        # 9. Compare models and select best
        comparison = compare_models({
            'LogisticRegression': lr_metrics,
            'RandomForestClassifier': rf_metrics
        })
        best_name = comparison.best_model_name
        best_metrics = comparison.best_metrics
        best_model = lr_model if best_name == 'LogisticRegression' else rf_model

        logger.info(
            f"Selected best model: {best_name} with F1-Macro: {best_metrics['f1_macro']} "
            f"and Accuracy: {best_metrics['accuracy']}"
        )

        # 10. Save best model and vectorizer with joblib
        os.makedirs(Config.ML_MODEL_DIR, exist_ok=True)
        joblib.dump(best_model, Config.ML_MODEL_PATH)
        joblib.dump(vectorizer, Config.ML_VECTORIZER_PATH)
        logger.info(f"Saved best model to {Config.ML_MODEL_PATH} and vectorizer to {Config.ML_VECTORIZER_PATH}")

        # 11. Save metrics to metrics.json
        metrics_payload = {
            'model_name': best_name,
            'accuracy': best_metrics['accuracy'],
            'precision_macro': best_metrics['precision_macro'],
            'recall_macro': best_metrics['recall_macro'],
            'f1_macro': best_metrics['f1_macro'],
            'precision_weighted': best_metrics.get('precision_weighted', 0.0),
            'recall_weighted': best_metrics.get('recall_weighted', 0.0),
            'f1_weighted': best_metrics.get('f1_weighted', 0.0),
            'confusion_matrix': best_metrics['confusion_matrix'],
            'classification_report': best_metrics['classification_report'],
            'training_samples': len(y_train),
            'test_samples': len(y_test),
            'total_samples': len(X_texts),
            'feature_count': feature_count,
            'class_distribution': class_distribution,
            'is_bootstrap_dataset': is_bootstrap,
            'trained_at': datetime.now(timezone.utc).isoformat(),
            'all_models': {
                'LogisticRegression': lr_metrics,
                'RandomForestClassifier': rf_metrics
            }
        }

        with open(Config.ML_METRICS_PATH, 'w', encoding='utf-8') as f:
            json.dump(metrics_payload, f, indent=2)

        # 12. Save metrics to database ModelMetrics table
        try:
            # Set any existing active metrics to False
            ModelMetrics.query.update({ModelMetrics.is_active: False})

            new_metric = ModelMetrics(
                model_name=best_name,
                accuracy=best_metrics['accuracy'],
                precision_macro=best_metrics['precision_macro'],
                recall_macro=best_metrics['recall_macro'],
                f1_macro=best_metrics['f1_macro'],
                classification_report=json.dumps(best_metrics['classification_report']),
                confusion_matrix=json.dumps(best_metrics['confusion_matrix']),
                training_samples=len(y_train),
                test_samples=len(y_test),
                feature_count=feature_count,
                is_active=True,
                trained_at=datetime.now(timezone.utc)
            )
            db.session.add(new_metric)
            db.session.commit()
            logger.info("Persisted model metrics into ModelMetrics database table.")
        except Exception as e:
            db.session.rollback()
            logger.error(f"Failed to persist metrics to database: {e}", exc_info=True)

        # Reload predictor memory cache if predict module is loaded
        try:
            from ml.predict import _predictor
            _predictor.reload_model()
        except Exception as e:
            logger.warning(f"Could not auto-reload predictor cache: {e}")

        # 13. Return dict with training results
        return {
            'success': True,
            'best_model_name': best_name,
            'accuracy': best_metrics['accuracy'],
            'f1_macro': best_metrics['f1_macro'],
            'precision_macro': best_metrics['precision_macro'],
            'recall_macro': best_metrics['recall_macro'],
            'training_samples': len(y_train),
            'test_samples': len(y_test),
            'feature_count': feature_count,
            'class_distribution': class_distribution,
            'is_bootstrap_dataset': is_bootstrap,
            'metrics_file': Config.ML_METRICS_PATH,
            'model_file': Config.ML_MODEL_PATH,
            'comparison': {
                'LogisticRegression': {
                    'accuracy': lr_metrics['accuracy'],
                    'f1_macro': lr_metrics['f1_macro']
                },
                'RandomForestClassifier': {
                    'accuracy': rf_metrics['accuracy'],
                    'f1_macro': rf_metrics['f1_macro']
                }
            }
        }
