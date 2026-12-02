"""VulnGuard AI - Database Models (SQLAlchemy ORM)"""
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(150), default='')
    role = db.Column(db.String(20), default='analyst')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    predictions = db.relationship('Prediction', backref='user', lazy='dynamic')
    reports = db.relationship('Report', backref='user', lazy='dynamic')
    audit_logs = db.relationship('AuditLog', backref='user', lazy='dynamic')


class Vulnerability(db.Model):
    __tablename__ = 'vulnerabilities'
    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(20), unique=True, nullable=True, index=True)
    title = db.Column(db.String(500), default='')
    description = db.Column(db.Text, default='')
    published_date = db.Column(db.DateTime, nullable=True)
    last_modified_date = db.Column(db.DateTime, nullable=True)

    # Vendor / Product
    vendor = db.Column(db.String(200), default='')
    product = db.Column(db.String(200), default='')
    affected_versions = db.Column(db.Text, default='')

    # CVSS
    cvss_version = db.Column(db.String(10), default='')
    cvss_score = db.Column(db.Float, nullable=True)
    cvss_severity = db.Column(db.String(20), default='')
    attack_vector = db.Column(db.String(50), default='')
    attack_complexity = db.Column(db.String(50), default='')
    privileges_required = db.Column(db.String(50), default='')
    user_interaction = db.Column(db.String(50), default='')
    confidentiality_impact = db.Column(db.String(50), default='')
    integrity_impact = db.Column(db.String(50), default='')
    availability_impact = db.Column(db.String(50), default='')

    # CWE
    cwe_id = db.Column(db.String(20), default='')

    # EPSS
    epss_score = db.Column(db.Float, nullable=True)
    epss_percentile = db.Column(db.Float, nullable=True)

    # KEV
    kev_status = db.Column(db.Boolean, default=False)
    kev_date_added = db.Column(db.DateTime, nullable=True)
    kev_due_date = db.Column(db.DateTime, nullable=True)

    # Source
    source = db.Column(db.String(50), default='nvd')  # nvd, manual, csv
    source_url = db.Column(db.Text, default='')
    references = db.Column(db.Text, default='')  # JSON array of reference URLs

    # Status
    is_analyzed = db.Column(db.Boolean, default=False)
    notes = db.Column(db.Text, default='')

    # Remediation
    remediation_status = db.Column(db.String(30), default='Open')  # Open, In Progress, Fixed, Accepted Risk
    remediation_notes = db.Column(db.Text, default='')

    # Priority (computed)
    risk_score = db.Column(db.Float, nullable=True)
    priority_level = db.Column(db.String(10), default='')  # P1, P2, P3, P4
    asset_criticality = db.Column(db.String(20), default='Medium')  # Low, Medium, High, Critical

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    predictions = db.relationship('Prediction', backref='vulnerability', lazy='dynamic')

    def to_dict(self):
        return {
            'id': self.id,
            'cve_id': self.cve_id or '',
            'title': self.title or '',
            'description': self.description or '',
            'published_date': self.published_date.isoformat() if self.published_date else None,
            'last_modified_date': self.last_modified_date.isoformat() if self.last_modified_date else None,
            'vendor': self.vendor or '',
            'product': self.product or '',
            'affected_versions': self.affected_versions or '',
            'cvss_version': self.cvss_version or '',
            'cvss_score': self.cvss_score,
            'cvss_severity': self.cvss_severity or '',
            'attack_vector': self.attack_vector or '',
            'attack_complexity': self.attack_complexity or '',
            'privileges_required': self.privileges_required or '',
            'user_interaction': self.user_interaction or '',
            'confidentiality_impact': self.confidentiality_impact or '',
            'integrity_impact': self.integrity_impact or '',
            'availability_impact': self.availability_impact or '',
            'cwe_id': self.cwe_id or '',
            'epss_score': self.epss_score,
            'epss_percentile': self.epss_percentile,
            'kev_status': self.kev_status,
            'kev_date_added': self.kev_date_added.isoformat() if self.kev_date_added else None,
            'kev_due_date': self.kev_due_date.isoformat() if self.kev_due_date else None,
            'source': self.source or '',
            'source_url': self.source_url or '',
            'references': self.references or '',
            'is_analyzed': self.is_analyzed,
            'notes': self.notes or '',
            'remediation_status': self.remediation_status or 'Open',
            'remediation_notes': self.remediation_notes or '',
            'risk_score': self.risk_score,
            'priority_level': self.priority_level or '',
            'asset_criticality': self.asset_criticality or 'Medium',
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class Prediction(db.Model):
    __tablename__ = 'predictions'
    id = db.Column(db.Integer, primary_key=True)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey('vulnerabilities.id'), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    cve_id = db.Column(db.String(20), default='')
    input_text = db.Column(db.Text, default='')
    predicted_severity = db.Column(db.String(20), default='')
    confidence = db.Column(db.Float, nullable=True)
    probabilities = db.Column(db.Text, default='')  # JSON
    model_name = db.Column(db.String(100), default='')
    features_used = db.Column(db.Text, default='')  # JSON
    risk_explanation = db.Column(db.Text, default='')
    remediation_advice = db.Column(db.Text, default='')
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'vulnerability_id': self.vulnerability_id,
            'user_id': self.user_id,
            'cve_id': self.cve_id or '',
            'input_text': self.input_text or '',
            'predicted_severity': self.predicted_severity or '',
            'confidence': self.confidence,
            'probabilities': self.probabilities or '',
            'model_name': self.model_name or '',
            'features_used': self.features_used or '',
            'risk_explanation': self.risk_explanation or '',
            'remediation_advice': self.remediation_advice or '',
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class VulnerabilitySource(db.Model):
    __tablename__ = 'vulnerability_sources'
    id = db.Column(db.Integer, primary_key=True)
    source_name = db.Column(db.String(50), nullable=False)  # NVD, EPSS, CISA_KEV, CSV, Manual
    fetch_date = db.Column(db.DateTime, default=utcnow)
    records_fetched = db.Column(db.Integer, default=0)
    records_new = db.Column(db.Integer, default=0)
    records_updated = db.Column(db.Integer, default=0)
    records_skipped = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='success')  # success, partial, failed
    error_message = db.Column(db.Text, default='')
    details = db.Column(db.Text, default='')  # JSON

    def to_dict(self):
        return {
            'id': self.id,
            'source_name': self.source_name,
            'fetch_date': self.fetch_date.isoformat() if self.fetch_date else None,
            'records_fetched': self.records_fetched,
            'records_new': self.records_new,
            'records_updated': self.records_updated,
            'records_skipped': self.records_skipped,
            'status': self.status,
            'error_message': self.error_message or '',
        }


class PreprocessingHistory(db.Model):
    __tablename__ = 'preprocessing_history'
    id = db.Column(db.Integer, primary_key=True)
    run_date = db.Column(db.DateTime, default=utcnow)
    total_records = db.Column(db.Integer, default=0)
    duplicates_removed = db.Column(db.Integer, default=0)
    missing_handled = db.Column(db.Integer, default=0)
    valid_records = db.Column(db.Integer, default=0)
    records_ready = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='success')
    details = db.Column(db.Text, default='')

    def to_dict(self):
        return {
            'id': self.id,
            'run_date': self.run_date.isoformat() if self.run_date else None,
            'total_records': self.total_records,
            'duplicates_removed': self.duplicates_removed,
            'missing_handled': self.missing_handled,
            'valid_records': self.valid_records,
            'records_ready': self.records_ready,
            'status': self.status,
        }


class ModelMetrics(db.Model):
    __tablename__ = 'model_metrics'
    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(100), nullable=False)
    accuracy = db.Column(db.Float, nullable=True)
    precision_macro = db.Column(db.Float, nullable=True)
    recall_macro = db.Column(db.Float, nullable=True)
    f1_macro = db.Column(db.Float, nullable=True)
    classification_report = db.Column(db.Text, default='')  # JSON
    confusion_matrix = db.Column(db.Text, default='')  # JSON
    training_samples = db.Column(db.Integer, default=0)
    test_samples = db.Column(db.Integer, default=0)
    feature_count = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=False)
    trained_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'model_name': self.model_name,
            'accuracy': self.accuracy,
            'precision_macro': self.precision_macro,
            'recall_macro': self.recall_macro,
            'f1_macro': self.f1_macro,
            'classification_report': self.classification_report or '',
            'confusion_matrix': self.confusion_matrix or '',
            'training_samples': self.training_samples,
            'test_samples': self.test_samples,
            'feature_count': self.feature_count,
            'is_active': self.is_active,
            'trained_at': self.trained_at.isoformat() if self.trained_at else None,
        }


class Report(db.Model):
    __tablename__ = 'reports'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    report_type = db.Column(db.String(50), nullable=False)
    title = db.Column(db.String(300), default='')
    file_format = db.Column(db.String(10), default='pdf')
    file_path = db.Column(db.String(500), default='')
    file_size = db.Column(db.Integer, default=0)
    parameters = db.Column(db.Text, default='')  # JSON
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'report_type': self.report_type,
            'title': self.title,
            'file_format': self.file_format,
            'file_path': self.file_path,
            'file_size': self.file_size,
            'parameters': self.parameters or '',
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, default='')
    ip_address = db.Column(db.String(45), default='')
    created_at = db.Column(db.DateTime, default=utcnow)


class Notification(db.Model):
    __tablename__ = 'notifications'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    title = db.Column(db.String(200), default='')
    message = db.Column(db.Text, default='')
    notification_type = db.Column(db.String(30), default='info')  # info, success, warning, error
    is_read = db.Column(db.Boolean, default=False)
    link = db.Column(db.String(300), default='')
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'title': self.title,
            'message': self.message,
            'notification_type': self.notification_type,
            'is_read': self.is_read,
            'link': self.link,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }
