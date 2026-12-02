"""VulnGuard AI - Data Preprocessing Service"""
import html
import json
import logging
import re
from datetime import datetime, timezone
from sqlalchemy import func
from database.models import db, Vulnerability, PreprocessingHistory

logger = logging.getLogger(__name__)

SEVERITY_MAPPING = {
    'CRITICAL': 'CRITICAL',
    'HIGH': 'HIGH',
    'MEDIUM': 'MEDIUM',
    'MODERATE': 'MEDIUM',
    'LOW': 'LOW',
    'NONE': 'LOW',
    'INFO': 'LOW',
    'INFORMATIONAL': 'LOW',
}


def clean_text(text):
    """
    Clean, sanitize, and normalize vulnerability text.

    Steps:
    1. Unescape HTML entities.
    2. Strip HTML and XML tags.
    3. Remove raw URLs to reduce vector noise.
    4. Normalize whitespace characters.
    5. Convert to lowercase and strip outer whitespace.

    Args:
        text (str): Raw input text

    Returns:
        str: Cleaned and normalized text
    """
    if not text:
        return ""

    text = str(text)

    # 1. Decode HTML entities (e.g., &amp;, &lt;, &gt;, &quot;)
    text = html.unescape(text)

    # 2. Strip HTML tags
    text = re.sub(r'<[^>]+>', ' ', text)

    # 3. Strip URLs
    text = re.sub(r'https?://\S+|www\.\S+', ' ', text)

    # 4. Remove unwanted special control characters
    text = re.sub(r'[\r\n\t]+', ' ', text)

    # 5. Normalize whitespace
    text = re.sub(r'\s+', ' ', text)

    # 6. Lowercase & strip
    return text.strip().lower()


def validate_cvss(score):
    """
    Validate CVSS score to ensure it is a valid floating point number
    within the official 0.0 - 10.0 range.

    Args:
        score: The CVSS score to validate (float, int, str)

    Returns:
        float or None: Validated score rounded to 1 decimal place, or None if invalid.
    """
    if score is None or score == '':
        return None

    try:
        val = float(score)
        if 0.0 <= val <= 10.0:
            return round(val, 1)
        return None
    except (ValueError, TypeError):
        return None


def standardize_severity(severity, cvss_score=None):
    """
    Normalize severity label to one of ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].
    If severity label is missing or unrecognized, infers severity from cvss_score.

    Args:
        severity (str): Raw severity string
        cvss_score (float, optional): CVSS score (0.0 - 10.0)

    Returns:
        str: Standardized severity level, or empty string if undetermined.
    """
    if severity:
        normalized = str(severity).strip().upper()
        if normalized in SEVERITY_MAPPING:
            return SEVERITY_MAPPING[normalized]

    # Infer from CVSS score if available
    valid_score = validate_cvss(cvss_score)
    if valid_score is not None:
        if valid_score >= 9.0:
            return 'CRITICAL'
        elif valid_score >= 7.0:
            return 'HIGH'
        elif valid_score >= 4.0:
            return 'MEDIUM'
        else:
            return 'LOW'

    return ''


def run_preprocessing(app):
    """
    Run the end-to-end data preprocessing pipeline on all vulnerabilities in the database.

    Operations:
    1. Count total records.
    2. Detect and remove duplicate records sharing the same cve_id.
    3. Clean and sanitize vulnerability descriptions.
    4. Handle missing values for critical database fields.
    5. Validate and normalize CVSS scores (0.0 to 10.0 range).
    6. Count valid records (have clean description + at least cve_id or title).
    7. Count records ready for ML (have description + standardized severity).
    8. Record audit log entry in PreprocessingHistory.
    9. Return stats dictionary.

    Args:
        app: Flask application instance

    Returns:
        dict: Summary statistics of preprocessing execution
    """
    with app.app_context():
        stats = {
            'total_records': 0,
            'duplicates_removed': 0,
            'missing_handled': 0,
            'valid_records': 0,
            'records_ready': 0
        }

        try:
            # 1. Total records count
            stats['total_records'] = Vulnerability.query.count()
            if stats['total_records'] == 0:
                logger.info("No vulnerabilities found in database to preprocess.")
                # Record empty run in history
                history = PreprocessingHistory(
                    run_date=datetime.now(timezone.utc),
                    total_records=0,
                    duplicates_removed=0,
                    missing_handled=0,
                    valid_records=0,
                    records_ready=0,
                    status='success',
                    details=json.dumps(stats)
                )
                db.session.add(history)
                db.session.commit()
                return stats

            # 2. Find and remove exact duplicates (same cve_id)
            duplicate_cves = db.session.query(
                Vulnerability.cve_id,
                func.count(Vulnerability.id)
            ).filter(
                Vulnerability.cve_id.isnot(None),
                Vulnerability.cve_id != ''
            ).group_by(Vulnerability.cve_id).having(func.count(Vulnerability.id) > 1).all()

            duplicates_removed = 0
            for cve_id, count in duplicate_cves:
                # Retrieve duplicates ordered by updated_at descending, keeping the newest
                records = Vulnerability.query.filter_by(cve_id=cve_id).order_by(
                    Vulnerability.updated_at.desc(),
                    Vulnerability.id.desc()
                ).all()

                # Keep the primary record, delete subsequent duplicates
                for dup in records[1:]:
                    db.session.delete(dup)
                    duplicates_removed += 1

            stats['duplicates_removed'] = duplicates_removed
            if duplicates_removed > 0:
                db.session.commit()

            # 3, 4, 5. Process remaining records: clean, fill missing, validate CVSS
            all_vulns = Vulnerability.query.all()
            missing_handled = 0
            valid_records = 0
            records_ready = 0

            for v in all_vulns:
                modified = False

                # Clean description
                raw_desc = v.description or ''
                cleaned = clean_text(raw_desc)
                if raw_desc != cleaned:
                    v.description = cleaned
                    modified = True

                # Missing title handling
                if not v.title:
                    if v.cve_id:
                        v.title = f"Vulnerability {v.cve_id}"
                    elif v.product:
                        v.title = f"Security Vulnerability in {v.product}"
                    else:
                        v.title = "Unspecified Security Vulnerability"
                    missing_handled += 1
                    modified = True

                # Missing vendor
                if v.vendor is None:
                    v.vendor = ''
                    missing_handled += 1
                    modified = True

                # Missing product
                if v.product is None:
                    v.product = ''
                    missing_handled += 1
                    modified = True

                # Missing cwe_id
                if v.cwe_id is None:
                    v.cwe_id = ''
                    missing_handled += 1
                    modified = True

                # Missing remediation_status
                if not v.remediation_status:
                    v.remediation_status = 'Open'
                    missing_handled += 1
                    modified = True

                # Missing source
                if not v.source:
                    v.source = 'nvd'
                    missing_handled += 1
                    modified = True

                # Missing asset_criticality
                if not v.asset_criticality:
                    v.asset_criticality = 'Medium'
                    missing_handled += 1
                    modified = True

                # Validate CVSS score
                if v.cvss_score is not None:
                    valid_score = validate_cvss(v.cvss_score)
                    if valid_score != v.cvss_score:
                        v.cvss_score = valid_score
                        modified = True

                # Standardize CVSS severity
                current_sev = (v.cvss_severity or '').strip().upper()
                std_sev = standardize_severity(current_sev, v.cvss_score)
                if std_sev != v.cvss_severity:
                    v.cvss_severity = std_sev
                    modified = True

                # Check valid record criteria:
                # Non-empty description and has either cve_id or title
                has_desc = bool(v.description and len(v.description.strip()) > 3)
                has_identifier = bool((v.cve_id and v.cve_id.strip()) or (v.title and v.title.strip()))
                if has_desc and has_identifier:
                    valid_records += 1

                # Check ML readiness criteria:
                # Valid description and valid standardized severity label
                if has_desc and v.cvss_severity in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                    records_ready += 1

                if modified:
                    db.session.add(v)

            stats['missing_handled'] = missing_handled
            stats['valid_records'] = valid_records
            stats['records_ready'] = records_ready

            db.session.commit()

            # 8. Save PreprocessingHistory record
            history = PreprocessingHistory(
                run_date=datetime.now(timezone.utc),
                total_records=stats['total_records'],
                duplicates_removed=stats['duplicates_removed'],
                missing_handled=stats['missing_handled'],
                valid_records=stats['valid_records'],
                records_ready=stats['records_ready'],
                status='success',
                details=json.dumps(stats)
            )
            db.session.add(history)
            db.session.commit()

            logger.info(f"Preprocessing completed successfully: {stats}")
            return stats

        except Exception as e:
            db.session.rollback()
            logger.error(f"Error during preprocessing pipeline: {str(e)}", exc_info=True)
            # Record failed run
            try:
                fail_history = PreprocessingHistory(
                    run_date=datetime.now(timezone.utc),
                    total_records=stats.get('total_records', 0),
                    duplicates_removed=stats.get('duplicates_removed', 0),
                    missing_handled=stats.get('missing_handled', 0),
                    valid_records=stats.get('valid_records', 0),
                    records_ready=stats.get('records_ready', 0),
                    status='failed',
                    details=json.dumps({'error': str(e), **stats})
                )
                db.session.add(fail_history)
                db.session.commit()
            except Exception:
                db.session.rollback()
            raise e
