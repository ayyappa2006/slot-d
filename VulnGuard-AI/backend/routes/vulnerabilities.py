"""VulnGuard AI - Vulnerability Management Routes
Handles vulnerability listing, pagination, filtering, searching, NVD ingestion,
CSV import/export, manual entry creation, updates, and cascading deletion.
"""
import io
import csv
import json
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, Response, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy import or_, desc, asc

from database.models import (
    db,
    Vulnerability,
    VulnerabilitySource,
    Prediction,
    AuditLog
)
from services import nvd_service, epss_service, cisa_service

logger = logging.getLogger(__name__)

vuln_bp = Blueprint('vulnerabilities', __name__)


def compute_priority(
    cvss_score: float = None,
    epss_score: float = None,
    severity: str = '',
    kev_status: bool = False,
    asset_criticality: str = 'Medium',
    weights: dict = None
) -> tuple:
    """
    Calculate normalized risk score (0.0 to 1.0) and priority level (P1-P4).
    Formula:
    risk = (cvss_w * cvss_norm) + (epss_w * epss_norm) + (ml_w * ml_score) + (kev_bonus if KEV) + (asset_w * asset_score)
    """
    w = weights or {
        'cvss': 0.30,
        'epss': 0.25,
        'ml': 0.25,
        'kev': 0.15,
        'asset': 0.05
    }

    # CVSS normalized (0.0 - 1.0)
    cvss_norm = (cvss_score / 10.0) if cvss_score is not None else 0.5

    # EPSS normalized
    epss_norm = float(epss_score) if epss_score is not None else 0.05

    # Severity score
    sev_map = {'CRITICAL': 1.0, 'HIGH': 0.75, 'MEDIUM': 0.5, 'LOW': 0.25}
    ml_score = sev_map.get((severity or '').upper(), 0.5)

    # Asset criticality score
    asset_map = {'Critical': 1.0, 'High': 0.75, 'Medium': 0.5, 'Low': 0.25}
    asset_score = asset_map.get((asset_criticality or 'Medium').capitalize(), 0.5)

    # KEV bonus
    kev_bonus = w['kev'] if kev_status else 0.0

    risk_score = (
        (w['cvss'] * cvss_norm) +
        (w['epss'] * epss_norm) +
        (w['ml'] * ml_score) +
        kev_bonus +
        (w['asset'] * asset_score)
    )

    risk_score = min(max(round(risk_score, 4), 0.0), 1.0)

    if risk_score >= 0.75:
        prio = 'P1'
    elif risk_score >= 0.50:
        prio = 'P2'
    elif risk_score >= 0.25:
        prio = 'P3'
    else:
        prio = 'P4'

    return risk_score, prio


def _log_audit(user_id, action, details=""):
    """Helper to record security audit logs."""
    try:
        log = AuditLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr or ""
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        logger.error("Failed to write audit log: %s", str(e))
        db.session.rollback()


@vuln_bp.route('/fetch', methods=['POST'])
def fetch_vulnerabilities():
    """
    Fetch latest vulnerabilities from NIST NVD API 2.0,
    enrich with EPSS and CISA KEV data, and upsert into database.
    Query / JSON params: results_per_page (default: 20), start_index (default: 0)
    """
    try:
        data = request.get_json(silent=True) or {}
        results_per_page = int(request.args.get('results_per_page') or data.get('results_per_page') or 20)
        start_index = int(request.args.get('start_index') or data.get('start_index') or 0)

        # 1. Fetch raw CVE items from NVD
        parsed_items = nvd_service.fetch_latest_vulnerabilities(
            results_per_page=results_per_page,
            start_index=start_index
        )

        if not parsed_items:
            # Record failed or empty fetch in VulnerabilitySource
            source_rec = VulnerabilitySource(
                source_name='NVD',
                records_fetched=0,
                records_new=0,
                records_updated=0,
                status='partial',
                error_message='NVD API returned no items or service was temporarily unreachable.'
            )
            db.session.add(source_rec)
            db.session.commit()

            return jsonify({
                'success': True,
                'data': {'fetched': 0, 'new': 0, 'updated': 0, 'total': Vulnerability.query.count()},
                'message': 'NVD API query executed, no new records returned at this time.'
            }), 200

        cve_ids = [item['cve_id'] for item in parsed_items if item.get('cve_id')]

        # 2. Batch EPSS enrichment
        epss_lookup = epss_service.get_epss_scores(cve_ids)

        # 3. KEV catalog check
        records_new = 0
        records_updated = 0

        for item in parsed_items:
            cve_id = item.get('cve_id')
            if not cve_id:
                continue

            # Check EPSS
            epss_data = epss_lookup.get(cve_id, {})
            epss_score = epss_data.get('epss_score')
            epss_percentile = epss_data.get('epss_percentile')

            # Check KEV
            in_kev = cisa_service.check_kev_status(cve_id)
            kev_info = cisa_service.get_kev_details(cve_id) if in_kev else {}
            kev_date_added = kev_info.get('date_added_dt') if kev_info else None
            kev_due_date = kev_info.get('due_date_dt') if kev_info else None

            # Calculate risk & priority
            risk_score, priority_level = compute_priority(
                cvss_score=item.get('cvss_score'),
                epss_score=epss_score,
                severity=item.get('cvss_severity'),
                kev_status=in_kev,
                asset_criticality='Medium'
            )

            # Check if existing in DB
            existing = Vulnerability.query.filter_by(cve_id=cve_id).first()
            if existing:
                # Update fields
                existing.title = item.get('title') or existing.title
                existing.description = item.get('description') or existing.description
                existing.vendor = item.get('vendor') or existing.vendor
                existing.product = item.get('product') or existing.product
                existing.affected_versions = item.get('affected_versions') or existing.affected_versions
                existing.cvss_score = item.get('cvss_score') if item.get('cvss_score') is not None else existing.cvss_score
                existing.cvss_severity = item.get('cvss_severity') or existing.cvss_severity
                existing.attack_vector = item.get('attack_vector') or existing.attack_vector
                existing.cwe_id = item.get('cwe_id') or existing.cwe_id
                existing.epss_score = epss_score if epss_score is not None else existing.epss_score
                existing.epss_percentile = epss_percentile if epss_percentile is not None else existing.epss_percentile
                existing.kev_status = in_kev
                if kev_date_added:
                    existing.kev_date_added = kev_date_added
                if kev_due_date:
                    existing.kev_due_date = kev_due_date
                existing.risk_score = risk_score
                existing.priority_level = priority_level
                records_updated += 1
            else:
                # Create new Vulnerability
                vuln = Vulnerability(
                    cve_id=cve_id,
                    title=item.get('title', ''),
                    description=item.get('description', ''),
                    published_date=item.get('published_date'),
                    last_modified_date=item.get('last_modified_date'),
                    vendor=item.get('vendor', ''),
                    product=item.get('product', ''),
                    affected_versions=item.get('affected_versions', ''),
                    cvss_version=item.get('cvss_version', ''),
                    cvss_score=item.get('cvss_score'),
                    cvss_severity=item.get('cvss_severity', ''),
                    attack_vector=item.get('attack_vector', ''),
                    attack_complexity=item.get('attack_complexity', ''),
                    privileges_required=item.get('privileges_required', ''),
                    user_interaction=item.get('user_interaction', ''),
                    confidentiality_impact=item.get('confidentiality_impact', ''),
                    integrity_impact=item.get('integrity_impact', ''),
                    availability_impact=item.get('availability_impact', ''),
                    cwe_id=item.get('cwe_id', ''),
                    epss_score=epss_score,
                    epss_percentile=epss_percentile,
                    kev_status=in_kev,
                    kev_date_added=kev_date_added,
                    kev_due_date=kev_due_date,
                    source='nvd',
                    source_url=item.get('source_url', ''),
                    references=item.get('references', ''),
                    risk_score=risk_score,
                    priority_level=priority_level,
                    asset_criticality='Medium'
                )
                db.session.add(vuln)
                records_new += 1

        # Record fetch transaction
        source_rec = VulnerabilitySource(
            source_name='NVD',
            records_fetched=len(parsed_items),
            records_new=records_new,
            records_updated=records_updated,
            status='success',
            details=json.dumps({'results_per_page': results_per_page, 'start_index': start_index})
        )
        db.session.add(source_rec)
        db.session.commit()

        return jsonify({
            'success': True,
            'data': {
                'fetched': len(parsed_items),
                'new': records_new,
                'updated': records_updated,
                'total': Vulnerability.query.count()
            },
            'message': f'Fetched {len(parsed_items)} records from NVD ({records_new} new, {records_updated} updated).'
        }), 200

    except Exception as e:
        logger.error("Error fetching vulnerabilities from NVD: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Error fetching vulnerabilities: {str(e)}'
        }), 500


@vuln_bp.route('/', methods=['GET'])
def list_vulnerabilities():
    """
    List vulnerabilities with pagination, searching, multi-field filtering, and sorting.
    Query params:
      page: int (default: 1)
      per_page: int (default: 20)
      search: string (matches cve_id, title, description, vendor, product)
      severity: string (CRITICAL, HIGH, MEDIUM, LOW)
      priority: string (P1, P2, P3, P4)
      kev: bool string ('true' / 'false')
      source: string ('nvd', 'manual', 'csv')
      remediation_status: string ('Open', 'In Progress', 'Fixed', 'Accepted Risk')
      sort: string ('cvss_score', 'risk_score', 'published_date', 'created_at', 'cve_id')
      order: string ('asc', 'desc')
    """
    try:
        page = max(1, int(request.args.get('page', 1)))
        per_page = min(100, max(1, int(request.args.get('per_page', 20))))

        search = (request.args.get('search') or '').strip()
        severity = (request.args.get('severity') or '').strip().upper()
        priority = (request.args.get('priority') or '').strip().upper()
        kev = request.args.get('kev')
        source = (request.args.get('source') or '').strip().lower()
        remediation_status = (request.args.get('remediation_status') or '').strip()

        sort_field = request.args.get('sort', 'created_at')
        order = request.args.get('order', 'desc').lower()

        query = Vulnerability.query

        # Apply search filter
        if search:
            search_pattern = f"%{search}%"
            query = query.filter(
                or_(
                    Vulnerability.cve_id.ilike(search_pattern),
                    Vulnerability.title.ilike(search_pattern),
                    Vulnerability.description.ilike(search_pattern),
                    Vulnerability.vendor.ilike(search_pattern),
                    Vulnerability.product.ilike(search_pattern),
                    Vulnerability.cwe_id.ilike(search_pattern)
                )
            )

        # Apply categorical filters
        if severity:
            query = query.filter(func.upper(Vulnerability.cvss_severity) == severity)

        if priority:
            query = query.filter(Vulnerability.priority_level == priority)

        if kev is not None and kev.lower() in ('true', '1'):
            query = query.filter(Vulnerability.kev_status.is_(True))
        elif kev is not None and kev.lower() in ('false', '0'):
            query = query.filter(Vulnerability.kev_status.is_(False))

        if source:
            query = query.filter(Vulnerability.source == source)

        if remediation_status:
            query = query.filter(Vulnerability.remediation_status.ilike(remediation_status))

        # Sorting
        sort_column = getattr(Vulnerability, sort_field, Vulnerability.created_at)
        if order == 'asc':
            query = query.order_by(asc(sort_column).nullslast())
        else:
            query = query.order_by(desc(sort_column).nullslast())

        # Execute pagination
        pagination = query.paginate(page=page, per_page=per_page, error_out=False)

        items = [v.to_dict() for v in pagination.items]

        return jsonify({
            'success': True,
            'data': {
                'items': items,
                'total': pagination.total,
                'page': pagination.page,
                'per_page': pagination.per_page,
                'pages': pagination.pages,
                'has_next': pagination.has_next,
                'has_prev': pagination.has_prev
            },
            'message': f'Retrieved {len(items)} vulnerabilities.'
        }), 200

    except Exception as e:
        logger.error("Error listing vulnerabilities: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/search', methods=['GET'])
def search_specific_cve():
    """
    Search specific CVE by ID: checks DB first, then falls back to live NVD API.
    If retrieved from NVD, enriches with EPSS and KEV and stores locally.
    Query: ?cve_id=CVE-2021-44228
    """
    try:
        cve_id = (request.args.get('cve_id') or '').strip().upper()
        if not cve_id:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'cve_id query parameter is required.'
            }), 400

        # Check local DB
        vuln = Vulnerability.query.filter_by(cve_id=cve_id).first()
        if vuln:
            vuln_dict = vuln.to_dict()
            vuln_dict['predictions'] = [p.to_dict() for p in vuln.predictions.all()]
            return jsonify({
                'success': True,
                'data': vuln_dict,
                'message': 'Vulnerability found in local database.'
            }), 200

        # Not in DB: Query NIST NVD live
        logger.info("CVE %s not found in DB. Querying NVD live API...", cve_id)
        nvd_item = nvd_service.search_cve(cve_id)
        if not nvd_item:
            return jsonify({
                'success': False,
                'data': None,
                'message': f'Vulnerability {cve_id} not found in local DB or NVD registry.'
            }), 404

        # Enrich with EPSS & KEV
        epss_info = epss_service.get_epss_score(cve_id) or {}
        in_kev = cisa_service.check_kev_status(cve_id)
        kev_info = cisa_service.get_kev_details(cve_id) if in_kev else {}

        risk_score, priority_level = compute_priority(
            cvss_score=nvd_item.get('cvss_score'),
            epss_score=epss_info.get('epss_score'),
            severity=nvd_item.get('cvss_severity'),
            kev_status=in_kev,
            asset_criticality='Medium'
        )

        vuln = Vulnerability(
            cve_id=cve_id,
            title=nvd_item.get('title', ''),
            description=nvd_item.get('description', ''),
            published_date=nvd_item.get('published_date'),
            last_modified_date=nvd_item.get('last_modified_date'),
            vendor=nvd_item.get('vendor', ''),
            product=nvd_item.get('product', ''),
            affected_versions=nvd_item.get('affected_versions', ''),
            cvss_version=nvd_item.get('cvss_version', ''),
            cvss_score=nvd_item.get('cvss_score'),
            cvss_severity=nvd_item.get('cvss_severity', ''),
            attack_vector=nvd_item.get('attack_vector', ''),
            attack_complexity=nvd_item.get('attack_complexity', ''),
            privileges_required=nvd_item.get('privileges_required', ''),
            user_interaction=nvd_item.get('user_interaction', ''),
            confidentiality_impact=nvd_item.get('confidentiality_impact', ''),
            integrity_impact=nvd_item.get('integrity_impact', ''),
            availability_impact=nvd_item.get('availability_impact', ''),
            cwe_id=nvd_item.get('cwe_id', ''),
            epss_score=epss_info.get('epss_score'),
            epss_percentile=epss_info.get('epss_percentile'),
            kev_status=in_kev,
            kev_date_added=kev_info.get('date_added_dt'),
            kev_due_date=kev_info.get('due_date_dt'),
            source='nvd',
            source_url=nvd_item.get('source_url', ''),
            references=nvd_item.get('references', ''),
            risk_score=risk_score,
            priority_level=priority_level,
            asset_criticality='Medium'
        )
        db.session.add(vuln)
        db.session.commit()

        vuln_dict = vuln.to_dict()
        vuln_dict['predictions'] = []

        return jsonify({
            'success': True,
            'data': vuln_dict,
            'message': 'Vulnerability fetched from NVD and saved to database.'
        }), 200

    except Exception as e:
        logger.error("Error searching CVE %s: %s", request.args.get('cve_id'), str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/<int:id>', methods=['GET'])
def get_vulnerability(id):
    """Get single vulnerability details with attached predictions."""
    try:
        vuln = Vulnerability.query.get(id)
        if not vuln:
            return jsonify({
                'success': False,
                'data': None,
                'message': f'Vulnerability with ID {id} not found.'
            }), 404

        data = vuln.to_dict()
        data['predictions'] = [p.to_dict() for p in vuln.predictions.order_by(Prediction.created_at.desc()).all()]

        return jsonify({
            'success': True,
            'data': data,
            'message': 'Vulnerability details retrieved successfully.'
        }), 200
    except Exception as e:
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/manual', methods=['POST'])
@jwt_required()
def create_manual_vulnerability():
    """
    Create a custom / internal vulnerability entry.
    Payload: title, description, vendor, product, affected_versions, cvss_score,
             cwe_id, attack_vector, notes, asset_criticality, cve_id (optional)
    """
    try:
        user_id = int(get_jwt_identity())
        data = request.get_json() or {}

        title = (data.get('title') or '').strip()
        description = (data.get('description') or '').strip()

        if not title or not description:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Title and description are required.'
            }), 400

        cve_id = (data.get('cve_id') or '').strip().upper()
        if cve_id:
            existing = Vulnerability.query.filter_by(cve_id=cve_id).first()
            if existing:
                return jsonify({
                    'success': False,
                    'data': None,
                    'message': f'Vulnerability with CVE ID {cve_id} already exists.'
                }), 409

        cvss_score = float(data['cvss_score']) if data.get('cvss_score') is not None else None
        cvss_severity = (data.get('cvss_severity') or '').strip().upper()
        if cvss_score is not None and not cvss_severity:
            if cvss_score >= 9.0:
                cvss_severity = 'CRITICAL'
            elif cvss_score >= 7.0:
                cvss_severity = 'HIGH'
            elif cvss_score >= 4.0:
                cvss_severity = 'MEDIUM'
            else:
                cvss_severity = 'LOW'

        asset_criticality = (data.get('asset_criticality') or 'Medium').capitalize()

        risk_score, priority_level = compute_priority(
            cvss_score=cvss_score,
            epss_score=None,
            severity=cvss_severity,
            kev_status=False,
            asset_criticality=asset_criticality
        )

        vuln = Vulnerability(
            cve_id=cve_id or None,
            title=title,
            description=description,
            vendor=(data.get('vendor') or '').strip(),
            product=(data.get('product') or '').strip(),
            affected_versions=(data.get('affected_versions') or '').strip(),
            cvss_score=cvss_score,
            cvss_severity=cvss_severity,
            attack_vector=(data.get('attack_vector') or '').strip(),
            attack_complexity=(data.get('attack_complexity') or '').strip(),
            privileges_required=(data.get('privileges_required') or '').strip(),
            user_interaction=(data.get('user_interaction') or '').strip(),
            confidentiality_impact=(data.get('confidentiality_impact') or '').strip(),
            integrity_impact=(data.get('integrity_impact') or '').strip(),
            availability_impact=(data.get('availability_impact') or '').strip(),
            cwe_id=(data.get('cwe_id') or '').strip().upper(),
            notes=(data.get('notes') or '').strip(),
            asset_criticality=asset_criticality,
            risk_score=risk_score,
            priority_level=priority_level,
            source='manual',
            remediation_status=(data.get('remediation_status') or 'Open'),
            remediation_notes=(data.get('remediation_notes') or '')
        )

        db.session.add(vuln)
        db.session.commit()

        _log_audit(user_id, "VULNERABILITY_CREATED_MANUAL", f"Manual vulnerability created: {title}")

        return jsonify({
            'success': True,
            'data': vuln.to_dict(),
            'message': 'Manual vulnerability created successfully.'
        }), 201

    except Exception as e:
        logger.error("Error creating manual vulnerability: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/<int:id>', methods=['PUT'])
@jwt_required()
def update_vulnerability(id):
    """
    Update vulnerability details and recalculate priority metrics if necessary.
    """
    try:
        user_id = int(get_jwt_identity())
        vuln = Vulnerability.query.get(id)
        if not vuln:
            return jsonify({
                'success': False,
                'data': None,
                'message': f'Vulnerability with ID {id} not found.'
            }), 404

        data = request.get_json() or {}

        # Updatable fields
        for field in [
            'title', 'description', 'vendor', 'product', 'affected_versions',
            'attack_vector', 'cwe_id', 'notes', 'remediation_status', 'remediation_notes'
        ]:
            if field in data:
                setattr(vuln, field, data[field])

        if 'cvss_score' in data and data['cvss_score'] is not None:
            vuln.cvss_score = float(data['cvss_score'])
            if vuln.cvss_score >= 9.0:
                vuln.cvss_severity = 'CRITICAL'
            elif vuln.cvss_score >= 7.0:
                vuln.cvss_severity = 'HIGH'
            elif vuln.cvss_score >= 4.0:
                vuln.cvss_severity = 'MEDIUM'
            else:
                vuln.cvss_severity = 'LOW'

        if 'cvss_severity' in data and data['cvss_severity']:
            vuln.cvss_severity = data['cvss_severity'].upper()

        if 'asset_criticality' in data and data['asset_criticality']:
            vuln.asset_criticality = data['asset_criticality'].capitalize()

        # Recalculate priority
        risk_score, priority_level = compute_priority(
            cvss_score=vuln.cvss_score,
            epss_score=vuln.epss_score,
            severity=vuln.cvss_severity,
            kev_status=vuln.kev_status,
            asset_criticality=vuln.asset_criticality
        )
        vuln.risk_score = risk_score
        vuln.priority_level = priority_level

        db.session.commit()
        _log_audit(user_id, "VULNERABILITY_UPDATED", f"Updated vulnerability {vuln.cve_id or vuln.id}")

        return jsonify({
            'success': True,
            'data': vuln.to_dict(),
            'message': 'Vulnerability updated successfully.'
        }), 200

    except Exception as e:
        logger.error("Error updating vulnerability %d: %s", id, str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/<int:id>', methods=['DELETE'])
@jwt_required()
def delete_vulnerability(id):
    """
    Delete vulnerability record and cascade delete associated predictions.
    """
    try:
        user_id = int(get_jwt_identity())
        vuln = Vulnerability.query.get(id)
        if not vuln:
            return jsonify({
                'success': False,
                'data': None,
                'message': f'Vulnerability with ID {id} not found.'
            }), 404

        cve_label = vuln.cve_id or f"ID {vuln.id}"

        # Delete related predictions
        Prediction.query.filter_by(vulnerability_id=vuln.id).delete()

        db.session.delete(vuln)
        db.session.commit()

        _log_audit(user_id, "VULNERABILITY_DELETED", f"Deleted vulnerability {cve_label}")

        return jsonify({
            'success': True,
            'data': None,
            'message': f'Vulnerability {cve_label} deleted successfully.'
        }), 200

    except Exception as e:
        logger.error("Error deleting vulnerability %d: %s", id, str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/upload', methods=['POST'])
@jwt_required()
def upload_csv():
    """
    Upload and parse CSV containing vulnerabilities.
    Validates structure, detects duplicates, enriches with EPSS/KEV, and bulk imports.
    """
    try:
        user_id = int(get_jwt_identity())

        if 'file' not in request.files:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'No file part in request. Use key "file" for CSV upload.'
            }), 400

        file = request.files['file']
        if not file or file.filename == '':
            return jsonify({
                'success': False,
                'data': None,
                'message': 'No selected file.'
            }), 400

        if not file.filename.lower().endswith('.csv'):
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Unsupported file type. Only .csv files are supported.'
            }), 400

        stream = io.StringIO(file.stream.read().decode('utf-8', errors='replace'), newline=None)
        reader = csv.DictReader(stream)

        # Normalize column header names
        if not reader.fieldnames:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'CSV file has no headers.'
            }), 400

        field_map = {}
        for h in reader.fieldnames:
            clean_h = h.strip().lower().replace(' ', '_').replace('-', '_')
            field_map[clean_h] = h

        imported_count = 0
        updated_count = 0
        skipped_count = 0
        errors = []

        cve_list = []
        rows_to_process = []

        for row_idx, raw_row in enumerate(reader, start=2):
            # Map columns
            row = {}
            for clean_k, orig_k in field_map.items():
                row[clean_k] = (raw_row.get(orig_k) or '').strip()

            cve_id = (row.get('cve_id') or row.get('cve') or '').strip().upper()
            title = row.get('title') or (f"{cve_id} Vulnerability" if cve_id else f"Row {row_idx}")
            desc = row.get('description') or row.get('desc') or ''

            if not cve_id and not desc:
                skipped_count += 1
                continue

            if cve_id:
                cve_list.append(cve_id)

            rows_to_process.append((cve_id, title, desc, row))

        # Batch fetch EPSS for CSV CVEs
        epss_map = epss_service.get_epss_scores(cve_list)

        for cve_id, title, desc, row in rows_to_process:
            try:
                cvss_str = row.get('cvss_score') or row.get('cvss') or row.get('score')
                cvss_score = float(cvss_str) if cvss_str else None
                cvss_severity = (row.get('cvss_severity') or row.get('severity') or '').upper()

                if cvss_score is not None and not cvss_severity:
                    if cvss_score >= 9.0:
                        cvss_severity = 'CRITICAL'
                    elif cvss_score >= 7.0:
                        cvss_severity = 'HIGH'
                    elif cvss_score >= 4.0:
                        cvss_severity = 'MEDIUM'
                    else:
                        cvss_severity = 'LOW'

                epss_info = epss_map.get(cve_id, {})
                epss_score = epss_info.get('epss_score')
                epss_perc = epss_info.get('epss_percentile')

                in_kev = cisa_service.check_kev_status(cve_id) if cve_id else False
                kev_info = cisa_service.get_kev_details(cve_id) if in_kev else {}

                asset_crit = (row.get('asset_criticality') or 'Medium').capitalize()

                risk_score, priority_level = compute_priority(
                    cvss_score=cvss_score,
                    epss_score=epss_score,
                    severity=cvss_severity,
                    kev_status=in_kev,
                    asset_criticality=asset_crit
                )

                # Check duplicate by CVE ID
                existing = Vulnerability.query.filter_by(cve_id=cve_id).first() if cve_id else None
                if existing:
                    existing.title = title or existing.title
                    existing.description = desc or existing.description
                    existing.vendor = row.get('vendor') or existing.vendor
                    existing.product = row.get('product') or existing.product
                    existing.cvss_score = cvss_score if cvss_score is not None else existing.cvss_score
                    existing.cvss_severity = cvss_severity or existing.cvss_severity
                    existing.risk_score = risk_score
                    existing.priority_level = priority_level
                    updated_count += 1
                else:
                    new_vuln = Vulnerability(
                        cve_id=cve_id or None,
                        title=title,
                        description=desc,
                        vendor=row.get('vendor', ''),
                        product=row.get('product', ''),
                        affected_versions=row.get('affected_versions', ''),
                        cvss_score=cvss_score,
                        cvss_severity=cvss_severity,
                        attack_vector=row.get('attack_vector', ''),
                        cwe_id=(row.get('cwe_id') or row.get('cwe', '')).upper(),
                        epss_score=epss_score,
                        epss_percentile=epss_perc,
                        kev_status=in_kev,
                        kev_date_added=kev_info.get('date_added_dt'),
                        kev_due_date=kev_info.get('due_date_dt'),
                        risk_score=risk_score,
                        priority_level=priority_level,
                        asset_criticality=asset_crit,
                        source='csv',
                        notes=row.get('notes', ''),
                        remediation_status=row.get('remediation_status', 'Open')
                    )
                    db.session.add(new_vuln)
                    imported_count += 1

            except Exception as row_err:
                errors.append(f"Row {cve_id or title}: {str(row_err)}")
                skipped_count += 1

        # Record in VulnerabilitySource
        v_source = VulnerabilitySource(
            source_name='CSV',
            records_fetched=len(rows_to_process),
            records_new=imported_count,
            records_updated=updated_count,
            records_skipped=skipped_count,
            status='success' if not errors else 'partial',
            details=json.dumps({'filename': file.filename, 'errors': errors[:10]})
        )
        db.session.add(v_source)
        db.session.commit()

        _log_audit(user_id, "CSV_IMPORT", f"Imported {imported_count} new, {updated_count} updated from {file.filename}")

        return jsonify({
            'success': True,
            'data': {
                'total_rows': len(rows_to_process),
                'imported': imported_count,
                'updated': updated_count,
                'skipped': skipped_count,
                'errors': errors[:20]
            },
            'message': f'CSV import completed: {imported_count} imported, {updated_count} updated, {skipped_count} skipped.'
        }), 200

    except Exception as e:
        logger.error("CSV upload processing failed: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': f'CSV upload failed: {str(e)}'
        }), 500


@vuln_bp.route('/template', methods=['GET'])
def get_csv_template():
    """Download a standard CSV template for vulnerability imports."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "cve_id", "title", "description", "vendor", "product",
        "affected_versions", "cvss_score", "cvss_severity", "cwe_id",
        "attack_vector", "asset_criticality", "remediation_status", "notes"
    ])
    writer.writerow([
        "CVE-2023-38606", "Apple WebKit Zero-Day Vulnerability",
        "An issue was addressed with improved state management allowing remote code execution.",
        "Apple", "Safari / iOS", "iOS < 16.6",
        "8.8", "HIGH", "CWE-119",
        "NETWORK", "Critical", "Open", "Identified in mobile fleet audit"
    ])

    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=vulnguard_vulnerabilities_template.csv"}
    )


@vuln_bp.route('/sources', methods=['GET'])
def get_sources_history():
    """Retrieve collection history from VulnerabilitySource table."""
    try:
        sources = VulnerabilitySource.query.order_by(
            VulnerabilitySource.fetch_date.desc()
        ).limit(50).all()

        return jsonify({
            'success': True,
            'data': [s.to_dict() for s in sources],
            'message': 'Collection sources history retrieved.'
        }), 200
    except Exception as e:
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@vuln_bp.route('/export', methods=['GET'])
def export_vulnerabilities():
    """
    Export filtered vulnerabilities to a downloadable CSV file.
    Supports same filter params: severity, priority, search.
    """
    try:
        query = Vulnerability.query

        search = (request.args.get('search') or '').strip()
        severity = (request.args.get('severity') or '').strip().upper()
        priority = (request.args.get('priority') or '').strip().upper()

        if search:
            query = query.filter(
                or_(
                    Vulnerability.cve_id.ilike(f"%{search}%"),
                    Vulnerability.title.ilike(f"%{search}%"),
                    Vulnerability.vendor.ilike(f"%{search}%"),
                    Vulnerability.product.ilike(f"%{search}%")
                )
            )
        if severity:
            query = query.filter(func.upper(Vulnerability.cvss_severity) == severity)
        if priority:
            query = query.filter(Vulnerability.priority_level == priority)

        vulns = query.order_by(Vulnerability.id.desc()).all()

        output = io.StringIO()
        fieldnames = [
            "cve_id", "title", "vendor", "product", "affected_versions",
            "cvss_score", "cvss_severity", "attack_vector", "cwe_id",
            "epss_score", "epss_percentile", "kev_status", "risk_score",
            "priority_level", "asset_criticality", "remediation_status", "created_at"
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for v in vulns:
            d = v.to_dict()
            d['kev_status'] = "YES" if d.get('kev_status') else "NO"
            writer.writerow(d)

        csv_content = output.getvalue()
        filename = f"vulnguard_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

        return Response(
            csv_content,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename={filename}"}
        )

    except Exception as e:
        logger.error("Error exporting vulnerabilities: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500
