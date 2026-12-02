"""VulnGuard AI - Vulnerability Prioritization Routes
Calculates risk posture using a multi-factor weighting algorithm:
CVSS base score, EPSS exploit probability, ML severity, CISA KEV exploitation status,
and organizational asset criticality.
"""
import logging
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy import desc, func, case, or_

from database.models import db, Vulnerability, Prediction, AuditLog

logger = logging.getLogger(__name__)

prioritization_bp = Blueprint('prioritization', __name__)

DEFAULT_WEIGHTS = {
    'cvss': 0.30,
    'epss': 0.25,
    'ml': 0.25,
    'kev': 0.15,
    'asset': 0.05
}

SEVERITY_SCORES = {
    'CRITICAL': 1.0,
    'HIGH': 0.75,
    'MEDIUM': 0.5,
    'LOW': 0.25
}

ASSET_SCORES = {
    'Critical': 1.0,
    'High': 0.75,
    'Medium': 0.5,
    'Low': 0.25
}


def _calculate_score(vulnerability: Vulnerability, weights: dict) -> tuple:
    """
    Calculate risk_score and priority_level for a single vulnerability instance.
    """
    # 1. CVSS normalized (0.0 to 1.0)
    cvss_norm = (vulnerability.cvss_score / 10.0) if vulnerability.cvss_score is not None else 0.5

    # 2. EPSS normalized (0.0 to 1.0)
    epss_norm = float(vulnerability.epss_score) if vulnerability.epss_score is not None else 0.05

    # 3. ML Severity score (lookup latest prediction if available, else cvss_severity)
    ml_sev = ''
    latest_pred = vulnerability.predictions.order_by(Prediction.created_at.desc()).first()
    if latest_pred and latest_pred.predicted_severity:
        ml_sev = latest_pred.predicted_severity.upper()
    elif vulnerability.cvss_severity:
        ml_sev = vulnerability.cvss_severity.upper()

    ml_score = SEVERITY_SCORES.get(ml_sev, 0.5)

    # 4. KEV bonus
    kev_bonus = weights['kev'] if vulnerability.kev_status else 0.0

    # 5. Asset criticality
    asset_str = (vulnerability.asset_criticality or 'Medium').capitalize()
    asset_score = ASSET_SCORES.get(asset_str, 0.5)

    # Combined formula
    risk = (
        (weights['cvss'] * cvss_norm) +
        (weights['epss'] * epss_norm) +
        (weights['ml'] * ml_score) +
        kev_bonus +
        (weights['asset'] * asset_score)
    )

    risk_score = min(max(round(risk, 4), 0.0), 1.0)

    if risk_score >= 0.75:
        prio = 'P1'
    elif risk_score >= 0.50:
        prio = 'P2'
    elif risk_score >= 0.25:
        prio = 'P3'
    else:
        prio = 'P4'

    return risk_score, prio


@prioritization_bp.route('/priorities', methods=['GET'])
def get_priorities():
    """
    Retrieve prioritized vulnerabilities using the multi-factor scoring model.
    Query parameters:
      page: int (default 1)
      per_page: int (default 20)
      priority: filter by level ('P1', 'P2', 'P3', 'P4')
      remediation_status: filter ('Open', 'In Progress', 'Fixed', etc.)
      search: string (CVE ID, vendor, product, title)
      cvss_weight: float (default: 0.30)
      epss_weight: float (default: 0.25)
      ml_weight: float (default: 0.25)
      kev_weight: float (default: 0.15)
      asset_weight: float (default: 0.05)
    """
    try:
        page = max(1, int(request.args.get('page', 1)))
        per_page = min(100, max(1, int(request.args.get('per_page', 20))))

        priority_filter = (request.args.get('priority') or '').strip().upper()
        remediation_filter = (request.args.get('remediation_status') or '').strip()
        search = (request.args.get('search') or '').strip()

        # Parse custom weights if provided
        weights = dict(DEFAULT_WEIGHTS)
        try:
            if 'cvss_weight' in request.args:
                weights['cvss'] = float(request.args['cvss_weight'])
            if 'epss_weight' in request.args:
                weights['epss'] = float(request.args['epss_weight'])
            if 'ml_weight' in request.args:
                weights['ml'] = float(request.args['ml_weight'])
            if 'kev_weight' in request.args:
                weights['kev'] = float(request.args['kev_weight'])
            if 'asset_weight' in request.args:
                weights['asset'] = float(request.args['asset_weight'])
        except (ValueError, TypeError):
            pass

        # Check if database has vulnerabilities with missing risk_scores
        uncomputed = Vulnerability.query.filter(
            (Vulnerability.risk_score.is_(None)) | (Vulnerability.priority_level == '')
        ).limit(100).all()

        if uncomputed:
            for v in uncomputed:
                r_score, p_level = _calculate_score(v, weights)
                v.risk_score = r_score
                v.priority_level = p_level
            try:
                db.session.commit()
            except Exception:
                db.session.rollback()

        # Base query
        query = Vulnerability.query

        if search:
            query = query.filter(
                or_(
                    Vulnerability.cve_id.ilike(f"%{search}%"),
                    Vulnerability.title.ilike(f"%{search}%"),
                    Vulnerability.vendor.ilike(f"%{search}%"),
                    Vulnerability.product.ilike(f"%{search}%")
                )
            )

        if priority_filter:
            query = query.filter(Vulnerability.priority_level == priority_filter)

        if remediation_filter:
            query = query.filter(Vulnerability.remediation_status.ilike(remediation_filter))

        # Order: KEV + CRITICAL first, then risk_score descending
        kev_first = case((Vulnerability.kev_status.is_(True), 1), else_=0).desc()
        query = query.order_by(
            kev_first,
            Vulnerability.risk_score.desc().nullslast(),
            Vulnerability.cvss_score.desc().nullslast()
        )

        pagination = query.paginate(page=page, per_page=per_page, error_out=False)

        items = []
        for v in pagination.items:
            item_dict = v.to_dict()
            item_dict['sla_window'] = {
                'P1': 'Immediate (24 - 48 Hours)',
                'P2': 'High (7 Days)',
                'P3': 'Medium (30 Days)',
                'P4': 'Low (Routine Patch Cycle)'
            }.get(v.priority_level, 'Standard Cycle')
            items.append(item_dict)

        return jsonify({
            'success': True,
            'data': {
                'items': items,
                'total': pagination.total,
                'page': pagination.page,
                'per_page': pagination.per_page,
                'pages': pagination.pages,
                'has_next': pagination.has_next,
                'has_prev': pagination.has_prev,
                'active_weights': weights
            },
            'message': f'Retrieved {len(items)} prioritized vulnerabilities.'
        }), 200

    except Exception as e:
        logger.error("Error retrieving prioritized vulnerabilities: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@prioritization_bp.route('/priorities/summary', methods=['GET'])
def get_priorities_summary():
    """
    Get summary statistics for priority levels:
    counts of P1, P2, P3, P4, KEV active exploits, and average risk score.
    """
    try:
        p1 = Vulnerability.query.filter(Vulnerability.priority_level == 'P1').count()
        p2 = Vulnerability.query.filter(Vulnerability.priority_level == 'P2').count()
        p3 = Vulnerability.query.filter(Vulnerability.priority_level == 'P3').count()
        p4 = Vulnerability.query.filter(Vulnerability.priority_level == 'P4').count()
        total = Vulnerability.query.count()
        unrated = max(0, total - (p1 + p2 + p3 + p4))

        avg_risk = db.session.query(func.avg(Vulnerability.risk_score)).filter(
            Vulnerability.risk_score.isnot(None)
        ).scalar()

        kev_count = Vulnerability.query.filter(Vulnerability.kev_status.is_(True)).count()

        summary_data = {
            'total': total,
            'p1_immediate': p1,
            'p2_high': p2,
            'p3_medium': p3,
            'p4_low': p4,
            'unassigned': unrated,
            'in_cisa_kev': kev_count,
            'average_risk_score': round(float(avg_risk), 4) if avg_risk else 0.0,
            'sla_breakdown': {
                'P1': {'count': p1, 'sla': '24-48 Hours', 'target': 'Emergency Patching'},
                'P2': {'count': p2, 'sla': '7 Days', 'target': 'Next Sprint / Update'},
                'P3': {'count': p3, 'sla': '30 Days', 'target': 'Standard Maintenance'},
                'P4': {'count': p4, 'sla': 'Next Release', 'target': 'Low Priority Backlog'}
            }
        }

        return jsonify({
            'success': True,
            'data': summary_data,
            'message': 'Priority summary metrics retrieved successfully.'
        }), 200

    except Exception as e:
        logger.error("Error getting priorities summary: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@prioritization_bp.route('/priorities/<int:id>/asset', methods=['PUT'])
@jwt_required()
def update_asset_criticality(id):
    """
    Update asset criticality score for a vulnerability (Low, Medium, High, Critical)
    and immediately recalculate its risk score and priority tier.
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
        new_criticality = (data.get('asset_criticality') or '').strip().capitalize()

        if new_criticality not in ('Low', 'Medium', 'High', 'Critical'):
            return jsonify({
                'success': False,
                'data': None,
                'message': 'Invalid asset_criticality. Allowed values: Low, Medium, High, Critical.'
            }), 400

        vuln.asset_criticality = new_criticality

        # Recalculate risk score & priority
        risk_score, priority_level = _calculate_score(vuln, DEFAULT_WEIGHTS)
        vuln.risk_score = risk_score
        vuln.priority_level = priority_level

        db.session.commit()

        # Audit log
        try:
            log = AuditLog(
                user_id=user_id,
                action="ASSET_CRITICALITY_UPDATED",
                details=f"Updated asset criticality for {vuln.cve_id or vuln.id} to {new_criticality} (New Risk: {risk_score}, Priority: {priority_level})",
                ip_address=request.remote_addr or ""
            )
            db.session.add(log)
            db.session.commit()
        except Exception:
            pass

        return jsonify({
            'success': True,
            'data': vuln.to_dict(),
            'message': f'Asset criticality updated to {new_criticality}. Risk score recalculated to {risk_score} ({priority_level}).'
        }), 200

    except Exception as e:
        logger.error("Error updating asset criticality for vuln %d: %s", id, str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500
