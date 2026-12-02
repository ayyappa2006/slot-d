"""VulnGuard AI - Dashboard Routes
Provides aggregated statistics, risk posture metrics, chart distributions, and audit activity.
"""
import logging
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify
from sqlalchemy import func, desc

from database.models import (
    db,
    Vulnerability,
    Prediction,
    Report,
    AuditLog,
    VulnerabilitySource
)

logger = logging.getLogger(__name__)

dashboard_bp = Blueprint('dashboard', __name__)


@dashboard_bp.route('/stats', methods=['GET'])
def get_stats():
    """
    Get aggregated vulnerability statistics directly from database queries.
    """
    try:
        total_vulns = Vulnerability.query.count()

        # Severity breakdown
        critical_count = Vulnerability.query.filter(
            func.upper(Vulnerability.cvss_severity) == 'CRITICAL'
        ).count()
        high_count = Vulnerability.query.filter(
            func.upper(Vulnerability.cvss_severity) == 'HIGH'
        ).count()
        medium_count = Vulnerability.query.filter(
            func.upper(Vulnerability.cvss_severity) == 'MEDIUM'
        ).count()
        low_count = Vulnerability.query.filter(
            func.upper(Vulnerability.cvss_severity) == 'LOW'
        ).count()

        # Analysis status
        analyzed_count = Vulnerability.query.filter(Vulnerability.is_analyzed.is_(True)).count()
        pending_analysis = Vulnerability.query.filter(
            (Vulnerability.is_analyzed.is_(False)) | (Vulnerability.is_analyzed.is_(None))
        ).count()

        # KEV count
        kev_count = Vulnerability.query.filter(Vulnerability.kev_status.is_(True)).count()

        # Predictions and reports counts
        predictions_count = Prediction.query.count()
        reports_count = Report.query.count()

        # Priority levels
        p1_count = Vulnerability.query.filter(Vulnerability.priority_level == 'P1').count()
        p2_count = Vulnerability.query.filter(Vulnerability.priority_level == 'P2').count()
        p3_count = Vulnerability.query.filter(Vulnerability.priority_level == 'P3').count()
        p4_count = Vulnerability.query.filter(Vulnerability.priority_level == 'P4').count()

        # Average CVSS and Risk Score
        avg_cvss = db.session.query(func.avg(Vulnerability.cvss_score)).filter(
            Vulnerability.cvss_score.isnot(None)
        ).scalar()
        avg_risk = db.session.query(func.avg(Vulnerability.risk_score)).filter(
            Vulnerability.risk_score.isnot(None)
        ).scalar()

        stats_data = {
            'total_vulnerabilities': total_vulns,
            'critical_count': critical_count,
            'high_count': high_count,
            'medium_count': medium_count,
            'low_count': low_count,
            'analyzed_count': analyzed_count,
            'pending_analysis': pending_analysis,
            'kev_count': kev_count,
            'predictions_count': predictions_count,
            'reports_count': reports_count,
            'priority_p1': p1_count,
            'priority_p2': p2_count,
            'priority_p3': p3_count,
            'priority_p4': p4_count,
            'average_cvss': round(float(avg_cvss), 2) if avg_cvss else 0.0,
            'average_risk_score': round(float(avg_risk), 4) if avg_risk else 0.0,
        }

        return jsonify({
            'success': True,
            'data': stats_data,
            'message': 'Dashboard statistics retrieved successfully.'
        }), 200

    except Exception as e:
        logger.error("Error retrieving dashboard stats: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Failed to retrieve dashboard stats: {str(e)}'
        }), 500


@dashboard_bp.route('/charts', methods=['GET'])
def get_charts():
    """
    Get formatted chart datasets:
    - severity_distribution (pie)
    - collection_history by date (line)
    - priority_distribution (bar)
    - cvss_score_distribution (histogram)
    - latest 10 vulnerabilities
    - top 5 critical vulnerabilities
    - recent audit log activities
    """
    try:
        # 1. Severity Distribution
        total = Vulnerability.query.count()
        crit = Vulnerability.query.filter(func.upper(Vulnerability.cvss_severity) == 'CRITICAL').count()
        high = Vulnerability.query.filter(func.upper(Vulnerability.cvss_severity) == 'HIGH').count()
        med = Vulnerability.query.filter(func.upper(Vulnerability.cvss_severity) == 'MEDIUM').count()
        low = Vulnerability.query.filter(func.upper(Vulnerability.cvss_severity) == 'LOW').count()
        unknown = max(0, total - (crit + high + med + low))

        severity_distribution = [
            {'name': 'Critical', 'value': crit, 'color': '#dc2626'},
            {'name': 'High', 'value': high, 'color': '#ea580c'},
            {'name': 'Medium', 'value': med, 'color': '#d97706'},
            {'name': 'Low', 'value': low, 'color': '#16a34a'},
        ]
        if unknown > 0:
            severity_distribution.append({'name': 'Unrated', 'value': unknown, 'color': '#64748b'})

        # 2. Collection History by Date (last 14 days or grouped by created_at)
        history_records = VulnerabilitySource.query.order_by(
            VulnerabilitySource.fetch_date.asc()
        ).limit(30).all()

        collection_history = []
        if history_records:
            for s in history_records:
                d_str = s.fetch_date.strftime('%Y-%m-%d') if s.fetch_date else 'Unknown'
                collection_history.append({
                    'date': d_str,
                    'fetched': s.records_fetched,
                    'new': s.records_new,
                    'source': s.source_name
                })
        else:
            # Fallback to date grouping from Vulnerability table
            daily_counts = db.session.query(
                func.date(Vulnerability.created_at).label('date'),
                func.count(Vulnerability.id).label('count')
            ).group_by(func.date(Vulnerability.created_at)).order_by('date').limit(14).all()

            for d, c in daily_counts:
                collection_history.append({
                    'date': str(d),
                    'fetched': c,
                    'new': c,
                    'source': 'Vulnerabilities'
                })

        # 3. Priority Distribution
        p1 = Vulnerability.query.filter(Vulnerability.priority_level == 'P1').count()
        p2 = Vulnerability.query.filter(Vulnerability.priority_level == 'P2').count()
        p3 = Vulnerability.query.filter(Vulnerability.priority_level == 'P3').count()
        p4 = Vulnerability.query.filter(Vulnerability.priority_level == 'P4').count()
        unassigned = Vulnerability.query.filter(
            (Vulnerability.priority_level == '') | (Vulnerability.priority_level.is_(None))
        ).count()

        priority_distribution = [
            {'priority': 'P1 (Immediate)', 'count': p1, 'color': '#dc2626'},
            {'priority': 'P2 (High)', 'count': p2, 'color': '#ea580c'},
            {'priority': 'P3 (Medium)', 'count': p3, 'color': '#d97706'},
            {'priority': 'P4 (Low)', 'count': p4, 'color': '#16a34a'},
        ]
        if unassigned > 0:
            priority_distribution.append({'priority': 'Unassigned', 'count': unassigned, 'color': '#94a3b8'})

        # 4. CVSS Score Distribution
        b_0_2 = Vulnerability.query.filter(Vulnerability.cvss_score >= 0.0, Vulnerability.cvss_score < 2.0).count()
        b_2_4 = Vulnerability.query.filter(Vulnerability.cvss_score >= 2.0, Vulnerability.cvss_score < 4.0).count()
        b_4_7 = Vulnerability.query.filter(Vulnerability.cvss_score >= 4.0, Vulnerability.cvss_score < 7.0).count()
        b_7_9 = Vulnerability.query.filter(Vulnerability.cvss_score >= 7.0, Vulnerability.cvss_score < 9.0).count()
        b_9_10 = Vulnerability.query.filter(Vulnerability.cvss_score >= 9.0, Vulnerability.cvss_score <= 10.0).count()

        cvss_score_distribution = [
            {'range': '0.0 - 1.9 (None/Low)', 'count': b_0_2},
            {'range': '2.0 - 3.9 (Low)', 'count': b_2_4},
            {'range': '4.0 - 6.9 (Medium)', 'count': b_4_7},
            {'range': '7.0 - 8.9 (High)', 'count': b_7_9},
            {'range': '9.0 - 10.0 (Critical)', 'count': b_9_10},
        ]

        # 5. Latest 10 Vulnerabilities
        latest_items = Vulnerability.query.order_by(
            Vulnerability.created_at.desc(),
            Vulnerability.id.desc()
        ).limit(10).all()
        latest_vulns = [item.to_dict() for item in latest_items]

        # 6. Top 5 Critical Vulnerabilities
        top_crit_items = Vulnerability.query.filter(
            (func.upper(Vulnerability.cvss_severity) == 'CRITICAL') |
            (Vulnerability.cvss_score >= 9.0) |
            (Vulnerability.kev_status.is_(True))
        ).order_by(
            Vulnerability.cvss_score.desc().nullslast(),
            Vulnerability.risk_score.desc().nullslast()
        ).limit(5).all()

        # If none matched filter, get top 5 highest cvss
        if not top_crit_items:
            top_crit_items = Vulnerability.query.order_by(
                Vulnerability.cvss_score.desc().nullslast()
            ).limit(5).all()

        top_critical = [item.to_dict() for item in top_crit_items]

        # 7. Recent Activity from Audit Logs
        recent_logs = AuditLog.query.order_by(
            AuditLog.created_at.desc()
        ).limit(10).all()

        recent_activity = []
        for log in recent_logs:
            recent_activity.append({
                'id': log.id,
                'user_id': log.user_id,
                'action': log.action,
                'details': log.details,
                'ip_address': log.ip_address,
                'created_at': log.created_at.isoformat() if log.created_at else None
            })

        charts_data = {
            'severity_distribution': severity_distribution,
            'collection_history': collection_history,
            'priority_distribution': priority_distribution,
            'cvss_score_distribution': cvss_score_distribution,
            'latest_vulnerabilities': latest_vulns,
            'top_critical_vulnerabilities': top_critical,
            'recent_activity': recent_activity
        }

        return jsonify({
            'success': True,
            'data': charts_data,
            'message': 'Dashboard charts data retrieved successfully.'
        }), 200

    except Exception as e:
        logger.error("Error generating dashboard charts: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Failed to generate dashboard charts: {str(e)}'
        }), 500
