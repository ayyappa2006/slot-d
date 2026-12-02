"""VulnGuard AI - Report Routes Blueprint"""
import os
import uuid
import json
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, send_file, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity

from database.models import db, Report, Vulnerability, Prediction, User, AuditLog
from services.report_service import generate_report

reports_bp = Blueprint('reports', __name__)


@reports_bp.route('/', methods=['GET'])
@jwt_required(optional=True)
def list_reports():
    """List all generated reports with sorting and pagination."""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        report_type = request.args.get('report_type')
        file_format = request.args.get('format')

        query = Report.query
        if report_type:
            query = query.filter_by(report_type=report_type)
        if file_format:
            query = query.filter_by(file_format=file_format.lower())

        query = query.order_by(Report.created_at.desc())
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)

        return jsonify({
            'success': True,
            'data': [r.to_dict() for r in paginated.items],
            'pagination': {
                'total': paginated.total,
                'page': paginated.page,
                'pages': paginated.pages,
                'per_page': paginated.per_page
            }
        }), 200
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@reports_bp.route('/generate', methods=['POST'])
@jwt_required(optional=True)
def create_report():
    """
    Generate a new security report.
    Body:
    - report_type: 'individual' | 'full_assessment' | 'severity_summary' | 'priority' | 'remediation' | 'prediction_history'
    - format: 'pdf' | 'excel' | 'csv'
    - vulnerability_id: (optional, required for individual)
    - title: (optional)
    """
    try:
        body = request.get_json() or {}
        report_type = body.get('report_type', 'full_assessment')
        file_format = (body.get('format') or 'pdf').lower()
        vuln_id = body.get('vulnerability_id')
        custom_title = body.get('title')

        current_user_id = get_jwt_identity()

        # Build data payload
        data = {
            'report_id': f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}",
            'title': custom_title or f"VulnGuard AI {report_type.replace('_', ' ').title()} Report",
            'generated_at': datetime.now(timezone.utc).isoformat()
        }

        if report_type == 'individual':
            if not vuln_id:
                return jsonify({'success': False, 'message': 'vulnerability_id is required for individual report'}), 400
            v = Vulnerability.query.get(vuln_id)
            if not v:
                return jsonify({'success': False, 'message': 'Vulnerability not found'}), 404
            data['vulnerability'] = v.to_dict()
            data['title'] = custom_title or f"Vulnerability Assessment: {v.cve_id or v.title}"
        elif report_type == 'prediction_history':
            predictions = Prediction.query.order_by(Prediction.created_at.desc()).limit(200).all()
            data['predictions'] = [p.to_dict() for p in predictions]
        else:
            vulns = Vulnerability.query.order_by(
                Vulnerability.risk_score.desc().nullslast(),
                Vulnerability.cvss_score.desc().nullslast()
            ).all()
            data['vulnerabilities'] = [v.to_dict() for v in vulns]

        # File target
        ext = 'xlsx' if file_format in ('excel', 'xlsx') else file_format
        filename = f"{report_type}_{uuid.uuid4().hex[:8]}.{ext}"
        reports_dir = current_app.config.get('REPORT_FOLDER', 'reports')
        os.makedirs(reports_dir, exist_ok=True)
        filepath = os.path.join(reports_dir, filename)

        # Generate report file
        file_size = generate_report(report_type, file_format, data, filepath)

        # Save record in database
        report_record = Report(
            user_id=int(current_user_id) if current_user_id and str(current_user_id).isdigit() else None,
            report_type=report_type,
            title=data['title'],
            file_format=file_format,
            file_path=filepath,
            file_size=file_size,
            parameters=json.dumps(body)
        )
        db.session.add(report_record)
        db.session.commit()

        # Audit log
        try:
            log = AuditLog(
                user_id=report_record.user_id,
                action='GENERATE_REPORT',
                details=f"Generated {report_type} report ({file_format.upper()}) ID #{report_record.id}",
                ip_address=request.remote_addr or ''
            )
            db.session.add(log)
            db.session.commit()
        except Exception:
            pass

        return jsonify({
            'success': True,
            'message': 'Report generated successfully',
            'data': report_record.to_dict()
        }), 201

    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)}), 500


@reports_bp.route('/<int:report_id>/download', methods=['GET'])
def download_report_file(report_id):
    """Download a generated report file."""
    try:
        report = Report.query.get(report_id)
        if not report:
            return jsonify({'success': False, 'message': 'Report not found'}), 404

        if not os.path.exists(report.file_path):
            return jsonify({'success': False, 'message': 'Report file does not exist on disk'}), 404

        mime_types = {
            'pdf': 'application/pdf',
            'excel': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            'csv': 'text/csv'
        }
        mime = mime_types.get(report.file_format.lower(), 'application/octet-stream')
        download_name = f"{report.title.replace(' ', '_')}.{report.file_format}"

        return send_file(
            report.file_path,
            mimetype=mime,
            as_attachment=True,
            download_name=download_name
        )
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@reports_bp.route('/<int:report_id>', methods=['DELETE'])
@jwt_required(optional=True)
def delete_report(report_id):
    """Delete a report record and its file."""
    try:
        report = Report.query.get(report_id)
        if not report:
            return jsonify({'success': False, 'message': 'Report not found'}), 404

        if report.file_path and os.path.exists(report.file_path):
            try:
                os.remove(report.file_path)
            except OSError:
                pass

        db.session.delete(report)
        db.session.commit()

        return jsonify({'success': True, 'message': 'Report deleted successfully'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)}), 500
