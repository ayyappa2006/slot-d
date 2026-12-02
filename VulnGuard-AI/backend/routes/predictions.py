"""VulnGuard AI - Machine Learning Predictions & Pipeline Routes
Handles vulnerability severity prediction, model training, metrics reporting,
and preprocessing pipeline execution.
"""
import json
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy import or_, desc

from database.models import (
    db,
    Prediction,
    Vulnerability,
    ModelMetrics,
    PreprocessingHistory,
    AuditLog
)
from services import ml_service

logger = logging.getLogger(__name__)

predictions_bp = Blueprint('predictions', __name__)


def _log_audit(user_id, action, details=""):
    """Helper to record audit logs."""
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
        logger.error("Audit log failed: %s", str(e))
        db.session.rollback()


@predictions_bp.route('/predict', methods=['POST'])
def predict():
    """
    Generate an AI/ML severity prediction.
    Accepts:
      - vulnerability_id: int (looks up existing DB vulnerability)
      - cve_id: string (looks up existing DB vulnerability or uses as identifier)
      - text / description / input_text: string (custom vulnerability description)
    Returns:
      predicted_severity, confidence, probabilities, risk_explanation, remediation_advice
    """
    try:
        data = request.get_json() or {}
        vuln_id = data.get('vulnerability_id')
        cve_id = (data.get('cve_id') or '').strip().upper()
        input_text = (data.get('text') or data.get('description') or data.get('input_text') or '').strip()

        vuln = None
        user_id = None

        # Check if auth header is present
        try:
            from flask_jwt_extended import verify_jwt_in_request
            verify_jwt_in_request(optional=True)
            ident = get_jwt_identity()
            if ident:
                user_id = int(ident)
        except Exception:
            pass

        # 1. Resolve vulnerability from ID or CVE
        if vuln_id:
            vuln = Vulnerability.query.get(int(vuln_id))
            if vuln:
                cve_id = vuln.cve_id or cve_id
                if not input_text:
                    input_text = f"{vuln.title}. {vuln.description} Vendor: {vuln.vendor}. Product: {vuln.product}."
        elif cve_id:
            vuln = Vulnerability.query.filter_by(cve_id=cve_id).first()
            if vuln and not input_text:
                input_text = f"{vuln.title}. {vuln.description} Vendor: {vuln.vendor}. Product: {vuln.product}."

        if not input_text:
            return jsonify({
                'success': False,
                'data': None,
                'message': 'No text description or valid vulnerability_id/cve_id provided for prediction.'
            }), 400

        # 2. Run ML prediction
        prediction_result = ml_service.predict_severity(input_text)

        predicted_severity = prediction_result['predicted_severity']
        confidence = prediction_result['confidence']
        probabilities = prediction_result['probabilities']
        risk_explanation = prediction_result['risk_explanation']
        remediation_advice = prediction_result['remediation_advice']

        # 3. Store Prediction in Database
        prediction_record = Prediction(
            vulnerability_id=vuln.id if vuln else None,
            user_id=user_id,
            cve_id=cve_id,
            input_text=input_text[:2000],
            predicted_severity=predicted_severity,
            confidence=confidence,
            probabilities=json.dumps(probabilities),
            model_name="VulnGuard-TFIDF-RandomForest",
            features_used=json.dumps({"method": "tfidf_ngram_1_2", "length": len(input_text)}),
            risk_explanation=risk_explanation,
            remediation_advice=remediation_advice
        )
        db.session.add(prediction_record)

        # Update vulnerability analyzed status
        if vuln:
            vuln.is_analyzed = True
            # If vulnerability didn't have severity assigned, sync with ML prediction
            if not vuln.cvss_severity:
                vuln.cvss_severity = predicted_severity

        db.session.commit()

        if user_id:
            _log_audit(user_id, "PREDICTION_GENERATED", f"Prediction for {cve_id or 'Custom Text'}: {predicted_severity}")

        response_data = prediction_record.to_dict()
        response_data['probabilities'] = probabilities

        return jsonify({
            'success': True,
            'data': response_data,
            'message': f'Severity predicted successfully: {predicted_severity} ({confidence*100:.1f}% confidence).'
        }), 200

    except Exception as e:
        logger.error("Prediction endpoint failed: %s", str(e))
        db.session.rollback()
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Prediction failed: {str(e)}'
        }), 500


@predictions_bp.route('/predictions', methods=['GET'])
def list_predictions():
    """
    List all generated predictions with pagination and filtering.
    Query params:
      page: int (default: 1)
      per_page: int (default: 20)
      search: string
      severity: string
    """
    try:
        page = max(1, int(request.args.get('page', 1)))
        per_page = min(100, max(1, int(request.args.get('per_page', 20))))
        search = (request.args.get('search') or '').strip()
        severity = (request.args.get('severity') or '').strip().upper()

        query = Prediction.query

        if search:
            query = query.filter(
                or_(
                    Prediction.cve_id.ilike(f"%{search}%"),
                    Prediction.input_text.ilike(f"%{search}%"),
                    Prediction.risk_explanation.ilike(f"%{search}%")
                )
            )

        if severity:
            query = query.filter(Prediction.predicted_severity == severity)

        pagination = query.order_by(Prediction.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )

        items = [p.to_dict() for p in pagination.items]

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
            'message': f'Retrieved {len(items)} predictions.'
        }), 200

    except Exception as e:
        logger.error("Error listing predictions: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@predictions_bp.route('/predictions/<int:id>', methods=['GET'])
def get_prediction(id):
    """Get single prediction record by ID."""
    try:
        pred = Prediction.query.get(id)
        if not pred:
            return jsonify({
                'success': False,
                'data': None,
                'message': f'Prediction with ID {id} not found.'
            }), 404

        pred_data = pred.to_dict()
        try:
            pred_data['probabilities'] = json.loads(pred.probabilities) if pred.probabilities else {}
        except Exception:
            pass

        return jsonify({
            'success': True,
            'data': pred_data,
            'message': 'Prediction details retrieved successfully.'
        }), 200

    except Exception as e:
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@predictions_bp.route('/ml/train', methods=['POST'])
@jwt_required()
def trigger_training():
    """
    Trigger training and evaluation of the vulnerability classification ML model.
    """
    try:
        user_id = int(get_jwt_identity())
        metrics = ml_service.train_model()

        _log_audit(user_id, "ML_MODEL_TRAIN", f"Retrained model with accuracy {metrics.get('accuracy')}")

        return jsonify({
            'success': True,
            'data': metrics,
            'message': f"Model retrained successfully. Accuracy: {metrics.get('accuracy', 0)*100:.2f}%"
        }), 200

    except Exception as e:
        logger.error("Error during ML model training: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Model training failed: {str(e)}'
        }), 500


@predictions_bp.route('/model/metrics', methods=['GET'])
def get_model_metrics():
    """
    Retrieve active ML model performance metrics from ModelMetrics table.
    """
    try:
        active_metric = ModelMetrics.query.filter_by(is_active=True).order_by(
            ModelMetrics.trained_at.desc()
        ).first()

        if not active_metric:
            # Check latest if none marked active
            active_metric = ModelMetrics.query.order_by(ModelMetrics.trained_at.desc()).first()

        if not active_metric:
            return jsonify({
                'success': True,
                'data': {
                    'model_name': 'None',
                    'accuracy': None,
                    'precision_macro': None,
                    'recall_macro': None,
                    'f1_macro': None,
                    'training_samples': 0,
                    'test_samples': 0,
                    'is_active': False,
                    'message': 'No ML model has been trained yet. Trigger training via POST /api/ml/train'
                },
                'message': 'No model metrics found. Please train a model first.'
            }), 200

        metric_dict = active_metric.to_dict()
        try:
            metric_dict['classification_report'] = json.loads(active_metric.classification_report) if active_metric.classification_report else {}
            metric_dict['confusion_matrix'] = json.loads(active_metric.confusion_matrix) if active_metric.confusion_matrix else []
        except Exception:
            pass

        return jsonify({
            'success': True,
            'data': metric_dict,
            'message': 'Model metrics retrieved successfully.'
        }), 200

    except Exception as e:
        logger.error("Error getting model metrics: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@predictions_bp.route('/preprocessing/stats', methods=['GET'])
def get_preprocessing_stats():
    """
    Return latest preprocessing statistics from PreprocessingHistory.
    """
    try:
        latest = PreprocessingHistory.query.order_by(PreprocessingHistory.run_date.desc()).first()
        if latest:
            return jsonify({
                'success': True,
                'data': latest.to_dict(),
                'message': 'Latest preprocessing statistics retrieved.'
            }), 200

        # If none recorded yet, compile current live DB readiness stats
        total = Vulnerability.query.count()
        missing_desc = Vulnerability.query.filter(
            (Vulnerability.description == '') | (Vulnerability.description.is_(None))
        ).count()
        missing_cvss = Vulnerability.query.filter(Vulnerability.cvss_score.is_(None)).count()
        valid = max(0, total - missing_desc)

        return jsonify({
            'success': True,
            'data': {
                'total_records': total,
                'duplicates_removed': 0,
                'missing_handled': missing_cvss,
                'valid_records': valid,
                'records_ready': valid,
                'status': 'idle',
                'message': 'No preprocessing job has run yet. Trigger via POST /api/preprocessing/run'
            },
            'message': 'Current data readiness stats compiled.'
        }), 200

    except Exception as e:
        logger.error("Error retrieving preprocessing stats: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': str(e)
        }), 500


@predictions_bp.route('/preprocessing/run', methods=['POST'])
@jwt_required()
def run_preprocessing():
    """
    Trigger the vulnerability data preprocessing and hygiene pipeline.
    """
    try:
        user_id = int(get_jwt_identity())
        results = ml_service.run_preprocessing_pipeline()

        _log_audit(user_id, "PREPROCESSING_RUN", f"Ran pipeline: {results.get('valid_records')} valid records ready")

        return jsonify({
            'success': True,
            'data': results,
            'message': 'Preprocessing pipeline completed successfully.'
        }), 200

    except Exception as e:
        logger.error("Preprocessing run error: %s", str(e))
        return jsonify({
            'success': False,
            'data': None,
            'message': f'Preprocessing pipeline failed: {str(e)}'
        }), 500
