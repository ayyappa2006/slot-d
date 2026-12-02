"""VulnGuard AI - Main Flask Application"""
import os
from flask import Flask
from flask_cors import CORS
from flask_jwt_extended import JWTManager
from config import Config
from database.models import db


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Ensure directories exist
    os.makedirs(app.config.get('UPLOAD_FOLDER', 'uploads'), exist_ok=True)
    os.makedirs(app.config.get('REPORT_FOLDER', 'reports'), exist_ok=True)
    os.makedirs(app.config.get('ML_MODEL_DIR', os.path.join('ml', 'model')), exist_ok=True)

    # Extensions
    CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)
    db.init_app(app)
    JWTManager(app)

    # Register blueprints
    from routes.auth import auth_bp
    from routes.dashboard import dashboard_bp
    from routes.vulnerabilities import vuln_bp
    from routes.predictions import predictions_bp
    from routes.prioritization import prioritization_bp
    from routes.reports import reports_bp

    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    app.register_blueprint(dashboard_bp, url_prefix='/api/dashboard')
    app.register_blueprint(vuln_bp, url_prefix='/api/vulnerabilities')
    app.register_blueprint(predictions_bp, url_prefix='/api')
    app.register_blueprint(prioritization_bp, url_prefix='/api')
    app.register_blueprint(reports_bp, url_prefix='/api/reports')

    # Initialize database
    from database.db_init import init_db
    init_db(app)

    @app.route('/api/health')
    def health():
        return {'status': 'ok', 'app': 'VulnGuard AI', 'version': '1.0.0'}

    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5000)
