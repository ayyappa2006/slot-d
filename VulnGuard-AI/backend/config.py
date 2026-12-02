"""VulnGuard AI - Configuration Module"""
import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Base configuration."""
    SECRET_KEY = os.getenv('SECRET_KEY', 'vulnguard-dev-secret-key-change-in-production')
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', 'sqlite:///vulnguard.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # JWT
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY', 'vulnguard-jwt-secret-change-in-production')
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=24)

    # NVD API
    NVD_API_KEY = os.getenv('NVD_API_KEY', '')
    NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

    # EPSS API
    EPSS_BASE_URL = 'https://api.first.org/data/v1/epss'

    # CISA KEV
    CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

    # File uploads
    UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
    REPORT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
    ALLOWED_EXTENSIONS = {'csv'}

    # ML Model paths
    ML_MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ml', 'model')
    ML_MODEL_PATH = os.path.join(ML_MODEL_DIR, 'model.pkl')
    ML_VECTORIZER_PATH = os.path.join(ML_MODEL_DIR, 'vectorizer.pkl')
    ML_METRICS_PATH = os.path.join(ML_MODEL_DIR, 'metrics.json')

    # Email (optional)
    MAIL_SERVER = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
    MAIL_PORT = int(os.getenv('MAIL_PORT', 587))
    MAIL_USE_TLS = os.getenv('MAIL_USE_TLS', 'True').lower() == 'true'
    MAIL_USERNAME = os.getenv('MAIL_USERNAME', '')
    MAIL_PASSWORD = os.getenv('MAIL_PASSWORD', '')
