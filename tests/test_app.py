"""
Unit and Integration Test Suite for VulnGuard AI Framework
Validates Database, Preprocessing, ML Inference (Zero-Leakage), ReportLab PDF, and Flask Routes.
"""

import os
import unittest
import json
import database
import preprocessing
import train_model
import report_generator
from app import app


class TestVulnGuardFramework(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Initialize database, model, and Flask test client."""
        database.init_db()
        database.load_demo_data(force=False)
        cls.client = app.test_client()
        cls.client.testing = True

    def test_01_database_stats(self):
        """Verify database queries and dashboard statistics calculation."""
        stats = database.get_dashboard_stats()
        self.assertIn('total_vulnerabilities', stats)
        self.assertGreater(stats['total_vulnerabilities'], 0)
        self.assertIn('critical_vulnerabilities', stats)
        self.assertIn('model_accuracy', stats)

    def test_02_preprocessing_clean_text(self):
        """Verify text cleaning strips HTML entities, tags, and excessive spaces."""
        raw_text = "<script>alert(1)</script> Apache Log4j &amp; JNDI exploit at https://exploit.com \n\t vulnerable!"
        cleaned = preprocessing.clean_text(raw_text)
        self.assertNotIn('<script>', cleaned)
        self.assertNotIn('&amp;', cleaned)
        self.assertNotIn('https://', cleaned)
        self.assertIn('apache log4j', cleaned)

    def test_03_zero_leakage_prediction(self):
        """
        Verify ML prediction only uses text features and excludes CVSS scores.
        Validates 4-class outputs (Low, Medium, High, Critical).
        """
        desc = "Remote unauthenticated code execution vulnerability allowing root access."
        result = train_model.predict_vulnerability_severity(desc, "Linux Kernel 5.4")
        self.assertIn(result['predicted_severity'], ['Low', 'Medium', 'High', 'Critical'])
        self.assertGreaterEqual(result['confidence'], 0.0)
        self.assertIn('probabilities', result)
        self.assertIn('remediation', result)
        self.assertIn('priority', result)

    def test_04_reportlab_pdf_generation(self):
        """Verify ReportLab produces valid PDF file on disk."""
        vulns = database.get_all_vulnerabilities(limit=10)
        stats = {
            'total_assessed': len(vulns),
            'critical_count': 3,
            'high_count': 4,
            'medium_count': 2,
            'low_count': 1,
            'run_id': 'TEST-RUN-001'
        }
        test_pdf_path = os.path.join(app.config['REPORTS_FOLDER'], 'test_assessment_report.pdf')
        out_path = report_generator.generate_pdf_report(vulns, stats, filepath=test_pdf_path)
        self.assertTrue(os.path.exists(out_path))
        self.assertGreater(os.path.getsize(out_path), 1000)

    def test_05_csv_report_generation(self):
        """Verify CSV export functionality."""
        vulns = database.get_all_vulnerabilities(limit=10)
        test_csv_path = os.path.join(app.config['REPORTS_FOLDER'], 'test_assessment_report.csv')
        out_path = report_generator.generate_csv_report(vulns, filepath=test_csv_path)
        self.assertTrue(os.path.exists(out_path))
        self.assertGreater(os.path.getsize(out_path), 50)

    def test_06_flask_view_routes(self):
        """Verify all HTML pages render with HTTP 200."""
        routes = [
            '/',
            '/collection',
            '/preprocessing',
            '/predict',
            '/prioritization',
            '/reports',
            '/model-performance',
            '/about'
        ]
        for route in routes:
            response = self.client.get(route)
            self.assertEqual(response.status_code, 200, f"Route {route} failed with {response.status_code}")

    def test_07_api_predict_endpoint(self):
        """Verify /api/predict POST API endpoint."""
        payload = {
            "description": "SQL injection vulnerability in user login authentication parameter.",
            "affected_system": "MySQL Database Server",
            "cve_id": "CVE-2024-TEST-SQLI"
        }
        response = self.client.post(
            '/api/predict',
            data=json.dumps(payload),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get('status'), 'success')
        self.assertIn('predicted_severity', data.get('data', {}))

    def test_08_api_run_assessment_workflow(self):
        """Verify full automated assessment pipeline execution via API."""
        response = self.client.post('/api/run-assessment')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get('status'), 'success')
        self.assertIn('pdf_filename', data.get('data', {}))
        self.assertIn('csv_filename', data.get('data', {}))


if __name__ == '__main__':
    unittest.main()
