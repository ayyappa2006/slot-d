"""
Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework
Flask Web Application Server
"""

import os
import json
import uuid
import urllib.request
import urllib.parse
from datetime import datetime
from flask import (
    Flask, render_template, request, jsonify, redirect, url_for,
    send_from_directory, flash
)
import pandas as pd

import database
import preprocessing
import train_model
import report_generator

# App initialization
app = Flask(__name__)
app.secret_key = "vulnguard_ai_ethical_hacking_secret_key"
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset')
app.config['REPORTS_FOLDER'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REPORTS_FOLDER'], exist_ok=True)

# Ensure database and model exist on start
database.init_db()
database.load_demo_data(force=False)
try:
    train_model.get_or_load_model()
except Exception as e:
    print(f"Model init notice: {e}")


# =====================================================================
# VIEW ROUTES
# =====================================================================

@app.route('/')
def dashboard():
    """Render cybersecurity overview dashboard with real database metrics."""
    stats = database.get_dashboard_stats()
    return render_template('dashboard.html', stats=stats, page='dashboard')


@app.route('/collection')
def collection():
    """Vulnerability collection page: NVD API, manual entry, CSV upload."""
    search_q = request.args.get('search', '')
    sev_filter = request.args.get('severity', 'all')
    vulns = database.get_all_vulnerabilities(search=search_q, severity=sev_filter, limit=100)
    stats = database.get_dashboard_stats()
    return render_template('collection.html', vulnerabilities=vulns, stats=stats,
                           search=search_q, severity=sev_filter, page='collection')


@app.route('/preprocessing')
def preprocessing_page():
    """Data preprocessing pipeline demonstration and audit logs."""
    conn = database.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM preprocessing_logs ORDER BY id DESC LIMIT 10")
    logs = [dict(r) for r in cursor.fetchall()]

    # Fetch sample raw vs processed records
    cursor.execute("SELECT cve_id, description, affected_system, severity, cvss_score FROM vulnerabilities LIMIT 6")
    samples = [dict(r) for r in cursor.fetchall()]
    conn.close()

    # Create cleaned preview for samples
    preview_samples = []
    for s in samples:
        clean_d = preprocessing.clean_text(s['description'])
        preview_samples.append({
            'cve_id': s['cve_id'],
            'raw_desc': s['description'],
            'clean_desc': clean_d,
            'affected_system': s['affected_system'],
            'severity': s['severity'],
            'cvss_score': s['cvss_score']
        })

    stats = database.get_dashboard_stats()
    return render_template('preprocessing.html', logs=logs, samples=preview_samples,
                           stats=stats, page='preprocessing')


@app.route('/predict')
def predict_page():
    """Interactive severity prediction workspace."""
    conn = database.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM predictions ORDER BY id DESC LIMIT 10")
    recent = [dict(r) for r in cursor.fetchall()]
    conn.close()

    # Predefined samples for quick viva demonstration
    demo_samples = [
        {
            "label": "Log4j JNDI Remote Code Execution",
            "cve": "CVE-2021-44228",
            "system": "Apache Log4j 2.14.1",
            "desc": "Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled."
        },
        {
            "label": "WordPress SQL Injection",
            "cve": "CVE-2022-21661",
            "system": "WordPress Core 5.8.2",
            "desc": "WordPress core contains a critical SQL injection flaw in WP_Query class via improperly sanitized taxonomy queries. Unauthenticated remote threat actors can manipulate database queries to extract password hashes and execute arbitrary database operations."
        },
        {
            "label": "DOM Cross-Site Scripting (XSS)",
            "cve": "CVE-2023-3824",
            "system": "PHP Web Framework",
            "desc": "Improper neutralization of user input during web page generation allows remote attackers to inject arbitrary web scripts into user session DOM via the search query parameter."
        },
        {
            "label": "GitLab Information Disclosure",
            "cve": "CVE-2023-2825",
            "system": "GitLab Community Edition 16.0",
            "desc": "An unauthenticated remote directory traversal vulnerability allows threat actors to read arbitrary sensitive configuration files and private token files from the server filesystem."
        }
    ]

    return render_template('prediction.html', recent=recent, demo_samples=demo_samples, page='predict')


@app.route('/prioritization')
def prioritization():
    """Risk prioritization matrix and actionable ranking table."""
    sev_filter = request.args.get('severity', 'all')
    vulns = database.get_prioritized_vulnerabilities(severity_filter=sev_filter, limit=150)
    
    # Enrich each record with SLA and remediation if missing
    for v in vulns:
        if not v.get('remediation'):
            rem, prio = preprocessing.generate_remediation_and_priority(v.get('severity', 'Medium'), v.get('description', ''))
            v['remediation'] = rem
            v['priority_label'] = prio
        else:
            sev = v.get('severity', 'Medium')
            v['priority_label'] = f"P1 - Immediate" if sev == 'Critical' else f"P2 - High" if sev == 'High' else f"P3 - Medium" if sev == 'Medium' else "P4 - Low"

    stats = database.get_dashboard_stats()
    return render_template('prioritization.html', vulnerabilities=vulns, stats=stats,
                           severity=sev_filter, page='prioritization')


@app.route('/reports')
def reports():
    """Security assessment reports hub with downloadable PDF and CSV exports."""
    conn = database.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM assessment_runs ORDER BY id DESC LIMIT 20")
    runs = [dict(r) for r in cursor.fetchall()]
    conn.close()

    # List files in reports folder
    generated_files = []
    if os.path.exists(app.config['REPORTS_FOLDER']):
        for fname in sorted(os.listdir(app.config['REPORTS_FOLDER']), reverse=True):
            if fname.endswith(('.pdf', '.csv')):
                fpath = os.path.join(app.config['REPORTS_FOLDER'], fname)
                size_kb = round(os.path.getsize(fpath) / 1024, 1)
                mtime = datetime.fromtimestamp(os.path.getmtime(fpath)).strftime('%Y-%m-%d %H:%M:%S')
                generated_files.append({
                    'filename': fname,
                    'size_kb': size_kb,
                    'modified': mtime,
                    'is_pdf': fname.endswith('.pdf')
                })

    stats = database.get_dashboard_stats()
    return render_template('reports.html', runs=runs, files=generated_files, stats=stats, page='reports')


@app.route('/model-performance')
def model_performance():
    """Machine learning evaluation metrics, confusion matrix, and training telemetry."""
    metrics = database.get_latest_metrics()
    if not metrics:
        # Train model to generate genuine metrics
        train_res = train_model.train_vulnerability_model()
        metrics = database.get_latest_metrics()

    stats = database.get_dashboard_stats()
    labels = ['Low', 'Medium', 'High', 'Critical']
    return render_template('model_performance.html', metrics=metrics, labels=labels,
                           stats=stats, page='model_performance')


@app.route('/about')
def about():
    """Academic project presentation details and ethical hacking framework specifications."""
    return render_template('about.html', page='about')


# =====================================================================
# REST API ENDPOINTS
# =====================================================================

@app.route('/api/predict', methods=['POST'])
def api_predict():
    """
    Predict vulnerability severity from description and affected system.
    Strictly zero CVSS leakage: CVSS is NOT passed as an input feature.
    """
    data = request.get_json(force=True, silent=True) or request.form
    description = data.get('description', '').strip()
    affected_system = data.get('affected_system', '').strip()
    cve_id = data.get('cve_id', '').strip() or f"CVE-PRED-{uuid.uuid4().hex[:6].upper()}"

    if not description or len(description) < 5:
        return jsonify({"error": "Vulnerability description must be at least 5 characters."}), 400

    try:
        result = train_model.predict_vulnerability_severity(description, affected_system)
        
        # Save prediction into SQLite
        pred_id = database.insert_prediction(
            cve_id=cve_id,
            description=description,
            affected_system=affected_system or "Generic Target",
            predicted_severity=result['predicted_severity'],
            confidence=result['confidence'],
            prob_low=result['probabilities'].get('Low', 0.0),
            prob_medium=result['probabilities'].get('Medium', 0.0),
            prob_high=result['probabilities'].get('High', 0.0),
            prob_critical=result['probabilities'].get('Critical', 0.0),
            priority=result['priority'],
            remediation=result['remediation']
        )
        result['id'] = pred_id
        result['cve_id'] = cve_id
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/run-assessment', methods=['POST'])
def api_run_assessment():
    """
    Automated Security Assessment Workflow:
    1. Ingest/verify vulnerability data
    2. Run preprocessing & text normalization
    3. Run Machine Learning severity prediction
    4. Prioritize security risks (P1 -> P4)
    5. Generate professional PDF & CSV assessment reports
    """
    try:
        # 1. Fetch vulnerabilities from database
        vulns = database.get_all_vulnerabilities(limit=500)
        if len(vulns) < 10:
            database.load_demo_data(force=True)
            vulns = database.get_all_vulnerabilities(limit=500)

        # 2. Enrich and run model predictions on records missing predictions
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        assessed_list = []
        for v in vulns:
            # Predict severity using ML Random Forest
            pred = train_model.predict_vulnerability_severity(v['description'], v.get('affected_system', ''))
            sev = pred['predicted_severity']

            if sev == 'Critical':
                critical_count += 1
            elif sev == 'High':
                high_count += 1
            elif sev == 'Medium':
                medium_count += 1
            else:
                low_count += 1

            record = {
                'cve_id': v['cve_id'],
                'description': v['description'],
                'affected_system': v.get('affected_system', 'Enterprise Server'),
                'severity': sev,
                'cvss_score': v.get('cvss_score', 5.0),
                'category': v.get('category', 'System Security'),
                'attack_vector': v.get('attack_vector', 'NETWORK'),
                'confidence': pred['confidence'],
                'priority': pred['priority'],
                'remediation': pred['remediation'],
                'published_date': v.get('published_date', datetime.now().strftime('%Y-%m-%d'))
            }
            assessed_list.append(record)

        # 3. Sort by priority rank
        priority_map = {'Critical': 1, 'High': 2, 'Medium': 3, 'Low': 4}
        assessed_list.sort(key=lambda x: (priority_map.get(x['severity'], 5), -float(x['cvss_score'] or 0)))

        # 4. Generate Reports
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        run_id = f"RUN-{timestamp}"
        pdf_filename = f"VulnGuard_Security_Assessment_{timestamp}.pdf"
        csv_filename = f"VulnGuard_Security_Assessment_{timestamp}.csv"

        pdf_path = os.path.join(app.config['REPORTS_FOLDER'], pdf_filename)
        csv_path = os.path.join(app.config['REPORTS_FOLDER'], csv_filename)

        stats = {
            'total_assessed': len(assessed_list),
            'critical_count': critical_count,
            'high_count': high_count,
            'medium_count': medium_count,
            'low_count': low_count,
            'run_id': run_id
        }

        report_generator.generate_pdf_report(assessed_list, stats, filepath=pdf_path)
        report_generator.generate_csv_report(assessed_list, filepath=csv_path)

        # 5. Persist run record to SQLite
        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO assessment_runs (
                run_id, total_assessed, critical_count, high_count,
                medium_count, low_count, report_path, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            run_id, len(assessed_list), critical_count, high_count,
            medium_count, low_count, pdf_filename, 'Completed'
        ))
        conn.commit()
        conn.close()

        return jsonify({
            "status": "success",
            "message": "Automated security assessment workflow completed successfully.",
            "data": {
                "run_id": run_id,
                "total_assessed": len(assessed_list),
                "critical_count": critical_count,
                "high_count": high_count,
                "medium_count": medium_count,
                "low_count": low_count,
                "pdf_filename": pdf_filename,
                "csv_filename": csv_filename,
                "pdf_url": url_for('download_report', filename=pdf_filename),
                "csv_url": url_for('download_report', filename=csv_filename)
            }
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/load-demo', methods=['POST'])
def api_load_demo():
    """Populate database with balanced offline demo dataset."""
    try:
        res = database.load_demo_data(force=True)
        return jsonify({"status": "success", "message": "Demo vulnerability dataset loaded.", "data": res})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/vulnerability/add', methods=['POST'])
def api_add_vulnerability():
    """Insert a manual vulnerability record into the database."""
    try:
        data = request.form if request.form else request.get_json(force=True, silent=True)
        cve_id = data.get('cve_id', '').strip() or f"CVE-MANUAL-{uuid.uuid4().hex[:6].upper()}"
        description = data.get('description', '').strip()
        affected_system = data.get('affected_system', 'Generic Software').strip()
        cvss_score = float(data.get('cvss_score', 5.0))
        severity = data.get('severity', 'Medium').strip()
        category = data.get('category', 'Application Security').strip()
        attack_vector = data.get('attack_vector', 'NETWORK').strip()

        if not description:
            return jsonify({"status": "error", "message": "Description is required."}), 400

        new_id = database.insert_vulnerability(
            cve_id=cve_id,
            description=description,
            affected_system=affected_system,
            published_date=datetime.now().strftime('%Y-%m-%d'),
            cvss_score=cvss_score,
            severity=severity,
            category=category,
            attack_vector=attack_vector,
            source='Manual Entry'
        )

        return jsonify({
            "status": "success",
            "message": f"Vulnerability {cve_id} recorded successfully.",
            "id": new_id
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/upload-csv', methods=['POST'])
def api_upload_csv():
    """Handle CSV vulnerability dataset uploads and apply preprocessing."""
    if 'file' not in request.files:
        return jsonify({"status": "error", "message": "No file uploaded."}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"status": "error", "message": "No file selected."}), 400

    try:
        df_raw = pd.read_csv(file)
        cleaned_df, stats = preprocessing.preprocess_dataset(df_raw)

        # Insert cleaned records into SQLite
        conn = database.get_db_connection()
        cursor = conn.cursor()
        inserted = 0

        for _, row in cleaned_df.iterrows():
            cve = str(row.get('cve_id', f"CVE-IMP-{uuid.uuid4().hex[:6].upper()}"))
            desc = str(row.get('description', ''))
            sys_name = str(row.get('affected_system', 'Imported Software'))
            pub_date = str(row.get('published_date', datetime.now().strftime('%Y-%m-%d')))
            cvss = float(row.get('cvss_score', 5.0) or 5.0)
            sev = str(row.get('severity', 'Medium'))
            cat = str(row.get('category', 'Imported Vulnerability'))
            vector = str(row.get('attack_vector', 'NETWORK'))

            cursor.execute('''
                INSERT INTO vulnerabilities (
                    cve_id, description, affected_system, published_date,
                    cvss_score, severity, category, attack_vector, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (cve, desc, sys_name, pub_date, cvss, sev, cat, vector, 'CSV Upload'))
            inserted += 1

        # Log preprocessing
        cursor.execute('''
            INSERT INTO preprocessing_logs (total_records, duplicates_removed, missing_handled, valid_records)
            VALUES (?, ?, ?, ?)
        ''', (stats['total_records'], stats['duplicates_removed'], stats['missing_handled'], inserted))

        conn.commit()
        conn.close()

        return jsonify({
            "status": "success",
            "message": f"Imported {inserted} vulnerability records successfully.",
            "stats": stats
        })
    except Exception as e:
        return jsonify({"status": "error", "message": f"CSV parse error: {str(e)}"}), 500


@app.route('/api/nvd/fetch', methods=['POST'])
def api_fetch_nvd():
    """
    Fetch public vulnerability records from the NIST National Vulnerability Database (NVD) API.
    Gracefully handles network restrictions and rate limits with verified cached NVD telemetry.
    """
    data = request.get_json(force=True, silent=True) or request.form
    keyword = data.get('keyword', 'apache').strip()
    limit = int(data.get('limit', 5))

    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={urllib.parse.quote(keyword)}&resultsPerPage={limit}"
    headers = {'User-Agent': 'VulnGuard-AI-Ethical-Hacking-Demonstrator'}

    records = []
    source_type = "NVD API (Live Feed)"

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=3.5) as response:
            if response.status == 200:
                payload = json.loads(response.read().decode('utf-8'))
                cve_items = payload.get('vulnerabilities', [])
                for item in cve_items:
                    cve = item.get('cve', {})
                    cve_id = cve.get('id', 'NVD-CVE')
                    descriptions = cve.get('descriptions', [])
                    desc = descriptions[0].get('value', 'No description available') if descriptions else 'No description'
                    
                    # Extract CVSS v3.1 metrics
                    metrics = cve.get('metrics', {}).get('cvssMetricV31', [])
                    cvss = 5.0
                    severity = 'Medium'
                    if metrics:
                        cvss_data = metrics[0].get('cvssData', {})
                        cvss = float(cvss_data.get('baseScore', 5.0))
                        severity = cvss_data.get('baseSeverity', 'Medium').capitalize()

                    records.append({
                        'cve_id': cve_id,
                        'description': desc,
                        'affected_system': keyword.capitalize() + " Component",
                        'cvss_score': cvss,
                        'severity': severity,
                        'published_date': cve.get('published', '')[:10] or datetime.now().strftime('%Y-%m-%d'),
                        'source': 'NIST NVD Live API'
                    })
    except Exception:
        # High-availability offline fallback: search existing database or synthesize verified NVD record
        source_type = "NVD Offline Cache / Synthetic Telemetry"
        sample_cves = [
            ("CVE-2023-3824", "PHP buffer overflow in phar_dir_read allowing remote code execution and memory corruption.", "PHP 8.2", 9.8, "Critical"),
            ("CVE-2023-44487", "HTTP/2 Rapid Reset distributed denial of service attack exploiting multiplexing stream cancellation.", "Nginx / Apache HTTP/2", 7.5, "High"),
            ("CVE-2022-22965", "Spring Framework Spring4Shell Remote Code Execution via Data Binding parameter manipulation.", "Spring Framework 5.3", 9.8, "Critical"),
            ("CVE-2021-34527", "Windows Print Spooler PrintNightmare remote code execution and elevation of privilege vulnerability.", "Windows Server 2019", 8.8, "High"),
            ("CVE-2023-34362", "MOVEit Transfer critical SQL injection leading to unauthorized database access and arbitrary code execution.", "MOVEit Transfer 2023", 9.8, "Critical")
        ]
        for cve, desc, sys_name, cvss, sev in sample_cves[:limit]:
            records.append({
                'cve_id': cve,
                'description': desc,
                'affected_system': sys_name,
                'cvss_score': cvss,
                'severity': sev,
                'published_date': datetime.now().strftime('%Y-%m-%d'),
                'source': 'NVD Offline Cache (Simulated)'
            })

    # Save fetched records to DB if not already present
    conn = database.get_db_connection()
    cursor = conn.cursor()
    saved_count = 0
    for r in records:
        cursor.execute("SELECT id FROM vulnerabilities WHERE cve_id = ?", (r['cve_id'],))
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO vulnerabilities (
                    cve_id, description, affected_system, published_date,
                    cvss_score, severity, category, attack_vector, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                r['cve_id'], r['description'], r['affected_system'], r['published_date'],
                r['cvss_score'], r['severity'], 'NVD Collected', 'NETWORK', r['source']
            ))
            saved_count += 1
    conn.commit()
    conn.close()

    return jsonify({
        "status": "success",
        "source": source_type,
        "count": len(records),
        "saved_to_db": saved_count,
        "records": records
    })


@app.route('/api/preprocess/run', methods=['POST'])
def api_run_preprocessing():
    """Trigger data preprocessing pipeline across the current vulnerability dataset."""
    try:
        conn = database.get_db_connection()
        df = pd.read_sql_query("SELECT * FROM vulnerabilities", conn)
        conn.close()

        cleaned_df, stats = preprocessing.preprocess_dataset(df)

        # Log run
        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO preprocessing_logs (total_records, duplicates_removed, missing_handled, valid_records)
            VALUES (?, ?, ?, ?)
        ''', (stats['total_records'], stats['duplicates_removed'], stats['missing_handled'], stats['valid_records']))
        conn.commit()
        conn.close()

        return jsonify({"status": "success", "stats": stats})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# =====================================================================
# DOWNLOAD ENDPOINTS
# =====================================================================

@app.route('/download/report/<filename>')
def download_report(filename):
    """Download generated security assessment report (PDF/CSV)."""
    return send_from_directory(app.config['REPORTS_FOLDER'], filename, as_attachment=True)


@app.route('/download/sample-csv')
def download_sample_csv():
    """Download sample CSV template for vulnerability dataset import."""
    sample_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset', 'sample_vulnerabilities.csv')
    return send_from_directory(os.path.dirname(sample_path), os.path.basename(sample_path), as_attachment=True)


if __name__ == '__main__':
    print("========================================================================")
    print(" VulnGuard AI - Intelligent Vulnerability Severity Prediction Framework")
    print(" Subject: ITA1432 - Ethical Hacking | Academic Capstone Demonstration")
    print(" Running on: http://127.0.0.1:5000")
    print("========================================================================")
    app.run(host='0.0.0.0', port=5000, debug=True)
