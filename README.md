# VulnGuard AI: Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework

[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask%203.0-lightgrey.svg)](https://palletsprojects.com/p/flask/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Random%20Forest%20%2B%20TF--IDF-orange.svg)](https://scikit-learn.org/)
[![ReportLab](https://img.shields.io/badge/Reports-ReportLab%20PDF-red.svg)](https://www.reportlab.com/)
[![Database](https://img.shields.io/badge/Database-SQLite3-green.svg)](https://sqlite.org/)

An end-to-end, defensive cybersecurity machine learning platform engineered for vulnerability triage, automated severity classification (Low, Medium, High, Critical), SLA-aligned risk prioritization, and executive security assessment reporting.

Developed for **Final Year Capstone Project Demonstration** in **Subject: ITA1432 - Ethical Hacking**.

---

## 🎓 Academic Presentation Information

- **Project Title:** Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework
- **Subject / Course Code:** ITA1432 - Ethical Hacking
- **Department:** Computer Science & Engineering
- **Faculty Guide:** **Dr. Nagarajan Babu**
- **Presented By:**
  1. **G. Ayyappa Venkata Sai** (Reg No: **192372111**)
  2. **N. Murali Sai** (Reg No: **192372309**)
  3. **N. Srikanth** (Reg No: **192411139**)

---

## 🛡️ Key Features & Capabilities

1. **Vulnerability Data Ingestion:**
   - Live query from the **NIST National Vulnerability Database (NVD)** API with automatic offline caching for high availability during presentations.
   - Bulk CSV scan report upload with automatic column validation.
   - Built-in **140-record balanced offline demo dataset** spanning SQLi, RCE, XSS, SSRF, Deserialization, Broken Access Control, and Information Disclosure.

2. **Zero-Leakage Data Preprocessing:**
   - Automated text normalization (HTML entity decoding, regex-based tag and URL stripping, whitespace normalization).
   - Deduplication and missing value imputation.
   - **Zero CVSS Data Leakage:** CVSS scores and actual labels are strictly excluded from machine learning input features.

3. **Machine Learning Severity Classification:**
   - **Algorithm:** Random Forest Classifier (150 estimators, balanced class weights, max_depth=16) with TF-IDF unigram & bigram feature representations.
   - Classifies vulnerabilities into four standard severity tiers:
     - 🔴 **Critical** (Red)
     - 🟠 **High** (Orange)
     - 🟡 **Medium** (Yellow)
     - 🟢 **Low** (Green)
   - Real-time probability distributions across all 4 classes with confidence scores.

4. **Multi-Factor Risk Prioritization & SLAs:**
   - **P1 - Immediate:** 24-Hour SLA (RCE, Remote SQLi, Zero-day bypasses)
   - **P2 - High:** 72-Hour SLA (Privilege Escalation, Authentication Bypasses)
   - **P3 - Medium:** 14-Day SLA (Cross-Site Scripting, Sensitive Data Exposure)
   - **P4 - Low:** Scheduled Maintenance (Hardening, Deprecated Ciphers)

5. **Automated Security Assessment & Reporting:**
   - One-click workflow: Ingestion → Preprocessing → ML Inference → Priority Ranking → Report Generation.
   - **Executive PDF Assessment Reports** built with **ReportLab** featuring project headers, severity distribution tables, prioritized CVE findings, and student/guide presentation sign-offs.
   - **Standard CSV Exports** (UTF-8-BOM) for auditing in SIEM tools.

6. **Genuine Machine Learning Evaluation:**
   - Multi-class evaluation displaying genuine Accuracy, Precision (Macro), Recall (Macro), and F1-Score.
   - Real **4x4 Confusion Matrix** and per-class Scikit-Learn classification reports.

---

## 🚀 Quick Start & How to Run

### 1. Requirements
- Python 3.10+ (tested on Python 3.11.9)
- All required libraries are defined in `requirements.txt`:
  ```bash
  pip install -r requirements.txt
  ```

### 2. Run the Application
Start the Flask server:
```bash
python app.py
```

Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

### 3. Run the Unit & Integration Test Suite
To verify all backend routines, database queries, ML inference, and report generators:
```bash
python -m unittest tests/test_app.py
```
*(All 8 tests validate database, preprocessing, zero-leakage ML model, PDF/CSV generation, and all Flask endpoints)*

---

## 📋 5-Minute College Viva / Presentation Walkthrough Script

Follow these steps during your presentation to Dr. Nagarajan Babu and the viva examiners:

| Minute | Screen / Tab | Action & Speaking Script |
|---|---|---|
| **0:00 - 1:00** | **About Project (`/about`)** | Introduce the team members (**Ayyappa Venkata Sai - 192372111**, **Murali Sai - 192372309**, **Srikanth - 192411139**) and guide **Dr. Nagarajan Babu**. Explain the motivation: traditional CVSS scoring requires slow manual analyst review; VulnGuard AI uses NLP + Random Forest to automatically classify severities and enforce SLAs directly from technical descriptions. |
| **1:00 - 1:45** | **Dashboard (`/`)** | Showcase real-time posture metrics: Total Vulnerabilities, Critical count, High count, Model Accuracy (80.0%), and the Chart.js doughnut chart showing severity distribution. Point out that all data is dynamically loaded from SQLite. |
| **1:45 - 2:30** | **Data Collection (`/collection`)** | Explain the three ingestion options: Option A (NVD API fetch with cached fallback), Option B (Manual CVE Entry), Option C (CSV upload). Click **"Load Offline Demo Dataset"** or search a CVE to show instant database updates. |
| **2:30 - 3:15** | **Data Preprocessing (`/preprocessing`)** | Explain the 4-stage pipeline. Highlight the side-by-side comparison table showing how raw noisy HTML descriptions are transformed into clean tokens. Emphasize that CVSS scores are strictly excluded to avoid data leakage. |
| **3:15 - 4:00** | **Severity Prediction (`/predict`)** | Click on one of the **Quick Viva Samples** (e.g. *"Log4j JNDI Remote Code Execution"* or *"WordPress SQL Injection"*). Click **"PREDICT SEVERITY"**. Point out the classified badge (CRITICAL), the 90%+ confidence score, the 4-class probability breakdown, and the tailored remediation steps. |
| **4:00 - 4:30** | **Risk Prioritization (`/prioritization`)** | Show how findings are ranked from P1 (24h SLA) to P4 (Scheduled). Filter by "Critical (P1)" to display high-risk attack vectors. |
| **4:30 - 5:00** | **Automated Assessment & Reports (`/reports`)** | Click **"Run Automated Security Assessment"** from the top navbar. Watch the 5-stage progress animation execute. Once finished, click **"Download PDF Report"** and open the generated ReportLab PDF to display the executive report and guide/student sign-offs. |

---

## 🗂️ Project Directory Structure

```
Vulnerability ai/
├── app.py                      # Flask Application Server (Routes & API Endpoints)
├── database.py                 # SQLite ORM & Storage Manager
├── preprocessing.py            # Text Cleaning, Normalization & Remediation Mapping
├── train_model.py              # ML Training (TF-IDF + Random Forest Classifier)
├── report_generator.py         # ReportLab Executive PDF & CSV Report Generator
├── requirements.txt            # Python Dependencies
├── vulnerabilities.db          # SQLite3 Database
├── dataset/
│   └── sample_vulnerabilities.csv # 140 Balanced Vulnerabilities
├── models/
│   ├── rf_model.joblib         # Serialized Random Forest Model
│   └── tfidf_vectorizer.joblib # Serialized TF-IDF Vectorizer
├── reports/                    # Generated PDF & CSV Assessment Reports
├── templates/
│   ├── base.html               # Common Dark Cyber Layout & Sidebar
│   ├── dashboard.html          # Dashboard with Chart.js & Stat Cards
│   ├── collection.html         # NVD API, CSV Upload & Manual Entry
│   ├── preprocessing.html      # Transformation Pipeline & Audit Logs
│   ├── prediction.html         # Interactive ML Inference Workspace
│   ├── prioritization.html     # P1-P4 Risk Ranking Matrix
│   ├── reports.html            # Report Download Hub & Assessment Trigger
│   ├── model_performance.html  # Evaluation Metrics, Confusion Matrix
│   └── about.html              # Capstone Credentials, Guide & Presenters
├── static/
│   ├── css/style.css           # Custom Cybersecurity Dark Theme
│   └── js/main.js              # Chart.js, AJAX Handlers, Assessment Workflow
└── tests/
    └── test_app.py             # 8 Comprehensive Unit & Integration Tests
```

---

## 🔒 Ethical Hacking Academic Standards Aligned

- **NIST SP 800-30:** Risk Management Guide for Information Technology Systems
- **CVSS v3.1:** Common Vulnerability Scoring System metrics
- **OWASP Top 10:** Injection, Broken Access Control, Security Misconfiguration, Cryptographic Failures
- **MITRE ATT&CK:** Initial Access & Execution vectors
