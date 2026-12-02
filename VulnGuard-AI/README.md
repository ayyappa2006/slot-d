# VulnGuard AI 🛡️
## Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework

> **Final-Year B.Tech Computer Science and Engineering Capstone Project**  
> An interactive, modern cybersecurity prototype demonstrating vulnerability data collection, AI severity prediction, risk prioritization, and automated security assessment report generation.

---

## 🚀 Live Demo Access

The sample website is **running locally right now**:
👉 **[http://localhost:3000](http://localhost:3000)**

### 🔑 Instant 1-Click Login:
1. Open **[http://localhost:3000](http://localhost:3000)**
2. Click the purple **"Instant Demo Login (1-Click Access)"** button, or enter any demo email and password!

---

## ⚡ How to Start the Website (When Restarting PC)

Open PowerShell and run:

```powershell
cd "c:\Users\HP\OneDrive\project\Vulnerability ai\VulnGuard-AI\frontend"
npm run dev
```

Open your browser to: **http://localhost:3000**

*(No backend or database setup needed — everything is self-contained with realistic sample cybersecurity data and state management!)*

---

## 📋 Complete Project Navigation (10 Sections)

| # | Page / Module | Features & Capabilities |
|---|---|---|
| **1** | **Dashboard** | Displays the exact required stats: **1,250 Total**, **185 Critical**, **420 High**, **385 Medium**, **260 Low**, **980 Analyzed**. Interactive Severity Pie Chart, Analysis Comparison Bar Chart, Top Critical table, and Recent Activity feed. |
| **2** | **Vulnerability Collection** *(Module 1)* | **Option A (Search CVE)**: Live lookup for `CVE-2021-44228`, `CVE-2023-34362`, `CVE-2021-34527`, and `CVE-2017-0144`.<br>**Option B (Manual Entry)**: Functional form with CVSS slider to add custom pentest findings to state.<br>**Option C (CSV Upload)**: Drag-and-drop CSV validation + sample CSV template download.<br>**Fetch Feeds Button**: Simulated live NVD/CISA KEV ingestion. |
| **3** | **AI Severity Prediction** *(Module 2)* | Select sample vulnerability, enter CVE ID, or paste description. Click **PREDICT SEVERITY** to see simulated Machine Learning classification into **LOW (Green)**, **MEDIUM (Yellow)**, **HIGH (Orange)**, or **CRITICAL (Red)**, graphical confidence percentage, class probabilities, risk explanation, and remediation actions. |
| **4** | **Vulnerability Management** | Complete sample vulnerability table with Search, Severity filters, Status filters, Sorting, **View Details Modal**, **Analyze with AI Model**, and **Delete Records** from session state. |
| **5** | **Risk Prioritization** *(Module 3)* | P1 (Immediate), P2 (High), P3 (Medium), P4 (Low) ranking table with risk score progress bars, severity filters, and triage distribution bar chart. |
| **6** | **Remediation** | Countermeasure guidance for selected vulnerabilities: Apply security patches, upgrade software, restrict network access, disable unnecessary services, monitor suspicious activity, and verify configurations. |
| **7** | **Report Generation** | Generate **Individual**, **Complete Assessment**, **Severity Summary**, or **Prioritized** reports with working client-side downloads in **PDF**, **CSV**, and **Excel (.xlsx)**. |
| **8** | **About Project** | Official capstone documentation: Project Title, Project Description, 3 Core Modules, and Technologies Used. |
| **9** | **Settings** | Simulated API connector parameters and a **"Reset Sample Dataset"** button to restore initial benchmark data at any time. |
| **10** | **Logout** | Safely signs out of the session and returns to the login screen. |

---

## 🎨 Enterprise Cybersecurity Design System
- **Theme**: Dark navy & black (`#070b14` and `#0c1222`)
- **Highlights**: Electric Blue (`#3b82f6`) & Cyan (`#06b6d4`)
- **Accents**: Neon Purple (`#8b5cf6`)
- **Severity Colors**:
  - `CRITICAL` ➔ Red (`#ef4444`)
  - `HIGH` ➔ Orange (`#f97316`)
  - `MEDIUM` ➔ Yellow (`#eab308`)
  - `LOW` ➔ Emerald Green (`#10b981`)
- **Icons**: Lucide Icons
- **Visuals**: Chart.js Interactive Canvas Charts
