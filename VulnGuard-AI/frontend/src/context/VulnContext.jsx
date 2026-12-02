import React, { createContext, useContext, useState, useEffect } from 'react';
import { INITIAL_VULNERABILITIES, INITIAL_ACTIVITY, FEATURED_CVES } from '../data/sampleData';

const VulnContext = createContext();

export const VulnProvider = ({ children }) => {
  // Authentication state
  const [isAuthenticated, setIsAuthenticated] = useState(() => {
    return localStorage.getItem('vulnguard_demo_auth') === 'true';
  });

  const [currentUser, setCurrentUser] = useState(() => {
    const saved = localStorage.getItem('vulnguard_demo_user');
    return saved ? JSON.parse(saved) : { username: 'SecAnalyst', email: 'analyst@vulnguard.security', role: 'Security Analyst' };
  });

  // Master Vulnerabilities list
  const [vulnerabilities, setVulnerabilities] = useState(() => {
    const saved = localStorage.getItem('vulnguard_vulnerabilities');
    return saved ? JSON.parse(saved) : INITIAL_VULNERABILITIES;
  });

  // Recent activity logs
  const [activity, setActivity] = useState(() => {
    const saved = localStorage.getItem('vulnguard_activity');
    return saved ? JSON.parse(saved) : INITIAL_ACTIVITY;
  });

  // Prediction History
  const [predictions, setPredictions] = useState(() => {
    const saved = localStorage.getItem('vulnguard_predictions');
    return saved ? JSON.parse(saved) : [
      {
        id: 1,
        cve_id: "CVE-2021-44228",
        input_text: "Apache Log4j2 JNDI features do not protect against LDAP remote code execution...",
        predicted_severity: "CRITICAL",
        confidence: 0.942,
        probabilities: { CRITICAL: 0.942, HIGH: 0.038, MEDIUM: 0.012, LOW: 0.008 },
        created_at: new Date(Date.now() - 3600000).toISOString(),
        model_name: "TF-IDF + LogisticRegression"
      },
      {
        id: 2,
        cve_id: "CVE-2023-34362",
        input_text: "SQL injection vulnerability in MOVEit Transfer web application database handler...",
        predicted_severity: "CRITICAL",
        confidence: 0.915,
        probabilities: { CRITICAL: 0.915, HIGH: 0.052, MEDIUM: 0.021, LOW: 0.012 },
        created_at: new Date(Date.now() - 7200000).toISOString(),
        model_name: "TF-IDF + LogisticRegression"
      }
    ];
  });

  // Generated Reports
  const [reports, setReports] = useState(() => {
    const saved = localStorage.getItem('vulnguard_reports');
    return saved ? JSON.parse(saved) : [
      {
        id: "RPT-2024-001",
        title: "Executive Vulnerability Assessment Report",
        type: "Full Assessment",
        format: "pdf",
        date: new Date(Date.now() - 86400000).toISOString(),
        size: "148 KB",
        records: 1250
      },
      {
        id: "RPT-2024-002",
        title: "P1 Critical Triage Action Schedule",
        type: "Prioritized",
        format: "xlsx",
        date: new Date(Date.now() - 43200000).toISOString(),
        size: "42 KB",
        records: 185
      }
    ];
  });

  // Save to localStorage
  useEffect(() => {
    localStorage.setItem('vulnguard_vulnerabilities', JSON.stringify(vulnerabilities));
  }, [vulnerabilities]);

  useEffect(() => {
    localStorage.setItem('vulnguard_activity', JSON.stringify(activity));
  }, [activity]);

  useEffect(() => {
    localStorage.setItem('vulnguard_predictions', JSON.stringify(predictions));
  }, [predictions]);

  useEffect(() => {
    localStorage.setItem('vulnguard_reports', JSON.stringify(reports));
  }, [reports]);

  // Dynamic / Required exact statistics for demo capstone presentation
  // Base numbers requested: Total: 1,250 | Critical: 185 | High: 420 | Medium: 385 | Low: 260 | Analyzed: 980
  const addedCount = vulnerabilities.length - INITIAL_VULNERABILITIES.length;
  const stats = {
    total: 1250 + addedCount,
    critical: 185 + vulnerabilities.filter(v => v.id > 100 && v.cvss_severity === 'CRITICAL').length,
    high: 420 + vulnerabilities.filter(v => v.id > 100 && v.cvss_severity === 'HIGH').length,
    medium: 385 + vulnerabilities.filter(v => v.id > 100 && v.cvss_severity === 'MEDIUM').length,
    low: 260 + vulnerabilities.filter(v => v.id > 100 && v.cvss_severity === 'LOW').length,
    analyzed: 980 + predictions.length - 2,
    kevCount: vulnerabilities.filter(v => v.is_cisa_kev).length + 42
  };

  // Auth actions
  const login = (userObj) => {
    const user = userObj || { username: 'SecAnalyst', email: 'analyst@vulnguard.security', role: 'Security Analyst' };
    setCurrentUser(user);
    setIsAuthenticated(true);
    localStorage.setItem('vulnguard_demo_auth', 'true');
    localStorage.setItem('vulnguard_demo_user', JSON.stringify(user));
  };

  const logout = () => {
    setIsAuthenticated(false);
    localStorage.removeItem('vulnguard_demo_auth');
    localStorage.removeItem('vulnguard_demo_user');
  };

  // Log activity helper
  const logActivity = (action, target, type = 'info') => {
    const newLog = {
      id: Date.now(),
      action,
      user: currentUser.username,
      time: 'Just now',
      target,
      type
    };
    setActivity(prev => [newLog, ...prev.slice(0, 14)]);
  };

  // Add Manual Finding
  const addVulnerability = (newVuln) => {
    const entry = {
      id: Date.now(),
      cve_id: newVuln.cve_id || `VULN-${Math.floor(1000 + Math.random() * 9000)}`,
      title: newVuln.title || "Custom Security Finding",
      vendor: newVuln.vendor || "Internal / Proprietary",
      product: newVuln.product || "Custom Application",
      affected_versions: newVuln.affected_versions || "All active versions",
      cvss_score: parseFloat(newVuln.cvss_score) || 7.5,
      cvss_severity: newVuln.cvss_severity || (parseFloat(newVuln.cvss_score) >= 9 ? 'CRITICAL' : parseFloat(newVuln.cvss_score) >= 7 ? 'HIGH' : parseFloat(newVuln.cvss_score) >= 4 ? 'MEDIUM' : 'LOW'),
      risk_score: parseFloat(((parseFloat(newVuln.cvss_score) || 7.0) / 10).toFixed(2)),
      priority: (parseFloat(newVuln.cvss_score) >= 9 ? 'P1' : parseFloat(newVuln.cvss_score) >= 7 ? 'P2' : parseFloat(newVuln.cvss_score) >= 4 ? 'P3' : 'P4'),
      status: "Open",
      epss_score: 0.45,
      is_cisa_kev: false,
      attack_vector: newVuln.attack_vector || "NETWORK",
      cwe_id: newVuln.cwe_id || "CWE-20",
      published_date: new Date().toISOString().split('T')[0],
      description: newVuln.description || "Manual security finding recorded during penetration test assessment.",
      remediation: [
        "Review affected source code and apply secure input sanitation.",
        "Implement network filtering and firewall rate limiting.",
        "Deploy automated regression unit tests verifying vulnerability patch."
      ]
    };

    setVulnerabilities(prev => [entry, ...prev]);
    logActivity("Added Custom Finding", entry.cve_id, "vuln");
    return entry;
  };

  // Delete Vulnerability
  const deleteVulnerability = (id) => {
    const target = vulnerabilities.find(v => v.id === id);
    setVulnerabilities(prev => prev.filter(v => v.id !== id));
    if (target) {
      logActivity("Deleted Finding", target.cve_id, "delete");
    }
  };

  // Update Status
  const updateStatus = (id, newStatus) => {
    setVulnerabilities(prev => prev.map(v => v.id === id ? { ...v, status: newStatus } : v));
  };

  // Simulated AI Prediction Engine
  const predictSeverity = (description, cveId = '') => {
    const text = (description || '').toLowerCase();
    let severity = 'MEDIUM';
    let confidence = 0.88;
    let probabilities = { CRITICAL: 0.08, HIGH: 0.18, MEDIUM: 0.65, LOW: 0.09 };
    let riskExplanation = "";
    let remediationAdvice = [];

    // Intelligent domain heuristic simulation
    if (
      text.includes('remote code execution') ||
      text.includes('rce') ||
      text.includes('buffer overflow') ||
      text.includes('sql injection') ||
      text.includes('arbitrary code') ||
      text.includes('root privileges') ||
      text.includes('unauthenticated') ||
      text.includes('system privileges')
    ) {
      severity = 'CRITICAL';
      confidence = 0.945;
      probabilities = { CRITICAL: 0.945, HIGH: 0.035, MEDIUM: 0.012, LOW: 0.008 };
      riskExplanation = "Identified severe remote execution markers and unrestricted memory corruption vectors. Immediate risk to confidentiality, integrity, and availability (CIA Triad Compromise). Requires immediate isolation.";
      remediationAdvice = [
        "Isolate affected servers and terminate internet-facing endpoints immediately (SLA: 24h).",
        "Apply official vendor patch release across all cluster nodes.",
        "Verify absence of active backdoor webshells and unauthorized persistence mechanisms."
      ];
    } else if (
      text.includes('privilege escalation') ||
      text.includes('elevation of privilege') ||
      text.includes('access control') ||
      text.includes('bypass') ||
      text.includes('unauthorized access') ||
      text.includes('denial of service') ||
      text.includes('dos')
    ) {
      severity = 'HIGH';
      confidence = 0.892;
      probabilities = { CRITICAL: 0.065, HIGH: 0.892, MEDIUM: 0.031, LOW: 0.012 };
      riskExplanation = "High likelihood of authorization boundary breakdown or system denial-of-service. Allows local or authenticated adversaries to gain elevated operator permissions.";
      remediationAdvice = [
        "Restrict administrative rights and enforce Role-Based Access Control (RBAC).",
        "Deploy host-based intrusion prevention and monitor privilege elevation audit events.",
        "Apply vendor patch during the current maintenance window (SLA: 72h)."
      ];
    } else if (
      text.includes('cross-site scripting') ||
      text.includes('xss') ||
      text.includes('information disclosure') ||
      text.includes('sensitive data') ||
      text.includes('open redirect')
    ) {
      severity = 'MEDIUM';
      confidence = 0.865;
      probabilities = { CRITICAL: 0.021, HIGH: 0.084, MEDIUM: 0.865, LOW: 0.030 };
      riskExplanation = "Web application or service flaw allowing partial information disclosure or client-side execution within user browser contexts. No direct server host takeover.";
      remediationAdvice = [
        "Encode all user-supplied dynamic output to prevent script execution.",
        "Implement strict Content Security Policy (CSP) HTTP headers.",
        "Schedule remediation in the next planned sprint deployment cycle."
      ];
    } else {
      severity = 'LOW';
      confidence = 0.840;
      probabilities = { CRITICAL: 0.015, HIGH: 0.045, MEDIUM: 0.100, LOW: 0.840 };
      riskExplanation = "Minimal direct exposure. Requires high attack complexity, physical access, or extensive prerequisites to trigger. Low probability of weaponization.";
      remediationAdvice = [
        "Document finding in risk register as low priority.",
        "Address during regular quarterly software dependency refresh cycles.",
        "Enforce standard perimeter hygiene and defensive logging."
      ];
    }

    const predictionResult = {
      id: Date.now(),
      cve_id: cveId || "CUSTOM-INPUT",
      input_text: description,
      predicted_severity: severity,
      confidence: confidence,
      probabilities: probabilities,
      risk_explanation: riskExplanation,
      remediation_advice: remediationAdvice,
      created_at: new Date().toISOString(),
      model_name: "TF-IDF + LogisticRegression (Simulated ML Engine)"
    };

    setPredictions(prev => [predictionResult, ...prev]);
    logActivity("Simulated ML Severity Prediction", predictionResult.cve_id, "ai");
    return predictionResult;
  };

  // Simulate Data Collection Feed Ingestion
  const simulateFetchVulnerabilities = () => {
    const fetched = [
      {
        id: Date.now() + 1,
        cve_id: "CVE-2024-21413",
        title: "Microsoft Outlook Remote Code Execution (MonikerLink)",
        vendor: "Microsoft",
        product: "Outlook 365 / 2016 / 2019",
        affected_versions: "Builds before Feb 2024",
        cvss_score: 9.8,
        cvss_severity: "CRITICAL",
        risk_score: 0.96,
        priority: "P1",
        status: "Open",
        epss_score: 0.912,
        is_cisa_kev: true,
        attack_vector: "NETWORK",
        cwe_id: "CWE-94",
        published_date: "2024-02-13",
        description: "Microsoft Outlook Remote Code Execution Vulnerability (MonikerLink bug). Allows attackers to bypass Protected View and leak NTLM credentials or achieve arbitrary code execution via file: hyperlinks.",
        remediation: [
          "Install Microsoft February 2024 Patch Tuesday updates.",
          "Block outbound SMB port 445 traffic from client workstations to the internet.",
          "Enable Microsoft 365 Cloud Protection and Outlook link safety verification."
        ]
      },
      {
        id: Date.now() + 2,
        cve_id: "CVE-2024-3400",
        title: "Palo Alto Networks PAN-OS GlobalProtect Command Injection",
        vendor: "Palo Alto Networks",
        product: "PAN-OS GlobalProtect",
        affected_versions: "PAN-OS 10.2, 11.0, 11.1",
        cvss_score: 10.0,
        cvss_severity: "CRITICAL",
        risk_score: 0.99,
        priority: "P1",
        status: "Open",
        epss_score: 0.982,
        is_cisa_kev: true,
        attack_vector: "NETWORK",
        cwe_id: "CWE-77",
        published_date: "2024-04-12",
        description: "A command injection vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS software allows an unauthenticated attacker to execute arbitrary code with root privileges on the firewall.",
        remediation: [
          "Upgrade PAN-OS to 10.2.9-h1, 11.0.4-h1, or 11.1.2-h3.",
          "Apply Threat Prevention signature 95187 on all GlobalProtect inspection interfaces.",
          "Disable device telemetry as an interim mitigation."
        ]
      }
    ];

    setVulnerabilities(prev => [...fetched, ...prev]);
    logActivity("Fetched Live Feeds (NVD/KEV)", `${fetched.length} New Disclosures`, "sync");
    return fetched.length;
  };

  // Add report
  const addReport = (report) => {
    setReports(prev => [report, ...prev]);
    logActivity("Generated Security Report", report.title, "report");
  };

  // Reset demo data to defaults
  const resetToDefaults = () => {
    setVulnerabilities(INITIAL_VULNERABILITIES);
    setActivity(INITIAL_ACTIVITY);
    localStorage.removeItem('vulnguard_vulnerabilities');
    localStorage.removeItem('vulnguard_activity');
    localStorage.removeItem('vulnguard_predictions');
    localStorage.removeItem('vulnguard_reports');
  };

  return (
    <VulnContext.Provider
      value={{
        isAuthenticated,
        currentUser,
        login,
        logout,
        vulnerabilities,
        stats,
        activity,
        predictions,
        reports,
        addVulnerability,
        deleteVulnerability,
        updateStatus,
        predictSeverity,
        simulateFetchVulnerabilities,
        addReport,
        resetToDefaults,
        featuredCves: FEATURED_CVES
      }}
    >
      {children}
    </VulnContext.Provider>
  );
};

export const useVuln = () => useContext(VulnContext);
