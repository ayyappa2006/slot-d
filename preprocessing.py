"""
Vulnerability Data Preprocessing and Text Normalization Module
Handles text cleaning, deduplication, missing values, and remediation mapping.
"""

import re
import html
from typing import Dict, Any, Tuple


def clean_text(text: str) -> str:
    """
    Normalize and clean raw vulnerability descriptions.
    Strips HTML entities, URLs, unwanted control characters, and excess whitespace.
    """
    if not text or not isinstance(text, str):
        return ""

    # Decode HTML entities (e.g., &amp;, &lt;)
    text = html.unescape(text)

    # Remove HTML and XML tags
    text = re.sub(r'<[^>]+>', ' ', text)

    # Remove raw URLs
    text = re.sub(r'http[s]?://\S+', ' ', text)

    # Normalize special punctuation but keep semantic technical tokens
    text = re.sub(r'[\r\n\t]+', ' ', text)
    text = re.sub(r'[^\w\s\-\.]', ' ', text)

    # Lowercase and normalize whitespace
    text = text.lower().strip()
    text = re.sub(r'\s+', ' ', text)

    return text


def normalize_severity(severity_raw: str, cvss_score: float = None) -> str:
    """Standardize severity labels into: Low, Medium, High, Critical."""
    if not severity_raw or not isinstance(severity_raw, str):
        if cvss_score is not None:
            if cvss_score >= 9.0:
                return "Critical"
            elif cvss_score >= 7.0:
                return "High"
            elif cvss_score >= 4.0:
                return "Medium"
            return "Low"
        return "Medium"

    s = severity_raw.strip().capitalize()
    if s in ["Critical", "High", "Medium", "Low"]:
        return s
    elif "crit" in s.lower():
        return "Critical"
    elif "high" in s.lower():
        return "High"
    elif "med" in s.lower():
        return "Medium"
    elif "low" in s.lower() or "none" in s.lower():
        return "Low"
    return "Medium"


def generate_remediation_and_priority(severity: str, description: str = "") -> Tuple[str, str]:
    """
    Generate contextual security remediation advice and priority level.
    Severity: Critical (P1) -> High (P2) -> Medium (P3) -> Low (P4)
    """
    sev = normalize_severity(severity)
    desc_lower = (description or "").lower()

    if sev == "Critical":
        priority = "P1 - Immediate (24h SLA)"
        if "sql injection" in desc_lower or "sqli" in desc_lower:
            remediation = "Isolate application database. Apply vendor patch immediately. Migrate queries to parameterized prepared statements with strict input validation."
        elif "remote code execution" in desc_lower or "rce" in desc_lower or "command execution" in desc_lower:
            remediation = "Immediately disconnect or firewall-restrict affected server. Apply official security update, verify file integrity, and inspect network logs for unauthorized shell activity."
        elif "deserialization" in desc_lower or "jndi" in desc_lower:
            remediation = "Upgrade library to latest patched release. Block outbound LDAP/RMI at perimeter firewalls and disable lookup substitution in runtime configurations."
        else:
            remediation = "Emergency patch deployment required within 24 hours. Isolate host from untrusted network segments and enforce multi-factor authentication (MFA)."

    elif sev == "High":
        priority = "P2 - High Priority (72h SLA)"
        if "privilege escalation" in desc_lower or "elevation" in desc_lower:
            remediation = "Apply security patch during next emergency maintenance window. Enforce principle of least privilege (PoLP) and audit privileged domain accounts."
        elif "authentication bypass" in desc_lower or "access control" in desc_lower:
            remediation = "Deploy web application firewall (WAF) virtual patch. Audit active sessions, revoke compromised API tokens, and enforce strict session expiration."
        elif "buffer overflow" in desc_lower:
            remediation = "Apply operating system / kernel update. Ensure compiler mitigations (ASLR, DEP/NX, Stack Canaries) are enabled on host endpoints."
        else:
            remediation = "Deploy vendor security hotfix within 72 hours. Restrict administrative management interfaces to dedicated bastion hosts and secure VPN."

    elif sev == "Medium":
        priority = "P3 - Medium Priority (14-Day SLA)"
        if "cross-site scripting" in desc_lower or "xss" in desc_lower:
            remediation = "Encode all untrusted user-supplied output before rendering in browser DOM. Implement strict Content Security Policy (CSP) headers."
        elif "information disclosure" in desc_lower:
            remediation = "Disable verbose debugging error output in production. Implement proper access controls on sensitive endpoints and rotate potentially exposed credentials."
        else:
            remediation = "Schedule remediation in current development sprint. Validate configuration settings against CIS Security Benchmarks."

    else:
        priority = "P4 - Low Priority (Scheduled Maintenance)"
        remediation = "Record finding in corporate risk register. Address during regular quarterly dependency refresh and apply hardening guidelines."

    return remediation, priority


def preprocess_dataset(df_raw):
    """
    Execute full preprocessing pipeline on a Pandas DataFrame.
    Returns: (cleaned_df, stats_dict)
    """
    total_received = len(df_raw)

    # 1. Deduplicate by CVE ID or description
    df = df_raw.copy()
    if 'cve_id' in df.columns:
        df = df.drop_duplicates(subset=['cve_id'])
    else:
        df = df.drop_duplicates(subset=['description'])
    duplicates_removed = total_received - len(df)

    # 2. Handle missing values
    missing_handled = df.isnull().sum().sum()
    if 'affected_system' in df.columns:
        df['affected_system'] = df['affected_system'].fillna('Unknown Software')
    if 'published_date' in df.columns:
        df['published_date'] = df['published_date'].fillna('2024-01-01')
    if 'cvss_score' in df.columns:
        df['cvss_score'] = df['cvss_score'].fillna(5.0)
    if 'category' in df.columns:
        df['category'] = df['category'].fillna('General Vulnerability')
    if 'attack_vector' in df.columns:
        df['attack_vector'] = df['attack_vector'].fillna('NETWORK')

    # 3. Clean descriptions
    df['description_clean'] = df['description'].apply(clean_text)

    # 4. Standardize severities
    if 'severity' in df.columns:
        df['severity'] = df.apply(
            lambda r: normalize_severity(r.get('severity'), r.get('cvss_score')), axis=1
        )

    # 5. Filter out empty descriptions
    df = df[df['description_clean'].str.len() > 10]
    valid_records = len(df)

    stats = {
        "total_records": total_received,
        "duplicates_removed": duplicates_removed,
        "missing_handled": int(missing_handled),
        "valid_records": valid_records,
        "ready_for_analysis": valid_records
    }

    return df, stats
