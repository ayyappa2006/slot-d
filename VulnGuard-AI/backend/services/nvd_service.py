"""VulnGuard AI - National Vulnerability Database (NVD) Service
Provides integration with NIST NVD API 2.0 to fetch and parse CVE entries, CVSS metrics,
CPE configurations, and CWE information with rate limiting and exponential backoff retry.
"""
import json
import logging
import time
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import requests
from config import Config

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 15  # seconds
MAX_RETRIES = 3


def _get_headers() -> Dict[str, str]:
    """Build request headers with optional NVD API key."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "VulnGuard-AI/1.0"
    }
    if Config.NVD_API_KEY and Config.NVD_API_KEY.strip():
        headers["apiKey"] = Config.NVD_API_KEY.strip()
    return headers


def _get_rate_limit_delay() -> float:
    """Return appropriate polite delay between requests."""
    return 0.6 if (Config.NVD_API_KEY and Config.NVD_API_KEY.strip()) else 1.5


def _parse_nvd_date(date_str: Optional[str]) -> Optional[datetime]:
    """Parse NVD ISO timestamp into Python datetime object."""
    if not date_str:
        return None
    date_str = date_str.strip()
    # Strip trailing Z or +00:00 for simple parsing
    if date_str.endswith("Z"):
        date_str = date_str[:-1]
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d"
    ):
        try:
            return datetime.strptime(date_str, fmt)
        except (ValueError, TypeError):
            continue
    return None


def _extract_cpe_info(configurations: List[Dict[str, Any]]) -> Tuple[str, str, str]:
    """
    Extract vendor, product, and affected versions from NVD configuration nodes.
    CPE 2.3 format: cpe:2.3:part:vendor:product:version:update:...
    """
    vendors = set()
    products = set()
    versions = set()

    for config in configurations:
        nodes = config.get("nodes", [])
        for node in nodes:
            cpe_matches = node.get("cpeMatch", [])
            for match in cpe_matches:
                criteria = match.get("criteria", "")
                if criteria.startswith("cpe:2.3:"):
                    parts = criteria.split(":")
                    if len(parts) >= 6:
                        v = parts[3]
                        p = parts[4]
                        ver = parts[5]
                        if v and v != "*":
                            vendors.add(v.replace("_", " ").title())
                        if p and p != "*":
                            products.add(p.replace("_", " ").title())
                        if ver and ver != "*":
                            versions.add(ver)

                # Check version bounds if present
                v_start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                v_end = match.get("versionEndIncluding") or match.get("versionEndExcluding")
                if v_start and v_end:
                    versions.add(f"{v_start} to {v_end}")
                elif v_end:
                    versions.add(f"<= {v_end}")
                elif v_start:
                    versions.add(f">= {v_start}")

    vendor_str = ", ".join(sorted(vendors)[:3]) if vendors else ""
    product_str = ", ".join(sorted(products)[:3]) if products else ""
    version_str = ", ".join(sorted(versions)[:5]) if versions else ""

    return vendor_str, product_str, version_str


def parse_nvd_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse a single NVD CVE item (from response 'vulnerabilities' array)
    into a dictionary compatible with the Vulnerability database model.

    Args:
        item: Raw vulnerability record from NVD JSON

    Returns:
        Dict formatted for Vulnerability model fields
    """
    cve_data = item.get("cve", item)
    cve_id = cve_data.get("id", "").strip().upper()

    # Description (select English first)
    description = ""
    descriptions = cve_data.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    if not description and descriptions:
        description = descriptions[0].get("value", "")

    # Dates
    published_date = _parse_nvd_date(cve_data.get("published"))
    last_modified_date = _parse_nvd_date(cve_data.get("lastModified"))

    # Title
    title = f"{cve_id} Vulnerability"
    if description:
        # Use first sentence as title if concise
        first_sentence = description.split(". ")[0].strip()
        if 10 < len(first_sentence) <= 250:
            title = f"{cve_id}: {first_sentence}"
        elif len(first_sentence) > 250:
            title = f"{cve_id}: {first_sentence[:247]}..."

    # CVSS metrics
    metrics = cve_data.get("metrics", {})
    cvss_version = ""
    cvss_score = None
    cvss_severity = ""
    attack_vector = ""
    attack_complexity = ""
    privileges_required = ""
    user_interaction = ""
    confidentiality_impact = ""
    integrity_impact = ""
    availability_impact = ""

    # Check v3.1 first, then v3.0, then v2.0
    v31_list = metrics.get("cvssMetricV31", [])
    v30_list = metrics.get("cvssMetricV30", [])
    v2_list = metrics.get("cvssMetricV2", [])

    if v31_list or v30_list:
        v3_entry = (v31_list or v30_list)[0]
        cvss_data = v3_entry.get("cvssData", {})
        cvss_version = cvss_data.get("version", "3.1")
        cvss_score = cvss_data.get("baseScore")
        cvss_severity = cvss_data.get("baseSeverity", "").upper()
        attack_vector = cvss_data.get("attackVector", "")
        attack_complexity = cvss_data.get("attackComplexity", "")
        privileges_required = cvss_data.get("privilegesRequired", "")
        user_interaction = cvss_data.get("userInteraction", "")
        confidentiality_impact = cvss_data.get("confidentialityImpact", "")
        integrity_impact = cvss_data.get("integrityImpact", "")
        availability_impact = cvss_data.get("availabilityImpact", "")
    elif v2_list:
        v2_entry = v2_list[0]
        cvss_data = v2_entry.get("cvssData", {})
        cvss_version = "2.0"
        cvss_score = cvss_data.get("baseScore")
        # Map v2 score to severity
        if cvss_score is not None:
            if cvss_score >= 9.0:
                cvss_severity = "CRITICAL"
            elif cvss_score >= 7.0:
                cvss_severity = "HIGH"
            elif cvss_score >= 4.0:
                cvss_severity = "MEDIUM"
            else:
                cvss_severity = "LOW"
        attack_vector = cvss_data.get("accessVector", "")
        attack_complexity = cvss_data.get("accessComplexity", "")
        privileges_required = cvss_data.get("authentication", "")
        user_interaction = "REQUIRED" if cvss_data.get("userInteractionRequired") else "NONE"
        confidentiality_impact = cvss_data.get("confidentialityImpact", "")
        integrity_impact = cvss_data.get("integrityImpact", "")
        availability_impact = cvss_data.get("availabilityImpact", "")

    # Fallback severity if score exists but severity is blank
    if cvss_score is not None and not cvss_severity:
        if cvss_score >= 9.0:
            cvss_severity = "CRITICAL"
        elif cvss_score >= 7.0:
            cvss_severity = "HIGH"
        elif cvss_score >= 4.0:
            cvss_severity = "MEDIUM"
        else:
            cvss_severity = "LOW"

    # CWE Weakness ID
    cwe_id = ""
    weaknesses = cve_data.get("weaknesses", [])
    for w in weaknesses:
        desc_list = w.get("description", [])
        for d in desc_list:
            val = d.get("value", "")
            if val.startswith("CWE-") and val != "CWE-Other" and val != "CWE-noinfo":
                cwe_id = val
                break
        if cwe_id:
            break

    # Vendor / Product from CPE configurations
    configurations = cve_data.get("configurations", [])
    vendor, product, affected_versions = _extract_cpe_info(configurations)

    # References
    refs = []
    raw_refs = cve_data.get("references", [])
    for r in raw_refs:
        ref_url = r.get("url")
        if ref_url:
            refs.append(ref_url)
    references_json = json.dumps(refs[:10])

    return {
        "cve_id": cve_id,
        "title": title,
        "description": description,
        "published_date": published_date,
        "last_modified_date": last_modified_date,
        "vendor": vendor,
        "product": product,
        "affected_versions": affected_versions,
        "cvss_version": cvss_version,
        "cvss_score": float(cvss_score) if cvss_score is not None else None,
        "cvss_severity": cvss_severity,
        "attack_vector": attack_vector,
        "attack_complexity": attack_complexity,
        "privileges_required": privileges_required,
        "user_interaction": user_interaction,
        "confidentiality_impact": confidentiality_impact,
        "integrity_impact": integrity_impact,
        "availability_impact": availability_impact,
        "cwe_id": cwe_id,
        "source": "nvd",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else "",
        "references": references_json,
    }


def fetch_latest_vulnerabilities(results_per_page: int = 20, start_index: int = 0) -> List[Dict[str, Any]]:
    """
    Fetch a page of latest vulnerabilities from NVD 2.0 API.

    Args:
        results_per_page: Number of vulnerabilities to retrieve (max 2000, recommended <= 100)
        start_index: 0-based offset

    Returns:
        List of parsed vulnerability dictionaries.
    """
    # Enforce safe bounds
    results_per_page = max(1, min(results_per_page, 2000))
    start_index = max(0, start_index)

    url = Config.NVD_BASE_URL
    params = {
        "resultsPerPage": results_per_page,
        "startIndex": start_index
    }
    headers = _get_headers()

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            logger.info("Querying NVD API (startIndex=%d, resultsPerPage=%d, attempt %d/%d)...",
                        start_index, results_per_page, attempt, MAX_RETRIES)
            response = requests.get(url, params=params, headers=headers, timeout=DEFAULT_TIMEOUT)

            if response.status_code == 200:
                payload = response.json()
                raw_items = payload.get("vulnerabilities", [])
                parsed_list = []
                for item in raw_items:
                    try:
                        parsed = parse_nvd_item(item)
                        if parsed.get("cve_id"):
                            parsed_list.append(parsed)
                    except Exception as pe:
                        logger.warning("Error parsing individual NVD record: %s", str(pe))
                        continue

                logger.info("Successfully fetched %d records from NVD.", len(parsed_list))
                time.sleep(_get_rate_limit_delay())
                return parsed_list

            elif response.status_code in (429, 503):
                wait_time = attempt * 3.0
                logger.warning("NVD rate limited / unavailable (%s). Waiting %.1fs...", response.status_code, wait_time)
                time.sleep(wait_time)
            else:
                logger.error("NVD API returned unexpected status %s: %s", response.status_code, response.text[:200])
                break

        except requests.exceptions.RequestException as e:
            logger.error("NVD network error on attempt %d: %s", attempt, str(e))
            if attempt < MAX_RETRIES:
                time.sleep(attempt * 2.0)

    logger.warning("Failed to retrieve vulnerabilities from NVD API after %d attempts.", MAX_RETRIES)
    return []


def search_cve(cve_id: str) -> Optional[Dict[str, Any]]:
    """
    Search NIST NVD for a specific CVE identifier.

    Args:
        cve_id: CVE string (e.g., 'CVE-2021-44228')

    Returns:
        Parsed vulnerability dictionary or None if not found/unreachable.
    """
    if not cve_id:
        return None

    clean_id = cve_id.strip().upper()
    url = Config.NVD_BASE_URL
    params = {"cveId": clean_id}
    headers = _get_headers()

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.get(url, params=params, headers=headers, timeout=DEFAULT_TIMEOUT)
            if response.status_code == 200:
                payload = response.json()
                raw_items = payload.get("vulnerabilities", [])
                if raw_items:
                    return parse_nvd_item(raw_items[0])
                return None
            elif response.status_code in (429, 503):
                time.sleep(attempt * 2.5)
            elif response.status_code == 404:
                return None
            else:
                logger.warning("NVD lookup for %s returned status %d", clean_id, response.status_code)
                break
        except requests.exceptions.RequestException as e:
            logger.error("NVD lookup network error for %s: %s", clean_id, str(e))
            if attempt < MAX_RETRIES:
                time.sleep(attempt * 2.0)

    return None
