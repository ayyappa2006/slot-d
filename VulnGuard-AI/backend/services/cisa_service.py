"""VulnGuard AI - CISA Known Exploited Vulnerabilities (KEV) Service
Integrates with CISA KEV catalog to identify actively exploited vulnerabilities in the wild.
Maintains an in-memory cache with TTL for fast lookups.
"""
import logging
import threading
import time
from datetime import datetime
from typing import Dict, Optional, Any
import requests
from config import Config

logger = logging.getLogger(__name__)

# In-memory cache
_cache_lock = threading.Lock()
_kev_cache: Dict[str, Dict[str, Any]] = {}
_last_fetch_timestamp: float = 0.0
_cache_ttl_seconds: int = 3600 * 6  # 6 hours cache TTL


def _parse_date(date_str: Optional[str]) -> Optional[datetime]:
    """Helper to parse ISO or standard date strings from CISA catalog."""
    if not date_str:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except (ValueError, TypeError):
            continue
    return None


def fetch_kev_catalog(force_refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    """
    Download and cache the full CISA KEV JSON catalog.

    Args:
        force_refresh: If True, bypass cache and re-download.

    Returns:
        Dict mapping cve_id (uppercase) -> KEV record dict.
    """
    global _kev_cache, _last_fetch_timestamp

    now = time.time()
    with _cache_lock:
        if not force_refresh and _kev_cache and (now - _last_fetch_timestamp < _cache_ttl_seconds):
            return _kev_cache

    url = Config.CISA_KEV_URL
    try:
        response = requests.get(url, timeout=15)
        if response.status_code == 200:
            catalog = response.json()
            vulnerabilities = catalog.get("vulnerabilities", [])
            new_cache: Dict[str, Dict[str, Any]] = {}

            for item in vulnerabilities:
                cve_id = item.get("cveID", "").strip().upper()
                if cve_id:
                    new_cache[cve_id] = {
                        "cve_id": cve_id,
                        "vendor_project": item.get("vendorProject", ""),
                        "product": item.get("product", ""),
                        "vulnerability_name": item.get("vulnerabilityName", ""),
                        "date_added": item.get("dateAdded", ""),
                        "date_added_dt": _parse_date(item.get("dateAdded")),
                        "short_description": item.get("shortDescription", ""),
                        "required_action": item.get("requiredAction", ""),
                        "due_date": item.get("dueDate", ""),
                        "due_date_dt": _parse_date(item.get("dueDate")),
                        "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse", ""),
                        "notes": item.get("notes", "")
                    }

            with _cache_lock:
                _kev_cache = new_cache
                _last_fetch_timestamp = time.time()

            logger.info("Successfully fetched %d KEV records from CISA.", len(new_cache))
            return new_cache
        else:
            logger.warning("CISA KEV endpoint returned status code %s", response.status_code)
    except requests.exceptions.RequestException as e:
        logger.error("Failed to fetch CISA KEV catalog: %s", str(e))
    except Exception as e:
        logger.error("Unexpected error parsing CISA KEV catalog: %s", str(e))

    # Fallback to existing cache if available
    with _cache_lock:
        return _kev_cache


def check_kev_status(cve_id: str) -> bool:
    """
    Check if a given CVE ID exists in the CISA KEV catalog.

    Args:
        cve_id: CVE identifier (e.g. 'CVE-2021-44228')

    Returns:
        True if in KEV catalog, False otherwise.
    """
    if not cve_id:
        return False
    catalog = fetch_kev_catalog()
    return cve_id.strip().upper() in catalog


def get_kev_details(cve_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve full KEV catalog details for a given CVE ID.

    Args:
        cve_id: CVE identifier

    Returns:
        Dict with KEV details or None if not listed.
    """
    if not cve_id:
        return None
    catalog = fetch_kev_catalog()
    return catalog.get(cve_id.strip().upper())
