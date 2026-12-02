"""VulnGuard AI - EPSS (Exploit Prediction Scoring System) Service
Provides integration with FIRST.org EPSS API to retrieve exploit prediction scores and percentiles.
"""
import logging
import requests
from typing import Dict, List, Optional, Any
from config import Config

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10  # seconds


def get_epss_score(cve_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve EPSS score and percentile for a single CVE ID.

    Args:
        cve_id: CVE identifier (e.g. 'CVE-2021-44228')

    Returns:
        Dict with 'cve_id', 'epss_score', 'epss_percentile', 'date' or None if lookup failed.
    """
    if not cve_id:
        return None

    cve_id = cve_id.strip().upper()
    url = f"{Config.EPSS_BASE_URL}?cve={cve_id}"

    try:
        response = requests.get(url, timeout=DEFAULT_TIMEOUT)
        if response.status_code == 200:
            payload = response.json()
            data = payload.get("data", [])
            if data and len(data) > 0:
                item = data[0]
                return {
                    "cve_id": item.get("cve", cve_id),
                    "epss_score": float(item.get("epss", 0.0)),
                    "epss_percentile": float(item.get("percentile", 0.0)),
                    "date": item.get("date", "")
                }
            logger.info("No EPSS score found for %s", cve_id)
            return None
        else:
            logger.warning("EPSS API returned status code %s for %s", response.status_code, cve_id)
            return None
    except requests.exceptions.RequestException as e:
        logger.error("EPSS API request error for %s: %s", cve_id, str(e))
        return None
    except (ValueError, KeyError) as e:
        logger.error("Error parsing EPSS response for %s: %s", cve_id, str(e))
        return None


def get_epss_scores(cve_ids: List[str], chunk_size: int = 80) -> Dict[str, Dict[str, Any]]:
    """
    Batch lookup of EPSS scores for a list of CVE IDs.
    Splits requests into chunks to respect API URL length limits.

    Args:
        cve_ids: List of CVE identifiers
        chunk_size: Number of CVEs per request (default: 80)

    Returns:
        Dict mapping cve_id -> {'epss_score': float, 'epss_percentile': float, 'date': str}
    """
    if not cve_ids:
        return {}

    # Deduplicate and normalize
    clean_ids = list(set(c.strip().upper() for c in cve_ids if c and c.strip()))
    results: Dict[str, Dict[str, Any]] = {}

    for i in range(0, len(clean_ids), chunk_size):
        chunk = clean_ids[i:i + chunk_size]
        query_str = ",".join(chunk)
        url = f"{Config.EPSS_BASE_URL}?cve={query_str}"

        try:
            response = requests.get(url, timeout=DEFAULT_TIMEOUT * 2)
            if response.status_code == 200:
                payload = response.json()
                for item in payload.get("data", []):
                    cve = item.get("cve", "").upper()
                    if cve:
                        try:
                            results[cve] = {
                                "cve_id": cve,
                                "epss_score": float(item.get("epss", 0.0)),
                                "epss_percentile": float(item.get("percentile", 0.0)),
                                "date": item.get("date", "")
                            }
                        except (ValueError, TypeError):
                            continue
            else:
                logger.warning("EPSS batch request returned status %s", response.status_code)
        except requests.exceptions.RequestException as e:
            logger.error("EPSS batch request error: %s", str(e))
            continue

    return results
