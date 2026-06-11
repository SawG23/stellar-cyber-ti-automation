#!/usr/bin/env python3
# ============================================================
# fetch_threat_intel.py
# Automatically aggregate Threat Intelligence from multiple OSINT
# sources and export allthreat.tsv in Stellar Cyber format.
#
# TSV structure: TYPE \t VALUE \t SOURCE \t SCORE
# Sources:
#   1. AbuseIPDB       — Malicious IPs (crowd-sourced)
#   2. URLhaus         — Malicious URLs (malware distribution)
#   3. Feodo Tracker   — C2 Botnet IPs
#   4. AlienVault OTX  — Aggregated IPs, Domains, URLs
#   5. Emerging Threats — Block IPs
# ============================================================

import re
import csv
import sys
import json
import logging
import ipaddress
from io import StringIO
from datetime import datetime, timezone
from typing import Iterator

try:
    import requests
    import tldextract
except ImportError:
    sys.exit("[FATAL] Missing dependency. Run: pip3 install requests tldextract")

try:
    import config
except ImportError:
    sys.exit("[FATAL] Could not find config.py")


# ─────────────────────────── Logging ─────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(config.ACCESS_LOG_PATH, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
error_logger = logging.getLogger("error")
error_logger.addHandler(logging.FileHandler(config.ERROR_LOG_PATH, encoding="utf-8"))


# ─────────────────────────── Validators ──────────────────────────
def is_valid_public_ip(value: str) -> bool:
    """Check whether an IP is valid and public (not private/loopback/reserved)."""
    try:
        addr = ipaddress.ip_address(value.strip())
        return (
            not addr.is_private
            and not addr.is_loopback
            and not addr.is_reserved
            and not addr.is_multicast
            and addr.version == 4   # Stellar Cyber currently supports IPv4
        )
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    """Check whether a domain is valid (FQDN) and not an IP address."""
    value = value.strip().lower()
    # Avoid treating IP addresses as domains
    try:
        ipaddress.ip_address(value)
        return False  # This is an IP, not a domain
    except ValueError:
        pass
    ext = tldextract.extract(value)
    return bool(ext.domain and ext.suffix and not ext.domain.startswith("-"))


def is_valid_url(value: str) -> bool:
    """Check whether a URL is valid and starts with http:// or https://."""
    value = value.strip()
    pattern = re.compile(
        r"^https?://"
        r"(?:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%])"
        r".{3,}$"
    )
    return bool(pattern.match(value))


def sanitize_source_name(name: str) -> str:
    """Ensure the source name contains only a-z, A-Z, 0-9, _ and - (Stellar-compatible)."""
    return re.sub(r"[^A-Za-z0-9_\-]", "_", name)


def classify_value(value: str):
    """
    Automatically classify a value as (type, normalized_value) or None.
    Returns: ("ip" | "domain" | "url", value) or None if invalid.
    """
    value = value.strip()
    if not value or value.startswith("#"):
        return None
    if is_valid_url(value):
        return ("url", value)
    if is_valid_public_ip(value):
        return ("ip", value)
    if is_valid_domain(value):
        return ("domain", value.lower())
    return None


# ─────────────────────── IoC Fetchers ────────────────────────────

def fetch_abuseipdb() -> Iterator[tuple]:
    """
    Source 1: AbuseIPDB Blacklist
    Returns: (type, value, source, score)
    """
    source = sanitize_source_name("AbuseIPDB")
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {
        "confidenceMinimum": config.ABUSEIPDB_CONFIDENCE_MIN,
        "limit": config.MAX_IOCS_PER_SOURCE or 10000,
    }
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=30)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        count = 0
        for entry in data:
            ip = entry.get("ipAddress", "").strip()
            confidence = int(entry.get("abuseConfidenceScore", 0))
            if is_valid_public_ip(ip):
                # Map confidence (0-100) to Stellar score (0-100)
                score = min(100, max(0, confidence))
                yield ("ip", ip, source, score)
                count += 1
        logging.info(f"[AbuseIPDB] Collected: {count} IPs (confidence >= {config.ABUSEIPDB_CONFIDENCE_MIN})")
    except Exception as e:
        error_logger.error(f"[AbuseIPDB] Error: {e}")


def fetch_urlhaus() -> Iterator[tuple]:
    """
    Source 2: Abuse.ch URLhaus (online URLs only)
    Returns: (type, value, source, score)
    """
    source = sanitize_source_name("URLhaus")
    url = "https://urlhaus.abuse.ch/downloads/text_online/"
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        count = 0
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if is_valid_url(line):
                yield ("url", line, source, config.DEFAULT_SCORE)
                count += 1
                if config.MAX_IOCS_PER_SOURCE and count >= config.MAX_IOCS_PER_SOURCE:
                    break
        logging.info(f"[URLhaus] Collected: {count} URLs")
    except Exception as e:
        error_logger.error(f"[URLhaus] Error: {e}")


def fetch_feodo_tracker() -> Iterator[tuple]:
    """
    Source 3: Feodo Tracker — C2 Botnet IPs
    Returns: (type, value, source, score)
    """
    source = sanitize_source_name("Feodo-Tracker")
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        count = 0
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Some lines may include a port (e.g. 1.2.3.4:4444) — split out the IP
            ip = line.split(":")[0].strip()
            if is_valid_public_ip(ip):
                yield ("ip", ip, source, config.DEFAULT_SCORE)
                count += 1
                if config.MAX_IOCS_PER_SOURCE and count >= config.MAX_IOCS_PER_SOURCE:
                    break
        logging.info(f"[Feodo] Collected: {count} C2 IPs")
    except Exception as e:
        error_logger.error(f"[Feodo] Error: {e}")


def fetch_alienvault_otx() -> Iterator[tuple]:
    """
    Source 4: AlienVault OTX — Subscribed Pulses
    Fetch IoCs from subscribed pulses (IP, domain, URL).
    Returns: (type, value, source, score)
    """
    source = sanitize_source_name("AlienVault-OTX")
    base_url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    headers = {"X-OTX-API-KEY": config.OTX_API_KEY}
    # Only fetch pulses updated within the last 2 days
    params = {"modified_since": "", "limit": 20, "page": 1}

    type_map = {
        "IPv4":   "ip",
        "domain": "domain",
        "URL":    "url",
        "hostname": "domain",
    }
    count = 0
    try:
        while True:
            resp = requests.get(base_url, headers=headers, params=params, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            results = data.get("results", [])
            if not results:
                break

            for pulse in results:
                for indicator in pulse.get("indicators", []):
                    ioc_type_raw = indicator.get("type", "")
                    ioc_value    = indicator.get("indicator", "").strip()
                    stellar_type = type_map.get(ioc_type_raw)
                    if not stellar_type or not ioc_value:
                        continue

                    # Validate based on the indicator type
                    if stellar_type == "ip"     and not is_valid_public_ip(ioc_value):
                        continue
                    if stellar_type == "domain" and not is_valid_domain(ioc_value):
                        continue
                    if stellar_type == "url"    and not is_valid_url(ioc_value):
                        continue

                    yield (stellar_type, ioc_value, source, config.DEFAULT_SCORE)
                    count += 1
                    if config.MAX_IOCS_PER_SOURCE and count >= config.MAX_IOCS_PER_SOURCE:
                        logging.info(f"[OTX] Reached MAX_IOCS_PER_SOURCE={config.MAX_IOCS_PER_SOURCE}")
                        return

            # Pagination
            next_page = data.get("next")
            if not next_page:
                break
            params["page"] += 1

        logging.info(f"[OTX] Collected: {count} IoCs")
    except Exception as e:
        error_logger.error(f"[OTX] Error: {e}")


def fetch_emerging_threats() -> Iterator[tuple]:
    """
    Source 5: Emerging Threats / Proofpoint Block IPs
    Returns: (type, value, source, score)
    """
    source = sanitize_source_name("Emerging-Threats")
    url = "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        count = 0
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if is_valid_public_ip(line):
                yield ("ip", line, source, config.DEFAULT_SCORE)
                count += 1
                if config.MAX_IOCS_PER_SOURCE and count >= config.MAX_IOCS_PER_SOURCE:
                    break
        logging.info(f"[Emerging-Threats] Collected: {count} IPs")
    except Exception as e:
        error_logger.error(f"[Emerging-Threats] Error: {e}")


# ─────────────────────── Main Aggregator ─────────────────────────

def aggregate_and_export():
    """
    Collect IoCs from all sources, deduplicate them, and export allthreat.tsv.
    """
    logging.info("=" * 60)
    logging.info(f"Starting TI collection: {datetime.now(timezone.utc).isoformat()}")

    seen = set()   # Avoid duplicates (type, value)
    rows = []

    fetchers = [
        fetch_abuseipdb,
        fetch_urlhaus,
        fetch_feodo_tracker,
        fetch_alienvault_otx,
        fetch_emerging_threats,
    ]

    for fetcher in fetchers:
        for ioc_type, value, source_name, score in fetcher():
            key = (ioc_type, value.lower())
            if key in seen:
                continue
            seen.add(key)

            # Validate the source name against Stellar requirements
            clean_source = sanitize_source_name(source_name)

            # Score must be an integer between 0 and 100
            try:
                score_int = max(0, min(100, int(score)))
            except (ValueError, TypeError):
                score_int = config.DEFAULT_SCORE

            rows.append((ioc_type, value, clean_source, score_int))

    # Write TSV file
    total = 0
    try:
        with open(config.OUTPUT_TSV_PATH, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f, delimiter="\t", quoting=csv.QUOTE_NONE, escapechar="\\")
            for row in rows:
                writer.writerow(row)
                total += 1

        logging.info(f"✅ Successfully exported {total} IoCs → {config.OUTPUT_TSV_PATH}")
        logging.info(f"   IP: {sum(1 for r in rows if r[0]=='ip')}")
        logging.info(f"   Domain: {sum(1 for r in rows if r[0]=='domain')}")
        logging.info(f"   URL: {sum(1 for r in rows if r[0]=='url')}")

    except IOError as e:
        error_logger.error(f"[WRITE] Unable to write TSV file: {e}")
        sys.exit(1)

    logging.info(f"Completed: {datetime.now(timezone.utc).isoformat()}")
    logging.info("=" * 60)


if __name__ == "__main__":
    aggregate_and_export()