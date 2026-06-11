# ============================================================
# config.py — Central configuration for the TI Aggregator
# ============================================================

# --- API Keys ---
ABUSEIPDB_API_KEY = "YOUR_ABUSEIPDB_API_KEY_HERE"   # Register at abuseipdb.com
OTX_API_KEY       = "YOUR_OTX_API_KEY_HERE"          # Register at otx.alienvault.com

# --- Output file paths ---
OUTPUT_TSV_PATH  = "/var/www/html/allthreat.tsv"
ACCESS_LOG_PATH  = "/home/ubuntu/custom/log/access.log"
ERROR_LOG_PATH   = "/home/ubuntu/custom/log/error.log"

# --- AbuseIPDB threshold: only include IPs with confidence >= this value ---
ABUSEIPDB_CONFIDENCE_MIN = 85

# --- Default score when importing into Stellar Cyber ---
DEFAULT_SCORE = 90

# --- Maximum IoCs per source (None = unlimited) ---
MAX_IOCS_PER_SOURCE = 5000