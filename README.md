# Stellar Cyber Threat Intelligence Automation

This repository contains a small Python-based pipeline for collecting public threat intelligence from multiple OSINT sources, validating the results, and publishing them as a TSV feed that can be consumed by Stellar Cyber XDR.

## What it does

- Collects malicious IPs, domains, and URLs from public intelligence sources
- Normalizes and validates indicators before export
- Deduplicates repeated entries across sources
- Writes the final feed to `allthreat.tsv`
- Serves the feed over HTTP(S) for ingestion by Stellar Cyber

## Main scripts

### `config.py`
Central configuration file for the pipeline.

It stores:
- API keys for sources such as AbuseIPDB and AlienVault OTX
- Output file paths
- Default score values
- Source limits and confidence thresholds

### `fetch_threat_intel.py`
Main aggregation script.

This script:
- Fetches indicators from multiple OSINT providers
- Validates each indicator as an IP, domain, or URL
- Removes duplicates
- Assigns a source name and score
- Exports the final dataset as a TSV file

Output format:

```text
TYPE    VALUE    SOURCE    SCORE
```

Example:

```text
ip      1.2.3.4  AbuseIPDB  95
url     https://bad.example.com/path  URLhaus  90
```

### `validate_tsv.py`
Validation script for the exported feed.

It checks that:
- Each line has exactly 4 columns
- The indicator type is valid
- The score is between 0 and 100
- The source name uses only allowed characters

Use this script before publishing the feed to make sure the TSV file is well-formed.

## Data sources

The pipeline can aggregate indicators from:

- AbuseIPDB
- URLhaus
- Feodo Tracker
- AlienVault OTX
- Emerging Threats / Proofpoint block lists

## Recommended workflow

1. Configure `config.py`
2. Run `fetch_threat_intel.py`
3. Validate the output with `validate_tsv.py`
4. Host `allthreat.tsv` on a web server
5. Point Stellar Cyber to the feed URL

## Hosting options

Recommended for production:
- Docker + Nginx with Basic Auth and HTTPS

For testing only:
- Python HTTP server

## Example usage

```bash
python3 fetch_threat_intel.py
python3 validate_tsv.py allthreat.tsv
```

## Notes

- The feed is designed for Stellar Cyber XDR 6.3.x and newer TIP-based ingestion.
- API keys are required for some sources.
- The output file should be refreshed on a schedule, for example every hour.

## File structure

```text
.
├── config.py
├── fetch_threat_intel.py
├── validate_tsv.py
└── allthreat.tsv
```
