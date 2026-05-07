================================================================================
 VtSS — VirusTotal Subdomain Scraper
================================================================================

DESCRIPTION
-----------
VtSS is a command-line tool that retrieves all known subdomains for a given
domain using the VirusTotal API v3. It handles full pagination, rate limiting,
SSL errors, and automatic retries to ensure complete and reliable data
collection regardless of the subdomain count.

REQUIREMENTS
------------
  - Python 3.7+
  - requests library

  Install dependencies:
    pip install requests

USAGE
-----
  python3 vtss.py <domain> <api_key>

  Arguments:
    <domain>     Target domain (e.g. example.com)
    <api_key>    Your VirusTotal API key

  Example:
    python3 vtss.py example.com abcdef1234567890abcdef1234567890

OUTPUT
------
  Results are printed to stdout and saved to a JSON file:
    <domain>_subdomains.json

  JSON structure:
    {
      "domain":          "example.com",
      "subdomain_count": 312,
      "subdomains":      [ "api.example.com", "mail.example.com", ... ],
      "timestamp":       "2026-05-07 14:30:00",
      "elapsed_seconds": 47.3
    }

FEATURES
--------
  - Full pagination support (meta.cursor, meta.next_cursor, links.next)
  - Automatic retry on connection errors and timeouts (up to 5 attempts)
  - Exponential backoff: 2 → 5 → 10 → 30 → 60 seconds
  - Rate-limit (HTTP 429) handling with 65-second cooldown
  - SSL error fallback (verify=False with warning suppression)
  - Duplicate filtering via set-based deduplication
  - Per-page progress output during execution

CONFIGURATION
-------------
  The following constants can be adjusted at the top of vtss.py:

    PAGE_LIMIT       Number of results per API request (max: 40)
    REQUEST_DELAY    Delay between paginated requests in seconds (default: 1.5)
    RATE_LIMIT_WAIT  Wait time after a 429 response in seconds (default: 65)
    MAX_RETRIES      Maximum retry attempts per request (default: 5)
    RETRY_BACKOFF    List of wait times between retries in seconds

API KEY
-------
  A free VirusTotal account provides limited API access.
  For large domains with hundreds of subdomains, a premium API key is
  recommended to avoid frequent rate limiting.

  Register at: https://www.virustotal.com/gui/join-us

NOTES
-----
  - VirusTotal data reflects passive DNS records and submitted samples.
    Results may not be exhaustive for all domains.
  - Use responsibly and in accordance with VirusTotal's Terms of Service.

================================================================================