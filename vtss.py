import requests
import json
import sys
import time
import urllib3
from typing import List, Optional
from urllib.parse import urlparse, parse_qs

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_URL        = "https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
PAGE_LIMIT      = 40
REQUEST_DELAY   = 1.5
RATE_LIMIT_WAIT = 65
MAX_RETRIES     = 5
RETRY_BACKOFF   = [2, 5, 10, 30, 60]


def build_session(api_key: str, verify_ssl: bool = True) -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "x-apikey": api_key,
        "accept":   "application/json",
    })
    session.verify = verify_ssl
    return session


def fetch_page(session: requests.Session, url: str, params: dict) -> Optional[dict]:
    for attempt in range(MAX_RETRIES):
        try:
            response = session.get(url, params=params, timeout=30)

            if response.status_code == 429:
                print(f"  [!] Rate limit reached. Waiting {RATE_LIMIT_WAIT}s...", flush=True)
                time.sleep(RATE_LIMIT_WAIT)
                continue

            if response.status_code == 401:
                print("  [!] Invalid API key (401). Stopping.")
                return None

            if response.status_code == 404:
                print("  [!] Domain not found (404). Stopping.")
                return None

            response.raise_for_status()
            return response.json()

        except requests.exceptions.SSLError:
            print("  [!] SSL error detected. Retrying with verify=False...", flush=True)
            session.verify = False
            continue

        except requests.exceptions.ConnectionError as e:
            wait = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
            print(f"  [!] Connection error: {e}. Retrying in {wait}s (attempt {attempt + 2})...", flush=True)
            time.sleep(wait)

        except requests.exceptions.Timeout:
            wait = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
            print(f"  [!] Request timed out. Retrying in {wait}s (attempt {attempt + 2})...", flush=True)
            time.sleep(wait)

        except requests.exceptions.RequestException as e:
            print(f"  [!] Request failed: {e}", flush=True)
            return None

    print(f"  [!] All {MAX_RETRIES} attempts failed. Stopping.")
    return None


def get_all_subdomains(domain: str, api_key: str) -> List[str]:
    url      = BASE_URL.format(domain=domain)
    session  = build_session(api_key)
    subdomains: set = set()
    cursor: Optional[str] = None
    page = 1

    print(f"\n[*] Starting subdomain enumeration for: {domain}\n", flush=True)

    while True:
        params: dict = {"limit": PAGE_LIMIT}
        if cursor:
            params["cursor"] = cursor

        print(f"  --> Fetching page {page} (cursor: {'present' if cursor else 'none'})...", flush=True)

        data = fetch_page(session, url, params)
        if data is None:
            print("  [!] No data received. Stopping with current results.")
            break

        new_count = 0
        for item in data.get("data", []):
            if item.get("type") == "domain":
                subdomain = item.get("id", "").strip()
                if subdomain and subdomain not in subdomains:
                    subdomains.add(subdomain)
                    new_count += 1

        print(f"      Page {page}: +{new_count} new  |  Total: {len(subdomains)}", flush=True)

        meta  = data.get("meta",  {})
        links = data.get("links", {})

        next_cursor = meta.get("cursor") or meta.get("next_cursor")
        next_link   = links.get("next")

        if next_cursor:
            cursor = next_cursor
        elif next_link:
            qs     = parse_qs(urlparse(next_link).query)
            cursor = qs.get("cursor", [None])[0]
        else:
            print("\n  [+] All pages fetched successfully.")
            break

        page += 1
        time.sleep(REQUEST_DELAY)

    return sorted(subdomains)


def main() -> None:
    if len(sys.argv) < 3:
        print("Usage:   python3 vtss.py <domain> <api_key>")
        print("Example: python3 vtss.py example.com YOUR_API_KEY")
        sys.exit(1)

    domain  = sys.argv[1].strip().lower()
    api_key = sys.argv[2].strip()

    start = time.time()
    subdomains = get_all_subdomains(domain, api_key)
    elapsed = time.time() - start

    result = {
        "domain":          domain,
        "subdomain_count": len(subdomains),
        "subdomains":      subdomains,
        "timestamp":       time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_seconds": round(elapsed, 2),
    }

    output_file = f"{domain}_subdomains.json"

    print("\n" + "-" * 60)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("-" * 60)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Done. {len(subdomains)} subdomains found in {elapsed:.1f}s.")
    print(f"[+] Results saved to: {output_file}\n")


if __name__ == "__main__":
    main()