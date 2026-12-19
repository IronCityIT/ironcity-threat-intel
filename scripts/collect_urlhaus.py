#!/usr/bin/env python3
"""
Collect malware URLs from URLhaus (abuse.ch)
No API key required - public feed

A failed fetch leaves the previous feed file untouched and exits non-zero.
"""

import os
import sys
import json
import requests
from datetime import datetime

OUTPUT_FILE = 'feeds/urlhaus-malware.json'

# abuse.ch answers HTTP 200 with a query_status when it refuses a request
# (e.g. "unknown_auth_key"); only these two mean the list is real.
OK_STATUSES = ('ok', 'no_results')


def _check_status(data):
    status = data.get('query_status')
    if status not in OK_STATUSES:
        raise ValueError(f"query_status={status!r}")


def collect_recent_urls():
    """Get recent malware URLs from URLhaus"""

    url = 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/'

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    data = response.json()
    _check_status(data)

    urls = []
    for item in data.get('urls') or []:
        urls.append({
            'url': item.get('url'),
            'host': item.get('host'),
            'threat': item.get('threat'),
            'tags': item.get('tags', []),
            'url_status': item.get('url_status'),
            'date_added': item.get('date_added'),
            'source': 'urlhaus'
        })

    print(f"Collected {len(urls)} malware URLs from URLhaus")
    return urls

def collect_payloads():
    """Get recent malware payloads/hashes"""

    url = 'https://urlhaus-api.abuse.ch/v1/payloads/recent/limit/500/'

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    data = response.json()
    _check_status(data)

    payloads = []
    for item in data.get('payloads') or []:
        payloads.append({
            'sha256': item.get('sha256_hash'),
            'md5': item.get('md5_hash'),
            'file_type': item.get('file_type'),
            'signature': item.get('signature'),
            'firstseen': item.get('firstseen'),
            'source': 'urlhaus'
        })

    print(f"Collected {len(payloads)} malware payloads from URLhaus")
    return payloads

def save_feeds(urls, payloads):
    """Save to JSON file"""
    os.makedirs('feeds', exist_ok=True)

    with open(OUTPUT_FILE, 'w') as f:
        json.dump({
            'source': 'urlhaus',
            'updated': datetime.utcnow().isoformat(),
            'counts': {
                'urls': len(urls),
                'payloads': len(payloads)
            },
            'data': {
                'urls': urls,
                'payloads': payloads
            }
        }, f, indent=2)

    print(f"Saved to {OUTPUT_FILE}")

def main():
    try:
        urls = collect_recent_urls()
        payloads = collect_payloads()
    except Exception as e:
        print(f"ERROR urlhaus: {type(e).__name__}: {' '.join(str(e).split())}", file=sys.stderr)
        return 1
    save_feeds(urls, payloads)
    return 0

if __name__ == '__main__':
    sys.exit(main())
