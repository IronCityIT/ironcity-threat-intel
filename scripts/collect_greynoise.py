#!/usr/bin/env python3
"""
Collect scanner/noise IPs from GreyNoise
Free tier: 10,000 requests/month
"""

import os
import sys
import json
import requests
from datetime import datetime

API_KEY = os.environ.get('GREYNOISE_KEY')
OUTPUT_FILE = 'feeds/greynoise-scanners.json'

def collect_riot_ips():
    """Get known benign scanner IPs (to whitelist, not block)"""
    
    headers = {
        'Accept': 'application/json',
        'key': API_KEY
    }

    malicious = []
    benign = []

    # Query for malicious scanners
    url = 'https://api.greynoise.io/v2/experimental/gnql'
    params = {'query': 'classification:malicious last_seen:1d', 'size': 1000}

    response = requests.get(url, headers=headers, params=params, timeout=30)
    response.raise_for_status()
    data = response.json()
    for item in data.get('data') or []:
        malicious.append({
            'ip': item.get('ip'),
            'classification': 'malicious',
            'name': item.get('actor', 'unknown'),
            'tags': item.get('tags', []),
            'source': 'greynoise',
            'last_seen': item.get('last_seen')
        })

    # Query for benign scanners (useful for whitelisting Shodan, etc)
    params = {'query': 'classification:benign last_seen:1d', 'size': 500}
    response = requests.get(url, headers=headers, params=params, timeout=30)
    response.raise_for_status()
    data = response.json()
    for item in data.get('data') or []:
        benign.append({
            'ip': item.get('ip'),
            'classification': 'benign',
            'name': item.get('actor', 'unknown'),
            'tags': item.get('tags', []),
            'source': 'greynoise',
            'last_seen': item.get('last_seen')
        })

    print(f"Collected from GreyNoise: {len(malicious)} malicious, {len(benign)} benign scanners")
    return {'malicious': malicious, 'benign': benign}

def save_feeds(data):
    """Save to JSON file"""
    os.makedirs('feeds', exist_ok=True)
    
    with open(OUTPUT_FILE, 'w') as f:
        json.dump({
            'source': 'greynoise',
            'updated': datetime.utcnow().isoformat(),
            'counts': {
                'malicious': len(data['malicious']),
                'benign': len(data['benign'])
            },
            'data': data
        }, f, indent=2)
    
    print(f"Saved to {OUTPUT_FILE}")

def main():
    if not API_KEY:
        # Known configuration state, not a fetch failure: keep the old file.
        print("WARNING: GREYNOISE_KEY not set, skipping...")
        return 0
    try:
        scanners = collect_riot_ips()
    except Exception as e:
        print(f"ERROR greynoise: {type(e).__name__}: {' '.join(str(e).split())}", file=sys.stderr)
        return 1
    save_feeds(scanners)
    return 0

if __name__ == '__main__':
    sys.exit(main())
