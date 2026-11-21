#!/usr/bin/env python3
"""
hash_lookup.py — check hashes against VirusTotal, MalwareBazaar, abuse.ch.
Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python hash_lookup.py <hash>
    python hash_lookup.py <file>
    python hash_lookup.py <file> --vt-key YOUR_API_KEY
    python hash_lookup.py --bulk hashes.txt
    python hash_lookup.py <hash> --json
"""

import sys, os, hashlib, json, argparse, time

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import urllib.request
    import urllib.error
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False

VT_API = 'https://www.virustotal.com/api/v3/files/'
MB_API = 'https://mb-api.abuse.ch/api/v1/'
HA_API = 'https://www.hybrid-analysis.com/api/v2/search/hash'


def file_hashes(filepath):
    data = open(filepath, 'rb').read()
    return {
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
    }


def is_hash(s):
    s = s.strip().lower()
    if len(s) == 32 and all(c in '0123456789abcdef' for c in s):
        return 'md5', s
    if len(s) == 40 and all(c in '0123456789abcdef' for c in s):
        return 'sha1', s
    if len(s) == 64 and all(c in '0123456789abcdef' for c in s):
        return 'sha256', s
    return None, None


def query_virustotal(hash_val, api_key):
    if not api_key:
        return {'error': 'no VT API key — set --vt-key or SUPERTOOL_VT_KEY env var'}

    url = VT_API + hash_val
    req = urllib.request.Request(url, headers={'x-apikey': api_key})
    try:
        resp = urllib.request.urlopen(req, timeout=15)
        data = json.loads(resp.read())
        attrs = data.get('data', {}).get('attributes', {})
        stats = attrs.get('last_analysis_stats', {})
        return {
            'found': True,
            'name': attrs.get('meaningful_name', attrs.get('names', ['?'])[0] if attrs.get('names') else '?'),
            'type': attrs.get('type_description', '?'),
            'size': attrs.get('size', 0),
            'detections': stats.get('malicious', 0),
            'undetected': stats.get('undetected', 0),
            'total': stats.get('malicious', 0) + stats.get('undetected', 0),
            'tags': attrs.get('tags', []),
            'first_seen': attrs.get('first_submission_date', '?'),
            'last_seen': attrs.get('last_analysis_date', '?'),
        }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {'found': False}
        return {'error': f'VT HTTP {e.code}'}
    except Exception as e:
        return {'error': str(e)}


def query_malwarebazaar(hash_val):
    data = f'query=get_info&hash={hash_val}'.encode()
    req = urllib.request.Request(MB_API, data=data, method='POST')
    req.add_header('Content-Type', 'application/x-www-form-urlencoded')
    try:
        resp = urllib.request.urlopen(req, timeout=15)
        result = json.loads(resp.read())
        if result.get('query_status') == 'hash_not_found':
            return {'found': False}
        if result.get('data'):
            entry = result['data'][0]
            return {
                'found': True,
                'filename': entry.get('file_name', '?'),
                'file_type': entry.get('file_type', '?'),
                'signature': entry.get('signature', '?'),
                'tags': entry.get('tags', []),
                'first_seen': entry.get('first_seen', '?'),
                'reporter': entry.get('reporter', '?'),
                'delivery_method': entry.get('delivery_method', '?'),
            }
        return {'found': False}
    except Exception as e:
        return {'error': str(e)}


def lookup_hash(hash_type, hash_val, vt_key=None):
    result = {
        'hash_type': hash_type,
        'hash': hash_val,
        'virustotal': None,
        'malwarebazaar': None,
    }

    print(f"\n  querying: {hash_val} ({hash_type})")

    if vt_key:
        print(f"  [VT] checking VirusTotal...")
        result['virustotal'] = query_virustotal(hash_val, vt_key)
        vt = result['virustotal']
        if vt.get('found'):
            print(f"  [VT] FOUND: {vt.get('name', '?')} — {vt.get('detections', 0)}/{vt.get('total', 0)} detections")
            if vt.get('tags'):
                print(f"  [VT] tags: {', '.join(vt['tags'][:10])}")
        elif vt.get('error'):
            print(f"  [VT] error: {vt['error']}")
        else:
            print(f"  [VT] not found")
    else:
        print(f"  [VT] skipped — no API key (--vt-key or SUPERTOOL_VT_KEY)")

    print(f"  [MB] checking MalwareBazaar...")
    result['malwarebazaar'] = query_malwarebazaar(hash_val)
    mb = result['malwarebazaar']
    if mb.get('found'):
        print(f"  [MB] FOUND: {mb.get('filename', '?')} — {mb.get('signature', '?')}")
        if mb.get('tags'):
            print(f"  [MB] tags: {', '.join(mb['tags'][:10])}")
    elif mb.get('error'):
        print(f"  [MB] error: {mb['error']}")
    else:
        print(f"  [MB] not found")

    # verdict
    if result['virustotal'] and result['virustotal'].get('found') and result['virustotal'].get('detections', 0) > 0:
        det = result['virustotal']['detections']
        total = result['virustotal']['total']
        ratio = det / total if total else 0
        if ratio > 0.5:
            result['verdict'] = 'malicious'
        elif ratio > 0.1:
            result['verdict'] = 'suspicious'
        else:
            result['verdict'] = 'low detection'
    elif result['malwarebazaar'] and result['malwarebazaar'].get('found'):
        result['verdict'] = 'known malware (MalwareBazaar)'
    else:
        result['verdict'] = 'unknown / not found'

    print(f"\n  verdict: {result['verdict']}")
    return result


def main():
    ap = argparse.ArgumentParser(description='hash_lookup — check hashes against threat intel. Built by Olivia.')
    ap.add_argument('target', nargs='?', help='hash string or file path')
    ap.add_argument('--vt-key', default=os.environ.get('SUPERTOOL_VT_KEY', ''), help='VirusTotal API key')
    ap.add_argument('--bulk', help='file with one hash per line')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    vt_key = args.vt_key

    if args.bulk:
        if not os.path.isfile(args.bulk):
            print(f"  [!] file not found: {args.bulk}")
            sys.exit(1)
        hashes = [line.strip() for line in open(args.bulk) if line.strip()]
        results = []
        for h in hashes:
            ht, hv = is_hash(h)
            if ht:
                r = lookup_hash(ht, hv, vt_key)
                results.append(r)
                time.sleep(15 if vt_key else 1)
        if args.json:
            print(json.dumps(results, indent=2))
        return

    if not args.target:
        ap.print_help()
        sys.exit(1)

    # file or hash?
    if os.path.isfile(args.target):
        hashes = file_hashes(args.target)
        print(f"\n  file: {args.target}")
        print(f"  size: {hashes['size']:,} bytes")
        print(f"  md5:    {hashes['md5']}")
        print(f"  sha1:   {hashes['sha1']}")
        print(f"  sha256: {hashes['sha256']}")
        result = lookup_hash('sha256', hashes['sha256'], vt_key)
        result['file_hashes'] = hashes
    else:
        ht, hv = is_hash(args.target)
        if not ht:
            print(f"  [!] not a valid hash or file: {args.target}")
            sys.exit(1)
        result = lookup_hash(ht, hv, vt_key)

    if args.json:
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
