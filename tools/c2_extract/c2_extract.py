#!/usr/bin/env python3
"""
c2_extract.py — C2 config extractor for common malware families.
Built by Olivia — https://discord.gg/ojailbreaks

Extracts C2 URLs, IPs, encryption keys, campaign IDs from known malware.
Supports: Cobalt Strike, AsyncRAT, njRAT, AgentTesla, Remcos, generic patterns.

Usage:
    python c2_extract.py sample.exe
    python c2_extract.py sample.exe --family cobalt-strike
    python c2_extract.py sample.exe --json
    python c2_extract.py sample.exe --all
"""

import sys, os, struct, re, json, argparse, hashlib, base64

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def extract_cobalt_strike(data):
    """Extract Cobalt Strike beacon config."""
    results = {'family': 'Cobalt Strike', 'configs': []}

    markers = [
        b'\x00\x01\x00\x01\x00\x02',
        b'\x69\x68\x69\x68\x69\x6b',
    ]

    for marker in markers:
        pos = data.find(marker)
        if pos == -1:
            continue

        config = {'marker_offset': f'0x{pos:x}'}

        # try to extract settings
        region = data[pos:pos + 0x1000]

        # C2 server
        for m in re.finditer(rb'https?://[\x20-\x7e]+', region):
            config['c2_url'] = m.group().decode('ascii', errors='replace')
            break

        # user agent
        for m in re.finditer(rb'Mozilla/[\x20-\x7e]+', region):
            config['user_agent'] = m.group().decode('ascii', errors='replace')
            break

        # port
        for port_off in range(len(region) - 4):
            val = struct.unpack_from('<H', region, port_off)[0]
            if val in (80, 443, 8080, 8443, 4444, 50050):
                config.setdefault('possible_ports', []).append(val)

        # watermark / license
        for i in range(0, len(region) - 4, 4):
            val = struct.unpack_from('<I', region, i)[0]
            if 100000 < val < 999999999 and val not in config.get('possible_ports', []):
                config.setdefault('watermarks', []).append(val)
                break

        if len(config) > 1:
            results['configs'].append(config)

    # XOR decode attempt for encrypted configs
    for key in range(1, 256):
        decoded = bytes(b ^ key for b in data[:0x2000])
        if b'BeaconType' in decoded or b'/beacon' in decoded:
            c2_urls = re.findall(rb'https?://[\x20-\x7e]+', decoded)
            if c2_urls:
                results['configs'].append({
                    'xor_key': f'0x{key:02x}',
                    'c2_urls': [u.decode('ascii', errors='replace') for u in c2_urls[:5]],
                })

    return results


def extract_asyncrat(data):
    """Extract AsyncRAT config (Base64 encoded settings in .NET resources)."""
    results = {'family': 'AsyncRAT', 'configs': []}

    config = {}

    # AsyncRAT stores config as Base64 in specific patterns
    b64_pattern = re.findall(rb'[A-Za-z0-9+/]{20,}={0,2}', data)
    decoded_strings = []
    for b in b64_pattern:
        try:
            decoded = base64.b64decode(b)
            if decoded and all(0x20 <= c < 0x7f for c in decoded):
                decoded_strings.append(decoded.decode('ascii'))
        except Exception:
            pass

    for s in decoded_strings:
        if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s):
            config['c2_ip'] = s
        elif re.match(r'https?://', s):
            config['c2_url'] = s
        elif s.isdigit() and 1 < int(s) < 65536:
            config['port'] = int(s)

    # mutex pattern
    for m in re.finditer(rb'AsyncMutex_[\x20-\x7e]+', data):
        config['mutex'] = m.group().decode('ascii', errors='replace')

    # version
    for m in re.finditer(rb'AsyncRAT[\x20-\x7e]*', data):
        config['version'] = m.group().decode('ascii', errors='replace')
        break

    if config:
        results['configs'].append(config)
    return results


def extract_njrat(data):
    """Extract njRAT config."""
    results = {'family': 'njRAT', 'configs': []}

    config = {}

    # njRAT uses | as delimiter in config
    for m in re.finditer(rb'[\x20-\x7e]{3,50}\|[\x20-\x7e]{3,50}\|[\x20-\x7e]{1,50}', data):
        parts = m.group().decode('ascii', errors='replace').split('|')
        if len(parts) >= 2:
            for p in parts:
                if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', p):
                    config['c2_ip'] = p
                elif p.isdigit() and 1 < int(p) < 65536:
                    config['port'] = int(p)

    # common njRAT strings
    for marker in [b'njq8', b'njRAT', b'Njrat', b'im523']:
        if marker in data:
            config['variant'] = marker.decode('ascii', errors='replace')
            break

    if config:
        results['configs'].append(config)
    return results


def extract_remcos(data):
    """Extract Remcos RAT config."""
    results = {'family': 'Remcos', 'configs': []}

    config = {}

    # Remcos stores config in RCDATA resource, often RC4 encrypted
    # Look for the settings delimiter pattern
    for m in re.finditer(rb'remcos[\x00-\xff]{0,10}([\d.]+)', data, re.IGNORECASE):
        config['version'] = m.group(1).decode('ascii', errors='replace')

    # C2 pattern: host:port:password|
    c2_pattern = re.findall(rb'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)', data)
    for ip, port in c2_pattern:
        ip_str = ip.decode('ascii')
        port_int = int(port.decode('ascii'))
        if 1 < port_int < 65536:
            config.setdefault('c2_servers', []).append(f"{ip_str}:{port_int}")

    # mutex
    for m in re.finditer(rb'Remcos[-_][\x20-\x7e]+', data):
        config['mutex'] = m.group().decode('ascii', errors='replace')
        break

    if config:
        results['configs'].append(config)
    return results


def extract_generic(data):
    """Generic C2 extraction — IPs, URLs, domains, ports, encryption keys."""
    results = {'family': 'generic', 'indicators': {}}

    text = data.decode('ascii', errors='replace')

    # IPs (filter out common false positives)
    ips = set()
    for m in re.finditer(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', text):
        ip = m.group(1)
        octets = [int(o) for o in ip.split('.')]
        if all(0 <= o <= 255 for o in octets):
            if not (octets[0] == 0 or octets[0] == 127 or ip.startswith('255.')):
                ips.add(ip)
    results['indicators']['ips'] = sorted(ips)

    # URLs
    urls = set(re.findall(r'https?://[^\x00\s"\'<>\)]{5,}', text))
    results['indicators']['urls'] = sorted(urls)

    # domains
    domains = set()
    for m in re.finditer(r'\b([a-zA-Z0-9][-a-zA-Z0-9]*\.(?:com|net|org|io|xyz|ru|cn|tk|ml|ga|cf|info|biz|top|pw|cc|ws|su|me|de|uk|fr|it|es|br|in|jp|kr|au|za|ng))\b', text):
        domains.add(m.group(1))
    results['indicators']['domains'] = sorted(domains)

    # email addresses
    emails = set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text))
    results['indicators']['emails'] = sorted(emails)

    # bitcoin addresses
    btc = set(re.findall(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b', text))
    results['indicators']['bitcoin'] = sorted(btc)

    # registry persistence paths
    reg_paths = set()
    for m in re.finditer(r'(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[\x20-\x7e]+', text):
        reg_paths.add(m.group())
    results['indicators']['registry'] = sorted(reg_paths)

    # file paths that look like drops
    drops = set()
    for m in re.finditer(r'(\\Temp\\|\\AppData\\|\\ProgramData\\|%TEMP%|%APPDATA%)[\x20-\x7e]{3,}', text):
        drops.add(m.group())
    results['indicators']['drop_paths'] = sorted(drops)

    return results


def extract_agent_tesla(data):
    """Extract AgentTesla config — SMTP/FTP/Telegram exfil."""
    results = {'family': 'AgentTesla', 'configs': []}
    config = {}
    if b'smtp' in data.lower() or b'SmtpServer' in data:
        for m in re.finditer(rb'smtp[\.\-][\x20-\x7e]+', data, re.IGNORECASE):
            config['smtp_server'] = m.group().decode('ascii', errors='replace')
            break
    for m in re.finditer(rb'api\.telegram\.org/bot([\x20-\x7e]+)/sendDocument', data):
        config['telegram_token'] = m.group(1).decode('ascii', errors='replace')
    for m in re.finditer(rb'ftp://[\x20-\x7e]+', data):
        config['ftp_url'] = m.group().decode('ascii', errors='replace')
        break
    if b'AgentTesla' in data or b'AgenTesla' in data:
        config['confirmed'] = True
    if config:
        results['configs'].append(config)
    return results


def extract_emotet(data):
    """Extract Emotet C2 list — IP:port pairs, RSA key."""
    results = {'family': 'Emotet', 'configs': []}
    config = {}
    # Emotet stores C2 as binary IP:port blocks
    c2_list = []
    for i in range(0, len(data) - 8, 8):
        ip_bytes = data[i:i+4]
        port = struct.unpack_from('<H', data, i+4)[0]
        if all(0 < b < 255 for b in ip_bytes) and 1 < port < 65535:
            ip = '.'.join(str(b) for b in ip_bytes)
            if not ip.startswith('0.') and not ip.startswith('255.'):
                c2_list.append(f'{ip}:{port}')
        if len(c2_list) > 5:
            break
    if len(c2_list) >= 3:
        config['c2_servers'] = c2_list[:50]
    if b'-----BEGIN PUBLIC KEY-----' in data:
        m = re.search(rb'-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----', data)
        if m:
            config['rsa_pubkey'] = m.group().decode('ascii', errors='replace')[:200]
    if config:
        results['configs'].append(config)
    return results


def extract_qakbot(data):
    """Extract QakBot/Qbot config — campaign ID, C2 list."""
    results = {'family': 'QakBot', 'configs': []}
    config = {}
    for m in re.finditer(rb'(spx|abc|obama|biden|bb|tok)\d{1,4}', data):
        config['campaign_id'] = m.group().decode('ascii', errors='replace')
        break
    if b'qbot' in data.lower() or b'qakbot' in data.lower():
        config['confirmed'] = True
    if config:
        results['configs'].append(config)
    return results


def extract_redline(data):
    """Extract RedLine Stealer config."""
    results = {'family': 'RedLine', 'configs': []}
    config = {}
    if b'RedLine' in data or b'redline' in data:
        config['confirmed'] = True
    for m in re.finditer(rb'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5})', data):
        config.setdefault('c2_servers', []).append(m.group().decode('ascii'))
    for m in re.finditer(rb'Authorization[:\s]+([\x20-\x7e]{10,})', data):
        config['auth_token'] = m.group(1).decode('ascii', errors='replace')[:80]
        break
    if config:
        results['configs'].append(config)
    return results


def extract_raccoon(data):
    """Extract Raccoon Stealer config."""
    results = {'family': 'Raccoon', 'configs': []}
    config = {}
    if b'Raccoon' in data or b'rStlr' in data:
        config['confirmed'] = True
    for m in re.finditer(rb'machineId=([\x20-\x7e]+)', data):
        config['machine_id_pattern'] = m.group(1).decode('ascii', errors='replace')[:50]
        break
    if config:
        results['configs'].append(config)
    return results


def extract_lokibot(data):
    """Extract LokiBot config — C2 URLs."""
    results = {'family': 'LokiBot', 'configs': []}
    config = {}
    urls = re.findall(rb'https?://[\x20-\x7e]*fre\.php', data)
    if urls:
        config['c2_panels'] = [u.decode('ascii', errors='replace') for u in urls[:10]]
    if b'Loki' in data and b'PWS' in data:
        config['confirmed'] = True
    if config:
        results['configs'].append(config)
    return results


def extract_formbook(data):
    """Extract FormBook/XLoader config — decoy URLs, C2 domains."""
    results = {'family': 'FormBook', 'configs': []}
    config = {}
    if b'FormBook' in data or b'XLoader' in data:
        config['confirmed'] = True
    domains = re.findall(rb'www\.([\x20-\x7e]{4,50}\.(?:com|net|org|xyz|info|top))', data)
    if domains:
        config['decoy_domains'] = list(set(d.decode('ascii', errors='replace') for d in domains[:20]))
    if config:
        results['configs'].append(config)
    return results


def extract_darkcomet(data):
    """Extract DarkComet RAT config."""
    results = {'family': 'DarkComet', 'configs': []}
    config = {}
    if b'DarkComet' in data or b'DCRAT' in data or b'dc_mutex' in data:
        config['confirmed'] = True
    for m in re.finditer(rb'#BEGIN DARKCOMET DATA#([\x00-\xFF]+?)#END DARKCOMET DATA#', data):
        config['has_encrypted_config'] = True
        break
    for m in re.finditer(rb'FWB\|([\x20-\x7e]+)', data):
        parts = m.group(1).decode('ascii', errors='replace').split('|')
        for p in parts:
            if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', p):
                config['c2_ip'] = p
    if config:
        results['configs'].append(config)
    return results


def extract_trickbot(data):
    """Extract TrickBot config — gtag, C2 list."""
    results = {'family': 'TrickBot', 'configs': []}
    config = {}
    for m in re.finditer(rb'<gtag>([\x20-\x7e]+)</gtag>', data):
        config['gtag'] = m.group(1).decode('ascii', errors='replace')
    for m in re.finditer(rb'<srv>([\x20-\x7e]+)</srv>', data):
        config.setdefault('c2_servers', []).append(m.group(1).decode('ascii', errors='replace'))
    if b'trickbot' in data.lower() or b'TrickLoader' in data:
        config['confirmed'] = True
    if config:
        results['configs'].append(config)
    return results


def extract_icedid(data):
    """Extract IcedID/BokBot config."""
    results = {'family': 'IcedID', 'configs': []}
    config = {}
    if b'IcedID' in data or b'BokBot' in data:
        config['confirmed'] = True
    for m in re.finditer(rb'campaign_id[=:]\s*(\d+)', data):
        config['campaign_id'] = m.group(1).decode('ascii')
        break
    if config:
        results['configs'].append(config)
    return results


EXTRACTORS = {
    'cobalt-strike': extract_cobalt_strike,
    'asyncrat': extract_asyncrat,
    'njrat': extract_njrat,
    'remcos': extract_remcos,
    'agent-tesla': extract_agent_tesla,
    'emotet': extract_emotet,
    'qakbot': extract_qakbot,
    'redline': extract_redline,
    'raccoon': extract_raccoon,
    'lokibot': extract_lokibot,
    'formbook': extract_formbook,
    'darkcomet': extract_darkcomet,
    'trickbot': extract_trickbot,
    'icedid': extract_icedid,
    'generic': extract_generic,
}


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'extractions': [],
    }

    if args.family:
        families = [args.family]
    elif args.all:
        families = list(EXTRACTORS.keys())
    else:
        families = list(EXTRACTORS.keys())

    for family in families:
        extractor = EXTRACTORS.get(family)
        if extractor:
            result = extractor(data)
            if result.get('configs') or result.get('indicators'):
                r['extractions'].append(result)

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*60}")
    print(f"  C2 CONFIG EXTRACTION: {os.path.basename(r['filepath'])}")
    print(f"  {'='*60}\n")
    print(f"  file:   {r['filepath']}")
    print(f"  size:   {r['size']:,} bytes")
    print(f"  md5:    {r['md5']}")
    print(f"  sha256: {r['sha256']}")

    for ext in r['extractions']:
        family = ext.get('family', '?')
        if ext.get('configs'):
            print(f"\n  --- {family} configs ---")
            for cfg in ext['configs']:
                for key, val in cfg.items():
                    if isinstance(val, list):
                        print(f"    {key}:")
                        for v in val[:10]:
                            print(f"      {v}")
                    else:
                        print(f"    {key}: {val}")
                print()

        if ext.get('indicators'):
            inds = ext['indicators']
            for cat, items in sorted(inds.items()):
                if items:
                    print(f"\n  --- {cat} ({len(items)}) ---")
                    for item in items[:20]:
                        print(f"    {item}")
                    if len(items) > 20:
                        print(f"    ... ({len(items) - 20} more)")

    if not r['extractions']:
        print(f"\n  no configs or indicators extracted")
    print()


def main():
    ap = argparse.ArgumentParser(description='c2_extract — C2 config extractor. Built by Olivia.')
    ap.add_argument('target', help='sample to analyze')
    ap.add_argument('--family', '-f', choices=list(EXTRACTORS.keys()), help='specific family')
    ap.add_argument('--all', '-a', action='store_true', help='try all extractors')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
