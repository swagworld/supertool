#!/usr/bin/env python3
"""
apk_analyze.py — Android APK analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python apk_analyze.py target.apk
    python apk_analyze.py target.apk --json
    python apk_analyze.py target.apk --permissions
    python apk_analyze.py target.apk --native
"""

import sys, os, struct, json, argparse, zipfile, hashlib, re
from collections import Counter

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

DANGEROUS_PERMISSIONS = {
    'android.permission.READ_SMS': 'SMS access',
    'android.permission.SEND_SMS': 'send SMS',
    'android.permission.RECEIVE_SMS': 'intercept SMS',
    'android.permission.READ_CONTACTS': 'contacts',
    'android.permission.READ_CALL_LOG': 'call log',
    'android.permission.CAMERA': 'camera',
    'android.permission.RECORD_AUDIO': 'microphone',
    'android.permission.ACCESS_FINE_LOCATION': 'GPS location',
    'android.permission.READ_PHONE_STATE': 'phone state/IMEI',
    'android.permission.WRITE_EXTERNAL_STORAGE': 'storage write',
    'android.permission.READ_EXTERNAL_STORAGE': 'storage read',
    'android.permission.INSTALL_PACKAGES': 'install apps',
    'android.permission.REQUEST_INSTALL_PACKAGES': 'install request',
    'android.permission.SYSTEM_ALERT_WINDOW': 'overlay',
    'android.permission.BIND_DEVICE_ADMIN': 'device admin',
    'android.permission.BIND_ACCESSIBILITY_SERVICE': 'accessibility',
    'android.permission.RECEIVE_BOOT_COMPLETED': 'boot persistence',
    'android.permission.FOREGROUND_SERVICE': 'foreground svc',
    'android.permission.INTERNET': 'network',
    'android.permission.ACCESS_NETWORK_STATE': 'network state',
}

NATIVE_ABIS = {
    'armeabi-v7a': 'ARM 32-bit',
    'arm64-v8a': 'ARM 64-bit',
    'x86': 'Intel 32-bit',
    'x86_64': 'Intel 64-bit',
    'armeabi': 'ARM legacy',
    'mips': 'MIPS',
}


def parse_binary_xml_strings(data):
    """Extract strings from Android binary XML without full AXML parser."""
    strings = []
    try:
        if len(data) < 8:
            return strings
        str_pool_off = 8
        if struct.unpack_from('<H', data, str_pool_off)[0] != 0x0001:
            return strings
        chunk_size = struct.unpack_from('<I', data, str_pool_off + 4)[0]
        str_count = struct.unpack_from('<I', data, str_pool_off + 8)[0]
        flags = struct.unpack_from('<I', data, str_pool_off + 16)[0]
        str_start = struct.unpack_from('<I', data, str_pool_off + 20)[0]
        is_utf8 = bool(flags & (1 << 8))

        offsets_base = str_pool_off + 28
        strings_base = str_pool_off + str_start

        for i in range(min(str_count, 5000)):
            off = struct.unpack_from('<I', data, offsets_base + i * 4)[0]
            pos = strings_base + off
            if pos >= len(data):
                continue
            if is_utf8:
                pos += 1
                slen = data[pos]
                pos += 1
                if slen & 0x80:
                    slen = ((slen & 0x7f) << 8) | data[pos]
                    pos += 1
                s = data[pos:pos + slen].decode('utf-8', errors='replace')
            else:
                slen = struct.unpack_from('<H', data, pos)[0]
                pos += 2
                if slen & 0x8000:
                    slen = ((slen & 0x7fff) << 16) | struct.unpack_from('<H', data, pos)[0]
                    pos += 2
                s = data[pos:pos + slen * 2].decode('utf-16-le', errors='replace')
            strings.append(s)
    except Exception:
        pass
    return strings


def analyze_apk(filepath):
    if not zipfile.is_zipfile(filepath):
        print("  [!] not a valid ZIP/APK file")
        return None

    data = open(filepath, 'rb').read()
    zf = zipfile.ZipFile(filepath)
    entries = zf.namelist()

    r = {
        'filepath': filepath, 'size': len(data),
        'hashes': {
            'md5': hashlib.md5(data).hexdigest(),
            'sha1': hashlib.sha1(data).hexdigest(),
            'sha256': hashlib.sha256(data).hexdigest(),
        },
        'entries_count': len(entries),
        'dex_files': [], 'native_libs': {}, 'permissions': [],
        'activities': [], 'services': [], 'receivers': [], 'providers': [],
        'warnings': [], 'manifest_strings': [],
        'package': '', 'min_sdk': '', 'target_sdk': '', 'version_name': '', 'version_code': '',
    }

    # DEX files
    for e in entries:
        if e.endswith('.dex'):
            info = zf.getinfo(e)
            r['dex_files'].append({'name': e, 'size': info.file_size, 'compressed': info.compress_size})

    # native libs
    for e in entries:
        if e.startswith('lib/') and e.endswith('.so'):
            parts = e.split('/')
            if len(parts) >= 3:
                abi = parts[1]
                lib = parts[-1]
                r['native_libs'].setdefault(abi, []).append(lib)

    # assets + other interesting files
    interesting = []
    for e in entries:
        if any(e.endswith(ext) for ext in ('.js', '.html', '.lua', '.so', '.dex', '.jar', '.json', '.xml', '.db', '.sqlite')):
            if not e.startswith('res/') and not e.startswith('META-INF/'):
                interesting.append(e)
    r['interesting_files'] = interesting

    # signing info
    signing_files = [e for e in entries if e.startswith('META-INF/') and (e.endswith('.RSA') or e.endswith('.DSA') or e.endswith('.EC'))]
    r['signed'] = len(signing_files) > 0
    r['signing_files'] = signing_files

    # v2/v3 signing (APK Signing Block)
    try:
        with open(filepath, 'rb') as f:
            f.seek(-22, 2)
            eocd = f.read(22)
            if eocd[:4] == b'PK\x05\x06':
                cd_off = struct.unpack_from('<I', eocd, 16)[0]
                f.seek(cd_off - 24)
                maybe_block = f.read(24)
                if b'APK Sig Block' in maybe_block or b'APK Sig Block 42' in maybe_block:
                    r['warnings'].append("APK Signing Block v2/v3 detected")
    except Exception:
        pass

    # parse AndroidManifest.xml
    if 'AndroidManifest.xml' in entries:
        manifest_data = zf.read('AndroidManifest.xml')
        strings = parse_binary_xml_strings(manifest_data)
        r['manifest_strings'] = strings

        for s in strings:
            if s.startswith('android.permission.') or s.startswith('com.') and '.permission.' in s:
                r['permissions'].append(s)

        for s in strings:
            sl = s.lower()
            if 'activity' not in sl and 'service' not in sl:
                if '.' in s and s[0].isupper() and len(s) > 5:
                    pass

        for s in strings:
            if s and '.' in s and not s.startswith('android.') and not s.startswith('http'):
                if len(s.split('.')) >= 2 and s[0].islower():
                    if not r['package']:
                        r['package'] = s

    # detection heuristics
    all_text = ' '.join(r['manifest_strings'])

    root_indicators = ['su', 'Superuser', 'SuperSU', 'Magisk', 'com.topjohnwu.magisk',
                       'eu.chainfire.supersu', 'com.koushikdutta.superuser']
    for ind in root_indicators:
        if ind in all_text:
            r['warnings'].append(f"root detection indicator: {ind}")
            break

    ssl_pin = ['CertificatePinner', 'ssl_pinning', 'X509TrustManager', 'checkServerTrusted',
               'okhttp3.CertificatePinner']
    for ind in ssl_pin:
        if ind in all_text:
            r['warnings'].append(f"SSL pinning indicator: {ind}")
            break

    debug_detect = ['BuildConfig.DEBUG', 'isDebuggable', 'android:debuggable']
    for ind in debug_detect:
        if ind in all_text:
            r['warnings'].append(f"debug detection: {ind}")
            break

    emulator_detect = ['Build.FINGERPRINT', 'generic', 'goldfish', 'Build.MODEL',
                       'google_sdk', 'Emulator', 'Andy', 'Genymotion']
    found_emu = [ind for ind in emulator_detect if ind in all_text]
    if len(found_emu) >= 2:
        r['warnings'].append("emulator detection indicators found")

    zf.close()
    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*60}")
    print(f"  APK ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*60}\n")
    print(f"  file:      {r['filepath']}")
    print(f"  size:      {r['size']:,} bytes")
    if r.get('package'):
        print(f"  package:   {r['package']}")
    print(f"  entries:   {r['entries_count']}")
    print(f"  signed:    {'yes' if r['signed'] else 'no'}")

    print(f"\n  --- hashes ---")
    for algo, h in r['hashes'].items():
        print(f"  {algo}:  {h}")

    if r['dex_files']:
        print(f"\n  --- DEX files ({len(r['dex_files'])}) ---")
        for d in r['dex_files']:
            print(f"    {d['name']:<25s}  {d['size']:>10,} bytes  (compressed: {d['compressed']:,})")

    if r['native_libs']:
        print(f"\n  --- native libraries ---")
        for abi, libs in sorted(r['native_libs'].items()):
            desc = NATIVE_ABIS.get(abi, abi)
            print(f"    [{abi}] ({desc}): {len(libs)} libs")
            if args.native:
                for lib in libs:
                    print(f"      {lib}")

    if r['permissions']:
        print(f"\n  --- permissions ({len(r['permissions'])}) ---")
        for p in sorted(r['permissions']):
            tag = DANGEROUS_PERMISSIONS.get(p, '')
            marker = '  ← DANGEROUS' if tag else ''
            detail = f' ({tag})' if tag else ''
            print(f"    {p}{detail}{marker}")

    if r.get('interesting_files'):
        print(f"\n  --- interesting files ---")
        for f in r['interesting_files'][:20]:
            print(f"    {f}")
        if len(r['interesting_files']) > 20:
            print(f"    ... ({len(r['interesting_files']) - 20} more)")

    if r['warnings']:
        print(f"\n  --- warnings ---")
        for w in r['warnings']:
            print(f"    [!] {w}")

    print(f"\n  --- recommended pipeline ---")
    print(f"    1. apktool d target.apk -o output/")
    print(f"    2. jadx target.apk (DEX → Java)")
    if r['native_libs']:
        print(f"    3. IDA/Ghidra on native .so files")
    print(f"    {'4' if r['native_libs'] else '3'}. frida for runtime hooks (SSL bypass, root bypass)")
    print()


def main():
    ap = argparse.ArgumentParser(description='apk_analyze — APK analyzer. Built by Olivia.')
    ap.add_argument('target', help='APK file to analyze')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--permissions', action='store_true', help='permissions focus')
    ap.add_argument('--native', action='store_true', help='list native libs')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze_apk(args.target)
    if result:
        print_result(result, args)


if __name__ == '__main__':
    main()
