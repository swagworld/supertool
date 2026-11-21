#!/usr/bin/env python3
"""
string_decrypt.py — multi-algorithm string decryptor for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Brute-forces encrypted strings using multiple algorithms:
single-byte XOR, multi-byte XOR (2-8 key len), rolling XOR, RC4 brute,
ADD/SUB ciphers, NOT, ROT, base64+XOR combos, stack string reconstruction.

Usage:
    python string_decrypt.py target.exe
    python string_decrypt.py target.exe --deep
    python string_decrypt.py target.exe --algo xor-multi --key-len 4
    python string_decrypt.py target.exe --region 0x1000:0x2000
    python string_decrypt.py target.exe --json
"""

import sys, os, struct, re, json, argparse, hashlib, base64, itertools

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def printable_ratio(data):
    if not data:
        return 0.0
    count = sum(1 for b in data if 0x20 <= b < 0x7f)
    return count / len(data)


def is_interesting_string(s, min_len=4):
    if len(s) < min_len:
        return False
    # filter out repetitive patterns
    if len(set(s)) < 3:
        return False
    # must have at least one letter
    if not any(c.isalpha() for c in s):
        return False
    return True


def extract_printable(data, min_len=4):
    """Extract printable ASCII runs from decrypted data."""
    strings = []
    current = []
    for b in data:
        if 0x20 <= b < 0x7f:
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                s = ''.join(current)
                if is_interesting_string(s):
                    strings.append(s)
            current = []
    if len(current) >= min_len:
        s = ''.join(current)
        if is_interesting_string(s):
            strings.append(s)
    return strings


# ─── SINGLE-BYTE XOR ──────────────────────────────────────────────
def decrypt_xor_single(data, min_ratio=0.7, min_strings=1):
    results = []
    for key in range(1, 256):
        decoded = bytes(b ^ key for b in data)
        ratio = printable_ratio(decoded)
        if ratio >= min_ratio:
            strings = extract_printable(decoded)
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': 'XOR single-byte',
                    'key': f'0x{key:02X}',
                    'key_bytes': bytes([key]).hex(),
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })
    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:5]


# ─── MULTI-BYTE XOR ───────────────────────────────────────────────
def decrypt_xor_multi(data, key_lengths=None, min_ratio=0.6, min_strings=2):
    if key_lengths is None:
        key_lengths = [2, 3, 4, 5, 6, 7, 8]

    results = []

    for klen in key_lengths:
        if len(data) < klen * 4:
            continue

        # frequency analysis per position to guess key
        key = []
        for pos in range(klen):
            freq = [0] * 256
            for i in range(pos, len(data), klen):
                freq[data[i]] += 1

            # most common byte XOR'd with 0x00 (null) or 0x20 (space) likely gives the key byte
            best_score = -1
            best_kb = 0
            for guess_plain in [0x00, 0x20, 0x0A, 0x0D, 0x09]:
                for kb in range(256):
                    # score: how many bytes decrypt to printable
                    score = 0
                    for i in range(pos, min(len(data), pos + klen * 100), klen):
                        dec = data[i] ^ kb
                        if 0x20 <= dec < 0x7f or dec in (0x0A, 0x0D, 0x09, 0x00):
                            score += 1
                    if score > best_score:
                        best_score = score
                        best_kb = kb
            key.append(best_kb)

        key_bytes = bytes(key)
        if all(k == 0 for k in key):
            continue

        decoded = bytes(data[i] ^ key[i % klen] for i in range(len(data)))
        ratio = printable_ratio(decoded)
        if ratio >= min_ratio:
            strings = extract_printable(decoded)
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': f'XOR multi-byte (len={klen})',
                    'key': key_bytes.hex(),
                    'key_ascii': ''.join(chr(b) if 0x20 <= b < 0x7f else '.' for b in key_bytes),
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })

    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:5]


# ─── ROLLING XOR ──────────────────────────────────────────────────
def decrypt_rolling_xor(data, min_ratio=0.6, min_strings=2):
    results = []
    for seed in range(1, 256):
        decoded = bytearray(len(data))
        key = seed
        for i in range(len(data)):
            decoded[i] = data[i] ^ key
            key = (key + 1) & 0xFF

        ratio = printable_ratio(decoded)
        if ratio >= min_ratio:
            strings = extract_printable(bytes(decoded))
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': 'Rolling XOR (key++)',
                    'key': f'seed=0x{seed:02X}',
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })

    # also try key = prev_ciphertext
    decoded2 = bytearray(len(data))
    if len(data) > 1:
        decoded2[0] = data[0]
        for i in range(1, len(data)):
            decoded2[i] = data[i] ^ data[i-1]
        ratio = printable_ratio(decoded2)
        if ratio >= min_ratio:
            strings = extract_printable(bytes(decoded2))
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': 'Rolling XOR (prev ciphertext)',
                    'key': 'CBC-like chain',
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })

    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:3]


# ─── ADD/SUB CIPHERS ──────────────────────────────────────────────
def decrypt_add_sub(data, min_ratio=0.7, min_strings=1):
    results = []
    for key in range(1, 256):
        # ADD
        decoded_add = bytes((b + key) & 0xFF for b in data)
        ratio = printable_ratio(decoded_add)
        if ratio >= min_ratio:
            strings = extract_printable(decoded_add)
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': 'ADD cipher',
                    'key': f'0x{key:02X}',
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })

        # SUB
        decoded_sub = bytes((b - key) & 0xFF for b in data)
        ratio = printable_ratio(decoded_sub)
        if ratio >= min_ratio:
            strings = extract_printable(decoded_sub)
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': 'SUB cipher',
                    'key': f'0x{key:02X}',
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })

    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:5]


# ─── NOT / NEG ─────────────────────────────────────────────────────
def decrypt_not(data, min_ratio=0.7, min_strings=1):
    results = []
    decoded = bytes(b ^ 0xFF for b in data)
    ratio = printable_ratio(decoded)
    if ratio >= min_ratio:
        strings = extract_printable(decoded)
        if len(strings) >= min_strings:
            results.append({
                'algorithm': 'NOT (XOR 0xFF)',
                'key': '0xFF',
                'printable_ratio': round(ratio, 3),
                'strings': strings[:50],
                'string_count': len(strings),
            })

    decoded_neg = bytes((-b) & 0xFF for b in data)
    ratio = printable_ratio(decoded_neg)
    if ratio >= min_ratio:
        strings = extract_printable(decoded_neg)
        if len(strings) >= min_strings:
            results.append({
                'algorithm': 'NEG (two\'s complement)',
                'key': 'NEG',
                'printable_ratio': round(ratio, 3),
                'strings': strings[:50],
                'string_count': len(strings),
            })
    return results


# ─── ROT (Caesar) ─────────────────────────────────────────────────
def decrypt_rot(data, min_ratio=0.7, min_strings=1):
    results = []
    for shift in range(1, 26):
        decoded = bytearray(len(data))
        for i, b in enumerate(data):
            if 0x41 <= b <= 0x5A:
                decoded[i] = (b - 0x41 + shift) % 26 + 0x41
            elif 0x61 <= b <= 0x7A:
                decoded[i] = (b - 0x61 + shift) % 26 + 0x61
            else:
                decoded[i] = b

        ratio = printable_ratio(decoded)
        if ratio >= min_ratio:
            strings = extract_printable(bytes(decoded))
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': f'ROT{shift}',
                    'key': f'{shift}',
                    'printable_ratio': round(ratio, 3),
                    'strings': strings[:50],
                    'string_count': len(strings),
                })
    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:3]


# ─── BASE64 + XOR COMBO ───────────────────────────────────────────
def decrypt_b64_xor(data, min_strings=1):
    results = []
    # find base64-looking regions
    b64_regions = re.findall(rb'[A-Za-z0-9+/]{16,}={0,2}', data)

    for region in b64_regions[:20]:
        try:
            raw = base64.b64decode(region)
        except Exception:
            continue

        if len(raw) < 4:
            continue

        # try XOR on decoded base64
        for key in range(1, 256):
            decoded = bytes(b ^ key for b in raw)
            strings = extract_printable(decoded, min_len=6)
            if len(strings) >= min_strings:
                results.append({
                    'algorithm': f'Base64 + XOR',
                    'key': f'b64 → XOR 0x{key:02X}',
                    'b64_region_offset': data.find(region),
                    'printable_ratio': round(printable_ratio(decoded), 3),
                    'strings': strings[:20],
                    'string_count': len(strings),
                })
                break

    return results[:5]


# ─── RC4 BRUTE (short keys) ───────────────────────────────────────
def rc4_decrypt(data, key):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(len(data))
    for k in range(len(data)):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out[k] = data[k] ^ S[(S[i] + S[j]) % 256]
    return bytes(out)


def decrypt_rc4_brute(data, max_key_len=2, min_ratio=0.6, min_strings=2):
    """Brute-force RC4 with short keys (1-2 bytes). Expensive for longer keys."""
    results = []
    for klen in range(1, max_key_len + 1):
        for key_val in range(256 ** klen):
            key = key_val.to_bytes(klen, 'big')
            if all(k == 0 for k in key):
                continue
            decoded = rc4_decrypt(data[:512], key)  # only first 512 bytes
            ratio = printable_ratio(decoded)
            if ratio >= min_ratio:
                strings = extract_printable(decoded)
                if len(strings) >= min_strings:
                    results.append({
                        'algorithm': f'RC4 (key_len={klen})',
                        'key': key.hex(),
                        'printable_ratio': round(ratio, 3),
                        'strings': strings[:30],
                        'string_count': len(strings),
                    })
        if len(results) >= 3:
            break

    results.sort(key=lambda r: -r['printable_ratio'])
    return results[:3]


# ─── STACK STRING RECONSTRUCTION ───────────────────────────────────
def find_stack_strings(data):
    """Find mov byte [rbp/rsp+offset], imm8 patterns that build strings on stack."""
    results = []
    # x86: C6 45 XX YY = mov byte [ebp+XX], YY
    # x64: C6 45 XX YY = mov byte [rbp+XX], YY
    # Also: C6 44 24 XX YY = mov byte [rsp+XX], YY

    # find clusters of mov byte instructions
    positions = []
    i = 0
    while i < len(data) - 4:
        if data[i] == 0xC6 and data[i+1] == 0x45:
            offset = struct.unpack_from('b', data, i+2)[0]  # signed
            char = data[i+3]
            if 0x20 <= char < 0x7f:
                positions.append((i, offset, chr(char)))
            i += 4
        elif data[i] == 0xC6 and data[i+1] == 0x44 and data[i+2] == 0x24:
            offset = data[i+3]
            if i + 4 < len(data):
                char = data[i+4]
                if 0x20 <= char < 0x7f:
                    positions.append((i, offset, chr(char)))
            i += 5
        else:
            i += 1

    # cluster nearby mov byte instructions
    if not positions:
        return results

    clusters = []
    current = [positions[0]]
    for pos in positions[1:]:
        if pos[0] - current[-1][0] < 32:
            current.append(pos)
        else:
            if len(current) >= 4:
                clusters.append(current)
            current = [pos]
    if len(current) >= 4:
        clusters.append(current)

    for cluster in clusters:
        # sort by stack offset to reconstruct string
        sorted_chars = sorted(cluster, key=lambda x: x[1])
        reconstructed = ''.join(c[2] for c in sorted_chars)
        if is_interesting_string(reconstructed):
            results.append({
                'algorithm': 'Stack string',
                'offset': f'0x{cluster[0][0]:X}',
                'length': len(cluster),
                'string': reconstructed,
            })

    return results[:50]


def find_encrypted_regions(data, min_size=32, max_regions=20):
    """Find regions with high entropy that might be encrypted strings."""
    import math
    regions = []
    block_size = 64
    i = 0

    while i < len(data) - block_size:
        block = data[i:i + block_size]
        # Shannon entropy
        freq = [0] * 256
        for b in block:
            freq[b] += 1
        entropy = 0.0
        for f in freq:
            if f > 0:
                p = f / block_size
                entropy -= p * math.log2(p)

        if 4.0 < entropy < 7.5:  # sweet spot — encrypted but not compressed
            # find extent of this region
            end = i + block_size
            while end < len(data) - block_size:
                next_block = data[end:end + block_size]
                freq2 = [0] * 256
                for b in next_block:
                    freq2[b] += 1
                e2 = 0.0
                for f in freq2:
                    if f > 0:
                        p = f / block_size
                        e2 -= p * math.log2(p)
                if 4.0 < e2 < 7.5:
                    end += block_size
                else:
                    break

            size = end - i
            if size >= min_size:
                regions.append({
                    'offset': i,
                    'hex_offset': f'0x{i:X}',
                    'size': size,
                    'entropy': round(entropy, 2),
                })
            i = end
        else:
            i += block_size

    return regions[:max_regions]


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'decryptions': [],
        'stack_strings': [],
        'encrypted_regions': [],
    }

    # determine scan region
    if args.region:
        parts = args.region.split(':')
        start = int(parts[0], 16) if parts[0].startswith('0x') else int(parts[0])
        end = int(parts[1], 16) if len(parts) > 1 and parts[1].startswith('0x') else int(parts[1]) if len(parts) > 1 else len(data)
        scan_data = data[start:end]
    else:
        scan_data = data

    # find encrypted regions first
    r['encrypted_regions'] = find_encrypted_regions(scan_data)

    algos = args.algo.split(',') if args.algo else ['xor-single', 'xor-multi', 'rolling', 'add-sub', 'not', 'rot', 'b64-xor', 'stack']
    if args.deep:
        algos.extend(['rc4'])

    # run each algorithm on encrypted regions + full data
    targets = [('full', scan_data)]
    for reg in r['encrypted_regions'][:5]:
        off = reg['offset']
        sz = reg['size']
        targets.append((f"region@{reg['hex_offset']}", scan_data[off:off+sz]))

    for label, target_data in targets:
        if len(target_data) < 4:
            continue

        for algo in algos:
            hits = []
            if algo == 'xor-single':
                hits = decrypt_xor_single(target_data)
            elif algo == 'xor-multi':
                kl = [args.key_len] if args.key_len else None
                hits = decrypt_xor_multi(target_data, key_lengths=kl)
            elif algo == 'rolling':
                hits = decrypt_rolling_xor(target_data)
            elif algo == 'add-sub':
                hits = decrypt_add_sub(target_data)
            elif algo == 'not':
                hits = decrypt_not(target_data)
            elif algo == 'rot':
                hits = decrypt_rot(target_data)
            elif algo == 'b64-xor':
                hits = decrypt_b64_xor(target_data)
            elif algo == 'rc4':
                hits = decrypt_rc4_brute(target_data[:1024])

            for h in hits:
                h['source'] = label
                r['decryptions'].append(h)

        if algo != 'stack' and 'stack' in algos:
            pass  # stack strings checked once below

    # stack strings on full data (not per-region)
    if 'stack' in algos:
        r['stack_strings'] = find_stack_strings(scan_data)

    # deduplicate decryptions by unique string sets
    seen = set()
    unique = []
    for d in r['decryptions']:
        key = (d['algorithm'], d.get('key', ''))
        if key not in seen:
            seen.add(key)
            unique.append(d)
    r['decryptions'] = unique

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  STRING DECRYPTION: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:   {r['filepath']}")
    print(f"  size:   {r['size']:,} bytes")
    print(f"  md5:    {r['md5']}")

    if r['encrypted_regions']:
        print(f"\n  --- ENCRYPTED REGIONS ({len(r['encrypted_regions'])}) ---\n")
        for reg in r['encrypted_regions']:
            print(f"    {reg['hex_offset']:>12s}  {reg['size']:>6d} bytes  entropy: {reg['entropy']}")

    if r['decryptions']:
        print(f"\n  --- DECRYPTED STRINGS ({len(r['decryptions'])} methods found) ---\n")
        for d in r['decryptions']:
            print(f"    [{d['algorithm']}]  key={d.get('key','?')}  ratio={d.get('printable_ratio','?')}  source={d.get('source','?')}")
            print(f"    strings ({d.get('string_count', len(d.get('strings',[])))}):")
            for s in d.get('strings', [])[:15]:
                print(f"      {s}")
            if d.get('string_count', 0) > 15:
                print(f"      ... ({d['string_count'] - 15} more)")
            print()
    else:
        print(f"\n  no decryptions found with current algorithms")

    if r['stack_strings']:
        print(f"\n  --- STACK STRINGS ({len(r['stack_strings'])}) ---\n")
        for ss in r['stack_strings']:
            print(f"    @ {ss['offset']}  [{ss['length']} mov]  \"{ss['string']}\"")

    print()


def main():
    ap = argparse.ArgumentParser(description='string_decrypt — multi-algorithm string decryptor. Built by Olivia.')
    ap.add_argument('target', help='binary to analyze')
    ap.add_argument('--algo', help='algorithms: xor-single,xor-multi,rolling,add-sub,not,rot,b64-xor,rc4,stack')
    ap.add_argument('--deep', action='store_true', help='include expensive algorithms (RC4 brute)')
    ap.add_argument('--key-len', type=int, help='specific key length for multi-byte XOR')
    ap.add_argument('--region', help='scan region offset:end (hex with 0x prefix)')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
