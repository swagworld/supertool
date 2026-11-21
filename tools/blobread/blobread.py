#!/usr/bin/env python3
"""blobread v2 — blob decoder + analyzer for supertool. Built by Olivia — https://discord.gg/ojailbreaks"""

import sys, os, json, struct, argparse, re, hashlib, zlib, gzip, io
from base64 import b64decode, b64encode, urlsafe_b64decode
from collections import Counter
from pathlib import Path
from urllib.parse import unquote as url_unquote
import math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BANNER = r"""
  ___  _     ___  ___  ___  ___   _   ___
 | _ )| |   / _ \| _ )| _ \| __| /_\ |   \
 | _ \| |__| (_) | _ \|   /| _| / _ \| |) |
 |___/|____|\___/|___/|_|_\|___/_/ \_\___/
  supertool v2 — Built by Olivia
  https://discord.gg/ojailbreaks
"""

try:
    import colorama
    colorama.init()
    C_RED = '\033[91m'
    C_GREEN = '\033[92m'
    C_YELLOW = '\033[93m'
    C_CYAN = '\033[96m'
    C_DIM = '\033[90m'
    C_BOLD = '\033[1m'
    C_RESET = '\033[0m'
except ImportError:
    C_RED = C_GREEN = C_YELLOW = C_CYAN = C_DIM = C_BOLD = C_RESET = ''

MAGIC_TABLE = [
    (b'MZ',             'PE executable (MZ)'),
    (b'\x7fELF',        'ELF binary'),
    (b'\x50\x4b\x03\x04', 'ZIP archive (PK)'),
    (b'\x50\x4b\x05\x06', 'ZIP archive (empty/end)'),
    (b'PK',             'ZIP/DOCX/APK/JAR archive'),
    (b'\x89PNG\r\n\x1a\n', 'PNG image'),
    (b'\xff\xd8\xff',   'JPEG image'),
    (b'GIF87a',         'GIF87a image'),
    (b'GIF89a',         'GIF89a image'),
    (b'%PDF',           'PDF document'),
    (b'\xca\xfe\xba\xbe', 'Java class / Mach-O fat'),
    (b'\xce\xfa\xed\xfe', 'Mach-O 32-bit (LE)'),
    (b'\xcf\xfa\xed\xfe', 'Mach-O 64-bit (LE)'),
    (b'\xfe\xed\xfa\xce', 'Mach-O 32-bit (BE)'),
    (b'\xfe\xed\xfa\xcf', 'Mach-O 64-bit (BE)'),
    (b'Rar!\x1a\x07',   'RAR archive'),
    (b'\x1f\x8b',       'GZIP compressed'),
    (b'\x78\x01',       'ZLIB compressed (low)'),
    (b'\x78\x9c',       'ZLIB compressed (default)'),
    (b'\x78\xda',       'ZLIB compressed (best)'),
    (b'BM',             'BMP image'),
    (b'\x00asm',        'WebAssembly'),
    (b'dex\n',          'Android DEX'),
    (b'\xd0\xcf\x11\xe0', 'OLE2 compound (DOC/XLS/PPT)'),
    (b'RIFF',           'RIFF container (AVI/WAV/WEBP)'),
    (b'\x00\x00\x01\x00', 'ICO icon'),
    (b'SQLite format 3', 'SQLite database'),
    (b'regf',           'Windows registry hive'),
    (b'\x37\x7a\xbc\xaf\x27\x1c', '7z archive'),
    (b'BSDIFF',         'BSDIFF patch'),
    (b'\xed\xab\xee\xdb', 'RPM package'),
    (b'!<arch>\n',      'AR archive / .deb'),
    (b'\x1f\x9d',       'LZW compressed'),
    (b'\x1f\xa0',       'LZH compressed'),
    (b'BZh',            'BZIP2 compressed'),
    (b'\xfd7zXZ\x00',   'XZ compressed'),
    (b'\x04\x22\x4d\x18', 'LZ4 compressed'),
    (b'\x28\xb5\x2f\xfd', 'Zstandard compressed'),
    (b'-----BEGIN ',     'PEM encoded data'),
    (b'<?xml',          'XML document'),
    (b'<!DOCTYPE',      'HTML document'),
    (b'<html',          'HTML document'),
]


# ── detection ──

def detect_type(data: str) -> str:
    stripped = data.strip()
    if not stripped:
        return 'empty'
    if stripped.startswith('-----BEGIN ') and '-----END ' in stripped:
        return 'pem'
    if stripped.count('.') == 2:
        parts = stripped.split('.')
        if all(re.match(r'^[A-Za-z0-9\-_=]+$', p) for p in parts):
            try:
                urlsafe_b64decode(parts[0] + '==')
                urlsafe_b64decode(parts[1] + '==')
                return 'jwt'
            except Exception:
                pass
    if re.match(r'^(%[0-9a-fA-F]{2}|[A-Za-z0-9_.~\-])+$', stripped) and '%' in stripped:
        return 'url'
    if re.match(r'^[0-9a-fA-F]{2}([:\s\-,][0-9a-fA-F]{2})*$', stripped):
        return 'hex'
    if re.match(r'^(0x[0-9a-fA-F]{2}[,\s]*)+$', stripped, re.IGNORECASE):
        return 'hex'
    if re.match(r'^[0-9a-fA-F]+$', stripped) and len(stripped) % 2 == 0 and len(stripped) >= 4:
        return 'hex'
    if re.match(r'^[A-Za-z0-9+/=\s]+$', stripped) and len(stripped.replace(' ', '').replace('\n', '')) > 3:
        cleaned = stripped.replace('\n', '').replace('\r', '').replace(' ', '')
        if len(cleaned) % 4 <= 2:
            try:
                b64decode(cleaned + '=' * (4 - len(cleaned) % 4) if len(cleaned) % 4 else cleaned)
                return 'base64'
            except Exception:
                pass
    if re.match(r'^[A-Za-z0-9\-_]+={0,2}$', stripped) and len(stripped) > 3:
        try:
            urlsafe_b64decode(stripped + '==' if len(stripped) % 4 else stripped)
            return 'base64url'
        except Exception:
            pass
    return 'raw'


# ── decoders ──

def decode_base64(data: str) -> bytes:
    cleaned = re.sub(r'\s', '', data.strip())
    try:
        return b64decode(cleaned)
    except Exception:
        padding = 4 - len(cleaned) % 4
        if padding != 4:
            cleaned += '=' * padding
        return b64decode(cleaned)


def decode_base64url(data: str) -> bytes:
    cleaned = re.sub(r'\s', '', data.strip())
    padding = 4 - len(cleaned) % 4
    if padding != 4:
        cleaned += '=' * padding
    return urlsafe_b64decode(cleaned)


def decode_hex(data: str) -> bytes:
    cleaned = data.strip()
    cleaned = re.sub(r'0x', '', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'[\s\-:,]', '', cleaned)
    return bytes.fromhex(cleaned)


def decode_url(data: str) -> bytes:
    return url_unquote(data.strip()).encode('utf-8')


def decode_pem(data: str) -> bytes:
    lines = data.strip().splitlines()
    b64_lines = [l for l in lines if not l.startswith('-----')]
    return b64decode(''.join(b64_lines))


def decode_jwt(data: str) -> dict:
    parts = data.strip().split('.')
    result = {'_raw_parts': len(parts)}
    labels = ['header', 'payload', 'signature']
    for i, part in enumerate(parts):
        label = labels[i] if i < len(labels) else f'part_{i}'
        if i < 2:
            try:
                decoded = decode_base64url(part)
                result[label] = json.loads(decoded.decode('utf-8'))
            except Exception as e:
                result[label] = f'[decode error: {e}]'
                try:
                    result[f'{label}_raw'] = decode_base64url(part).hex()
                except Exception:
                    pass
        else:
            try:
                raw = decode_base64url(part)
                result[label] = raw.hex()
                result[f'{label}_bytes'] = len(raw)
                result[f'{label}_algo_hint'] = _guess_sig_algo(raw)
            except Exception:
                result[label] = part
    return result


def _guess_sig_algo(sig_bytes: bytes) -> str:
    n = len(sig_bytes)
    if n == 32:
        return 'Ed25519 or HMAC-SHA256'
    if n == 64:
        return 'Ed25519 (full) or ES256 (P-256)'
    if n == 48:
        return 'HMAC-SHA384 or ES384'
    if n == 66:
        return 'ES384 (P-384)'
    if n == 96:
        return 'ES512 (P-521)'
    if n == 128:
        return 'RS256/RS384/RS512 (1024-bit)'
    if n == 256:
        return 'RS256/RS384/RS512 (2048-bit)'
    if n == 512:
        return 'RS256/RS384/RS512 (4096-bit)'
    return f'{n} bytes — unknown'


# ── analysis ──

def compute_hashes(data: bytes) -> dict:
    return {
        'md5':    hashlib.md5(data).hexdigest(),
        'sha1':   hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'crc32':  f'{zlib.crc32(data) & 0xffffffff:08x}',
    }


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = Counter(data)
    return -sum((c / len(data)) * math.log2(c / len(data)) for c in freq.values())


def entropy_map(data: bytes, cells: int = 64) -> str:
    if len(data) < cells:
        cells = len(data) or 1
    chunk_size = len(data) // cells
    bars = ' ▁▂▃▄▅▆▇█'
    result = []
    for i in range(cells):
        chunk = data[i * chunk_size:(i + 1) * chunk_size]
        e = entropy(chunk)
        idx = min(int(e / 8.0 * (len(bars) - 1)), len(bars) - 1)
        result.append(bars[idx])
    return ''.join(result)


def identify_magic(data: bytes) -> str:
    for magic, desc in MAGIC_TABLE:
        if data[:len(magic)] == magic:
            return desc
    if len(data) > 0:
        try:
            text = data.decode('utf-8')
            t = text.strip()
            if t.startswith('{') or t.startswith('['):
                return 'JSON (UTF-8)'
            if t.startswith('<'):
                return 'XML/HTML (UTF-8)'
        except Exception:
            pass
        try:
            text = data.decode('utf-16-le')
            t = text.strip()
            if t.startswith('{'):
                return 'JSON (UTF-16LE)'
        except Exception:
            pass
    return ''


def hexdump(data: bytes, width: int = 16, limit: int = 512, offset_base: int = 0, color: bool = True) -> str:
    lines = []
    show = data[:limit]
    for i in range(0, len(show), width):
        chunk = show[i:i+width]
        hex_parts = []
        for b in chunk:
            if color and b == 0:
                hex_parts.append(f'{C_DIM}00{C_RESET}')
            elif color and 32 <= b < 127:
                hex_parts.append(f'{C_GREEN}{b:02x}{C_RESET}')
            else:
                hex_parts.append(f'{b:02x}')
        hex_str = ' '.join(hex_parts)
        raw_hex = ' '.join(f'{b:02x}' for b in chunk)
        padding = (width * 3 - len(raw_hex)) * ' '
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        addr = offset_base + i
        lines.append(f'  {C_DIM}{addr:08x}{C_RESET}  {hex_str}{padding}  {C_DIM}|{C_RESET}{ascii_part}{C_DIM}|{C_RESET}')
    if len(data) > limit:
        lines.append(f'  {C_DIM}... ({len(data) - limit} more bytes, {len(data)} total){C_RESET}')
    return '\n'.join(lines)


def extract_strings(data: bytes, min_len: int = 4) -> list:
    strings = []
    current = []
    offset = 0
    start = 0
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if not current:
                start = i
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                strings.append((start, ''.join(current)))
            current = []
    if len(current) >= min_len:
        strings.append((start, ''.join(current)))
    return strings


def xor_brute(data: bytes, max_key: int = 255, min_printable: float = 0.8, sample: int = 256) -> list:
    sample_data = data[:sample]
    results = []
    for key in range(1, max_key + 1):
        decoded = bytes(b ^ key for b in sample_data)
        printable = sum(1 for b in decoded if 32 <= b < 127 or b in (9, 10, 13)) / len(decoded)
        if printable >= min_printable:
            preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in decoded[:80])
            results.append((key, printable, preview))
    results.sort(key=lambda x: -x[1])
    return results[:5]


def try_decompress(data: bytes) -> tuple:
    try:
        result = zlib.decompress(data)
        return ('zlib', result)
    except Exception:
        pass
    try:
        result = zlib.decompress(data, -zlib.MAX_WBITS)
        return ('raw deflate', result)
    except Exception:
        pass
    try:
        result = gzip.decompress(data)
        return ('gzip', result)
    except Exception:
        pass
    return (None, None)


def multi_layer_decode(data: str, max_depth: int = 5) -> list:
    layers = []
    current = data
    for depth in range(max_depth):
        dtype = detect_type(current) if isinstance(current, str) else 'raw'
        if dtype in ('base64', 'base64url') and isinstance(current, str):
            try:
                decoded = decode_base64(current) if dtype == 'base64' else decode_base64url(current)
                layers.append((dtype, len(decoded)))
                try:
                    current = decoded.decode('utf-8')
                    if detect_type(current) in ('raw', 'empty'):
                        break
                except Exception:
                    break
            except Exception:
                break
        else:
            break
    return layers


def pe_header_peek(data: bytes) -> dict:
    if len(data) < 64 or data[:2] != b'MZ':
        return {}
    info = {}
    try:
        pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
        if pe_offset + 24 > len(data):
            return info
        if data[pe_offset:pe_offset+4] != b'PE\x00\x00':
            return info
        machine = struct.unpack_from('<H', data, pe_offset + 4)[0]
        machines = {0x14c: 'x86 (i386)', 0x8664: 'x64 (AMD64)', 0x1c0: 'ARM', 0xaa64: 'ARM64'}
        info['machine'] = machines.get(machine, f'0x{machine:04x}')
        num_sections = struct.unpack_from('<H', data, pe_offset + 6)[0]
        info['sections'] = num_sections
        timestamp = struct.unpack_from('<I', data, pe_offset + 8)[0]
        if timestamp > 0:
            import datetime
            try:
                info['timestamp'] = datetime.datetime.fromtimestamp(timestamp).isoformat()
            except Exception:
                info['timestamp'] = f'0x{timestamp:08x}'
        chars = struct.unpack_from('<H', data, pe_offset + 22)[0]
        flags = []
        if chars & 0x0002: flags.append('EXECUTABLE')
        if chars & 0x2000: flags.append('DLL')
        if chars & 0x0020: flags.append('LARGE_ADDRESS_AWARE')
        if chars & 0x0001: flags.append('NO_RELOCS')
        info['characteristics'] = ' | '.join(flags) if flags else f'0x{chars:04x}'
        opt_offset = pe_offset + 24
        if opt_offset + 2 <= len(data):
            opt_magic = struct.unpack_from('<H', data, opt_offset)[0]
            info['pe_format'] = 'PE32+' if opt_magic == 0x20b else 'PE32' if opt_magic == 0x10b else f'0x{opt_magic:04x}'
            if opt_magic == 0x10b and opt_offset + 28 <= len(data):
                info['entry_point'] = f'0x{struct.unpack_from("<I", data, opt_offset + 16)[0]:08x}'
            elif opt_magic == 0x20b and opt_offset + 28 <= len(data):
                info['entry_point'] = f'0x{struct.unpack_from("<I", data, opt_offset + 16)[0]:08x}'
            sub_offset = opt_offset + (68 if opt_magic == 0x10b else 88)
            if sub_offset + 2 <= len(data):
                subsys = struct.unpack_from('<H', data, sub_offset)[0]
                subsystems = {1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI', 7: 'POSIX_CUI', 9: 'WINDOWS_CE', 14: 'EFI'}
                info['subsystem'] = subsystems.get(subsys, f'0x{subsys:04x}')
    except Exception:
        pass
    return info


# ── output ──

def p(msg='', tag=None):
    if tag == '+':
        print(f'  {C_GREEN}[+]{C_RESET} {msg}')
    elif tag == '!':
        print(f'  {C_RED}[!]{C_RESET} {msg}')
    elif tag == '~':
        print(f'  {C_YELLOW}[~]{C_RESET} {msg}')
    elif tag == '*':
        print(f'  {C_CYAN}[*]{C_RESET} {msg}')
    elif tag == 'h':
        print(f'\n  {C_BOLD}=== {msg} ==={C_RESET}\n')
    else:
        print(f'  {msg}')


def process_blob(data: str, force_type: str = None, output_file: str = None, do_xor: bool = False,
                 do_decompress: bool = False, do_layers: bool = False, hexdump_limit: int = 512,
                 strings_min: int = 6, json_output: bool = False):
    print(BANNER)

    blob_type = force_type or detect_type(data)
    p(f'detected type: {C_BOLD}{blob_type}{C_RESET}', '+')
    p(f'input length:  {len(data.strip())} chars', '+')

    if do_layers and blob_type in ('base64', 'base64url'):
        layers = multi_layer_decode(data)
        if len(layers) > 1:
            p(f'multi-layer: {" → ".join(f"{t} ({s}B)" for t, s in layers)}', '*')

    # ── JWT ──
    if blob_type == 'jwt':
        result = decode_jwt(data)
        p('JWT DECODE', 'h')
        header = result.get('header', {})
        payload = result.get('payload', {})
        if isinstance(header, dict):
            p(f'{C_DIM}[header]{C_RESET}')
            p(json.dumps(header, indent=4, default=str))
            print()
        if isinstance(payload, dict):
            p(f'{C_DIM}[payload]{C_RESET}')
            p(json.dumps(payload, indent=4, default=str))
            print()
            import datetime
            for field, label in [('exp', 'expiry'), ('iat', 'issued'), ('nbf', 'not_before')]:
                if field in payload:
                    try:
                        dt = datetime.datetime.fromtimestamp(payload[field])
                        extra = ''
                        if field == 'exp':
                            status = 'EXPIRED' if datetime.datetime.now() > dt else 'VALID'
                            color = C_RED if status == 'EXPIRED' else C_GREEN
                            extra = f' ({color}{status}{C_RESET})'
                        p(f'{label}: {dt.isoformat()}{extra}', '*')
                    except Exception:
                        pass
            if 'sub' in payload:
                p(f'subject: {payload["sub"]}', '*')
            if 'iss' in payload:
                p(f'issuer: {payload["iss"]}', '*')
            if 'aud' in payload:
                p(f'audience: {payload["aud"]}', '*')
        sig = result.get('signature', '')
        sig_bytes = result.get('signature_bytes', 0)
        sig_hint = result.get('signature_algo_hint', '')
        if sig:
            print()
            p(f'{C_DIM}[signature]{C_RESET} {sig[:64]}{"..." if len(str(sig)) > 64 else ""}')
            if sig_bytes:
                p(f'sig length: {sig_bytes} bytes — {sig_hint}')
        alg = header.get('alg', '') if isinstance(header, dict) else ''
        if alg:
            p(f'algorithm: {C_BOLD}{alg}{C_RESET}', '*')
        print()
        if json_output:
            p('JSON OUTPUT', 'h')
            p(json.dumps(result, indent=2, default=str))
        return

    # ── decode ──
    if blob_type == 'base64':
        decoded = decode_base64(data)
    elif blob_type == 'base64url':
        decoded = decode_base64url(data)
    elif blob_type == 'hex':
        decoded = decode_hex(data)
    elif blob_type == 'url':
        decoded = decode_url(data)
    elif blob_type == 'pem':
        decoded = decode_pem(data)
        pem_type = ''
        m = re.search(r'-----BEGIN (.+?)-----', data)
        if m:
            pem_type = m.group(1)
            p(f'PEM type: {C_BOLD}{pem_type}{C_RESET}', '+')
    elif blob_type == 'raw':
        if os.path.isfile(data.strip()):
            with open(data.strip(), 'rb') as f:
                decoded = f.read()
            p(f'read file: {data.strip()}', '+')
        else:
            decoded = data.encode('utf-8')
    else:
        decoded = data.encode('utf-8')

    # ── hashes ──
    hashes = compute_hashes(decoded)
    ent = entropy(decoded)
    magic = identify_magic(decoded)
    printable_ratio = sum(1 for b in decoded if 32 <= b < 127) / len(decoded) if decoded else 0
    nulls = decoded.count(0)

    p('BLOB ANALYSIS', 'h')
    p(f'size:            {len(decoded)} bytes (0x{len(decoded):x})')
    p(f'md5:             {hashes["md5"]}')
    p(f'sha1:            {hashes["sha1"]}')
    p(f'sha256:          {hashes["sha256"]}')
    p(f'crc32:           {hashes["crc32"]}')
    print()

    ent_color = C_RED if ent > 7.5 else C_YELLOW if ent > 6.5 else C_GREEN
    p(f'entropy:         {ent_color}{ent:.4f}{C_RESET} / 8.0')
    if len(decoded) >= 64:
        emap = entropy_map(decoded)
        p(f'entropy map:     [{emap}]')
    p(f'printable:       {printable_ratio*100:.1f}%')
    p(f'null bytes:      {nulls}')
    if magic:
        p(f'magic:           {C_BOLD}{magic}{C_RESET}')

    if ent > 7.5:
        p('high entropy — likely encrypted or compressed', '!')
    elif ent > 6.5:
        p('moderate-high entropy — possibly compressed or encoded', '~')
    elif ent < 3.0 and len(decoded) > 16:
        p('low entropy — structured or padded data', '~')

    # ── PE header peek ──
    pe = pe_header_peek(decoded)
    if pe:
        p('PE HEADER', 'h')
        for k, v in pe.items():
            p(f'{k:20s} {v}')

    # ── decompress ──
    if do_decompress or magic and ('compressed' in magic.lower() or 'GZIP' in magic or 'ZLIB' in magic):
        method, decompressed = try_decompress(decoded)
        if method:
            p('DECOMPRESSION', 'h')
            p(f'method: {method}', '+')
            p(f'decompressed size: {len(decompressed)} bytes (0x{len(decompressed):x})', '+')
            inner_magic = identify_magic(decompressed)
            if inner_magic:
                p(f'inner magic: {C_BOLD}{inner_magic}{C_RESET}', '+')
            inner_ent = entropy(decompressed)
            p(f'inner entropy: {inner_ent:.4f} / 8.0')
            if output_file:
                decoded = decompressed
                p(f'using decompressed data for output', '*')

    # ── hexdump ──
    p('HEXDUMP', 'h')
    print(hexdump(decoded, limit=hexdump_limit))

    # ── text ──
    try:
        text = decoded.decode('utf-8')
        p('UTF-8 TEXT', 'h')
        preview = text[:2000]
        for line in preview.splitlines()[:50]:
            p(f'  {line}')
        if len(text) > 2000:
            p(f'{C_DIM}... ({len(text) - 2000} more chars){C_RESET}')

        if text.strip().startswith('{') or text.strip().startswith('['):
            try:
                parsed = json.loads(text)
                p('JSON PARSE', 'h')
                formatted = json.dumps(parsed, indent=2, default=str)
                for line in formatted[:3000].splitlines():
                    p(f'  {line}')
                if len(formatted) > 3000:
                    p(f'{C_DIM}... truncated{C_RESET}')
            except Exception:
                pass
    except Exception:
        pass

    # ── strings ──
    strings = extract_strings(decoded, min_len=strings_min)
    if strings:
        p(f'STRINGS ({len(strings)} found, min {strings_min} chars)', 'h')
        for offset, s in strings[:60]:
            classified = classify_string(s)
            tag = f' {C_CYAN}<{classified}>{C_RESET}' if classified else ''
            p(f'  {C_DIM}{offset:08x}{C_RESET}  {s}{tag}')
        if len(strings) > 60:
            p(f'{C_DIM}... ({len(strings) - 60} more){C_RESET}')

    # ── xor brute ──
    if do_xor:
        p('XOR BRUTE FORCE', 'h')
        results = xor_brute(decoded)
        if results:
            for key, ratio, preview in results:
                p(f'key 0x{key:02x} ({ratio*100:.0f}% printable): {preview}')
        else:
            p('no single-byte XOR key found with ≥80% printable output', '~')

    # ── output ──
    if output_file:
        with open(output_file, 'wb') as f:
            f.write(decoded)
        p(f'decoded bytes written to: {output_file}', '+')
        print()

    if json_output:
        p('JSON REPORT', 'h')
        report = {
            'type': blob_type,
            'size': len(decoded),
            'hashes': hashes,
            'entropy': round(ent, 4),
            'printable_ratio': round(printable_ratio, 4),
            'nulls': nulls,
            'magic': magic,
            'strings_count': len(strings),
        }
        if pe:
            report['pe'] = pe
        p(json.dumps(report, indent=2))

    print()


def classify_string(s: str) -> str:
    s_lower = s.lower()
    if re.match(r'https?://', s, re.IGNORECASE):
        return 'url'
    if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s):
        return 'ip'
    if re.match(r'[a-zA-Z]:\\', s) or s.startswith('/usr/') or s.startswith('/etc/'):
        return 'path'
    if re.match(r'HKEY_', s):
        return 'registry'
    if re.match(r'[0-9a-f]{8}-[0-9a-f]{4}-', s, re.IGNORECASE):
        return 'guid'
    if '@' in s and '.' in s.split('@')[-1]:
        return 'email'
    if any(k in s_lower for k in ('password', 'passwd', 'secret', 'token', 'api_key', 'apikey', 'private')):
        return 'sensitive'
    if any(k in s_lower for k in ('license', 'trial', 'expire', 'activate', 'register', 'serial')):
        return 'licensing'
    if s.startswith('-----BEGIN '):
        return 'pem'
    return ''


def compare_blobs(data_a: str, data_b: str, type_a: str = None, type_b: str = None):
    print(BANNER)
    p('BLOB COMPARE', 'h')

    type_a = type_a or detect_type(data_a)
    type_b = type_b or detect_type(data_b)

    def resolve(data, dtype):
        if dtype == 'base64': return decode_base64(data)
        if dtype == 'base64url': return decode_base64url(data)
        if dtype == 'hex': return decode_hex(data)
        if dtype == 'url': return decode_url(data)
        if os.path.isfile(data.strip()):
            with open(data.strip(), 'rb') as f: return f.read()
        return data.encode('utf-8')

    bytes_a = resolve(data_a, type_a)
    bytes_b = resolve(data_b, type_b)

    p(f'A: {len(bytes_a)} bytes ({type_a}), sha256: {hashlib.sha256(bytes_a).hexdigest()[:16]}...')
    p(f'B: {len(bytes_b)} bytes ({type_b}), sha256: {hashlib.sha256(bytes_b).hexdigest()[:16]}...')
    print()

    if bytes_a == bytes_b:
        p('blobs are IDENTICAL', '+')
        return

    p(f'size diff: {len(bytes_b) - len(bytes_a):+d} bytes', '~')
    p(f'entropy A: {entropy(bytes_a):.4f}  B: {entropy(bytes_b):.4f}')

    min_len = min(len(bytes_a), len(bytes_b))
    diffs = []
    for i in range(min_len):
        if bytes_a[i] != bytes_b[i]:
            diffs.append(i)
    tail_diff = abs(len(bytes_a) - len(bytes_b))

    p(f'byte diffs: {len(diffs)} in shared range + {tail_diff} in tail', '~')

    if diffs and len(diffs) <= 32:
        print()
        p('DIFF OFFSETS', 'h')
        for off in diffs[:32]:
            p(f'  0x{off:08x}  A: {bytes_a[off]:02x}  B: {bytes_b[off]:02x}')

    if len(diffs) == 0 and tail_diff > 0:
        longer = 'B' if len(bytes_b) > len(bytes_a) else 'A'
        p(f'identical prefix — {longer} has {tail_diff} extra trailing bytes', '*')

    xor_keys = set()
    for off in diffs[:256]:
        xor_keys.add(bytes_a[off] ^ bytes_b[off])
    if len(xor_keys) == 1:
        key = xor_keys.pop()
        p(f'single XOR key between A and B: 0x{key:02x}', '!')

    print()


# ── main ──

def main():
    parser = argparse.ArgumentParser(
        description='blobread v2 — decode and analyze blobs. Built by Olivia — https://discord.gg/ojailbreaks',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Examples:\n'
               '  blobread.py SGVsbG8=                        # base64\n'
               '  blobread.py -t jwt eyJhbGci...              # JWT decode\n'
               '  blobread.py "4d 5a 90 00"                   # hex bytes\n'
               '  blobread.py -f dump.b64 -o decoded.bin      # file in, binary out\n'
               '  blobread.py --xor encrypted.bin             # XOR brute force\n'
               '  blobread.py --decompress payload.gz         # auto-decompress\n'
               '  blobread.py --layers nested_b64             # multi-layer decode\n'
               '  blobread.py --compare blob_a.bin blob_b.bin # diff two blobs\n'
               '  echo blob | blobread.py --stdin             # pipe\n'
    )
    parser.add_argument('blob', nargs='?', help='blob string or file path')
    parser.add_argument('-f', '--file', help='read blob from file')
    parser.add_argument('-t', '--type', choices=['base64', 'base64url', 'hex', 'jwt', 'raw', 'url', 'pem'],
                        help='force blob type (auto-detect if omitted)')
    parser.add_argument('-o', '--output', help='write decoded bytes to file')
    parser.add_argument('--stdin', action='store_true', help='read blob from stdin')
    parser.add_argument('--xor', action='store_true', help='try single-byte XOR brute force')
    parser.add_argument('--decompress', action='store_true', help='try zlib/gzip/deflate decompression')
    parser.add_argument('--layers', action='store_true', help='detect multi-layer encoding (b64 in b64)')
    parser.add_argument('--hexdump-size', type=int, default=512, help='hexdump byte limit (default 512)')
    parser.add_argument('--strings-min', type=int, default=6, help='min string length (default 6)')
    parser.add_argument('--json', action='store_true', help='append JSON report')
    parser.add_argument('--compare', nargs=2, metavar=('A', 'B'), help='compare two blobs (strings or file paths)')
    args = parser.parse_args()

    if args.compare:
        a_data = open(args.compare[0], 'r', errors='replace').read() if os.path.isfile(args.compare[0]) else args.compare[0]
        b_data = open(args.compare[1], 'r', errors='replace').read() if os.path.isfile(args.compare[1]) else args.compare[1]
        compare_blobs(a_data, b_data)
        return

    if args.stdin:
        data = sys.stdin.read()
    elif args.file:
        with open(args.file, 'r', encoding='utf-8', errors='replace') as f:
            data = f.read()
    elif args.blob:
        data = args.blob
    else:
        parser.print_help()
        sys.exit(1)

    process_blob(data, force_type=args.type, output_file=args.output, do_xor=args.xor,
                 do_decompress=args.decompress, do_layers=args.layers, hexdump_limit=args.hexdump_size,
                 strings_min=args.strings_min, json_output=args.json)


if __name__ == '__main__':
    main()
