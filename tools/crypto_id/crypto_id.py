#!/usr/bin/env python3
"""
crypto_id.py — cryptographic algorithm identifier for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Finds crypto algorithms in binaries by scanning for known constants:
AES S-box/inverse S-box, SHA-1/256/512 IVs, MD5 sine table, RC4 key schedule
patterns, DES permutation tables, ChaCha/Salsa constants, Blowfish P-array,
Twofish MDS, CRC32 table, RSA small primes, elliptic curve constants,
GOST S-boxes, Camellia sigma, SEED S-boxes, TEA/XTEA delta, Base64 alphabet.

Usage:
    python crypto_id.py target.exe
    python crypto_id.py target.exe --json
    python crypto_id.py target.exe --all
    python crypto_id.py target.exe --extract 0x401000
"""

import sys, os, struct, json, argparse, hashlib

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# ─── AES ───────────────────────────────────────────────────────────
AES_SBOX = bytes([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
])

AES_INV_SBOX = bytes([
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
])

# AES round constants
AES_RCON = bytes([0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36])

# AES Te0 table (first 16 bytes — enough for matching)
AES_TE0_PARTIAL = bytes([0xc6,0x63,0x63,0xa5,0xf8,0x7c,0x7c,0x84,0xee,0x77,0x77,0x99,0xf6,0x7b,0x7b,0x8d])
AES_TD0_PARTIAL = bytes([0x51,0xf4,0xa7,0x50,0x7e,0x41,0x65,0x53,0x1a,0x17,0xa4,0xc3,0x3a,0x27,0x5e,0x96])

# ─── SHA ───────────────────────────────────────────────────────────
SHA1_IV = struct.pack('>5I', 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
SHA1_IV_LE = struct.pack('<5I', 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
SHA256_IV = struct.pack('>8I', 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
SHA256_IV_LE = struct.pack('<8I', 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
SHA256_K_PARTIAL = struct.pack('>4I', 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)
SHA256_K_PARTIAL_LE = struct.pack('<4I', 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)
SHA512_IV_PARTIAL = struct.pack('>4Q', 0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
                                       0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1)
SHA512_IV_PARTIAL_LE = struct.pack('<4Q', 0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
                                          0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1)

# ─── MD5 ───────────────────────────────────────────────────────────
MD5_IV = struct.pack('<4I', 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476)
MD5_SINE_TABLE_PARTIAL = struct.pack('<4I', 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee)

# ─── DES ───────────────────────────────────────────────────────────
DES_IP = bytes([
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7,
])
DES_SBOX1 = bytes([
    14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,
    0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
    4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,
    15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13,
])

# ─── ChaCha20 / Salsa20 ───────────────────────────────────────────
CHACHA_CONST = b'expand 32-byte k'
SALSA_CONST = b'expand 32-byte k'
CHACHA_CONST16 = b'expand 16-byte k'

# ─── Blowfish ──────────────────────────────────────────────────────
BLOWFISH_P_PARTIAL = struct.pack('>4I', 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)
BLOWFISH_P_PARTIAL_LE = struct.pack('<4I', 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)
BLOWFISH_S0_PARTIAL = struct.pack('>4I', 0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7)

# ─── Twofish ──────────────────────────────────────────────────────
TWOFISH_MDS0_PARTIAL = struct.pack('<4I', 0xBCBC3275, 0xECEC21F3, 0x202043C6, 0xB3B3C9F4)

# ─── CRC32 ─────────────────────────────────────────────────────────
# The published CRC-32 table opens 0x00000000, 0x77073096, 0xEE0E612C,
# 0x990951BA, 0x076DC419.  The previous "partial" dropped 0x990951BA, so the
# signature matched a table that does not exist and never matched a real one.
CRC32_TABLE_PARTIAL = struct.pack('<5I', 0x00000000, 0x77073096, 0xEE0E612C,
                                  0x990951BA, 0x076DC419)
CRC32_TABLE_PARTIAL_REV = struct.pack('>5I', 0x00000000, 0x77073096, 0xEE0E612C,
                                      0x990951BA, 0x076DC419)

# ─── RC4 ───────────────────────────────────────────────────────────
# RC4 doesn't use constants — detected by key schedule pattern (sequential 0-255 init)
RC4_KSA_INIT = bytes(range(256))

# ─── RSA small primes ─────────────────────────────────────────────
RSA_SMALL_PRIMES_PARTIAL = struct.pack('<8I', 2, 3, 5, 7, 11, 13, 17, 19)

# ─── TEA / XTEA ───────────────────────────────────────────────────
TEA_DELTA = struct.pack('<I', 0x9E3779B9)
TEA_DELTA_BE = struct.pack('>I', 0x9E3779B9)
TEA_GOLDEN = struct.pack('<I', 0x61C88647)

# ─── GOST ──────────────────────────────────────────────────────────
GOST_SBOX_PARTIAL = bytes([4,10,9,2,13,8,0,14,6,11,1,12,7,15,5,3])

# ─── Camellia ──────────────────────────────────────────────────────
CAMELLIA_SIGMA1 = struct.pack('>2I', 0xA09E667F, 0x3BCC908B)
CAMELLIA_SIGMA2 = struct.pack('>2I', 0xB67AE858, 0x4CAA73B2)

# ─── SEED ──────────────────────────────────────────────────────────
SEED_KC_PARTIAL = struct.pack('<4I', 0x9E3779B9, 0x3C6EF373, 0x78DDE6E6, 0xF1BBCDCC)

# ─── Whirlpool ─────────────────────────────────────────────────────
WHIRLPOOL_SBOX_PARTIAL = bytes([0x18,0x23,0xc6,0xe8,0x87,0xb8,0x01,0x4f,0x36,0xa6,0xd2,0xf5,0x79,0x6f,0x91,0x52])

# ─── CAST ──────────────────────────────────────────────────────────
CAST_S1_PARTIAL = struct.pack('>4I', 0x30FB40D4, 0x9FA0FF0B, 0x6BECCD2F, 0x3F258C7A)

# ─── Serpent ───────────────────────────────────────────────────────
SERPENT_PHI = struct.pack('<I', 0x9E3779B9)

# ─── Base64 ────────────────────────────────────────────────────────
BASE64_ALPHABET = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
BASE64URL_ALPHABET = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

# ─── PKCS padding ─────────────────────────────────────────────────
# detected by pattern not constant

# ─── Signatures ────────────────────────────────────────────────────
SIGNATURES = [
    # (name, algorithm, constants, min_match_bytes, confidence, notes)
    ('AES S-box', 'AES', AES_SBOX, 256, 'HIGH', 'Full 256-byte AES forward substitution box'),
    # A 32-byte head of the S-box is what survives in obfuscated and optimised
    # builds; requiring all 256 meant a real AES table went unreported.
    ('AES S-box (partial)', 'AES', AES_SBOX[:32], 32, 'MEDIUM',
     'AES forward S-box opening 32 bytes'),
    ('AES inverse S-box', 'AES', AES_INV_SBOX, 256, 'HIGH', 'Full 256-byte AES inverse substitution box'),
    ('AES inverse S-box (partial)', 'AES', AES_INV_SBOX[:32], 32, 'MEDIUM',
     'AES inverse S-box opening 32 bytes'),
    ('AES Rcon', 'AES', AES_RCON, 10, 'MEDIUM', 'AES round constants'),
    ('AES Te0 table', 'AES', AES_TE0_PARTIAL, 16, 'HIGH', 'AES encryption lookup table (T-table implementation)'),
    ('AES Td0 table', 'AES', AES_TD0_PARTIAL, 16, 'HIGH', 'AES decryption lookup table (T-table implementation)'),

    ('SHA-1 IV (BE)', 'SHA-1', SHA1_IV, 20, 'HIGH', 'SHA-1 initial hash values, big-endian'),
    ('SHA-1 IV (LE)', 'SHA-1', SHA1_IV_LE, 20, 'HIGH', 'SHA-1 initial hash values, little-endian'),
    ('SHA-256 IV (BE)', 'SHA-256', SHA256_IV, 32, 'HIGH', 'SHA-256 initial hash values, big-endian'),
    ('SHA-256 IV (LE)', 'SHA-256', SHA256_IV_LE, 32, 'HIGH', 'SHA-256 initial hash values, little-endian'),
    ('SHA-256 K table (BE)', 'SHA-256', SHA256_K_PARTIAL, 16, 'HIGH', 'SHA-256 round constants (first 4)'),
    ('SHA-256 K table (LE)', 'SHA-256', SHA256_K_PARTIAL_LE, 16, 'HIGH', 'SHA-256 round constants (first 4, LE)'),
    ('SHA-512 IV (BE)', 'SHA-512', SHA512_IV_PARTIAL, 32, 'HIGH', 'SHA-512 initial hash values (first 4, BE)'),
    ('SHA-512 IV (LE)', 'SHA-512', SHA512_IV_PARTIAL_LE, 32, 'HIGH', 'SHA-512 initial hash values (first 4, LE)'),

    ('MD5 IV', 'MD5', MD5_IV, 16, 'HIGH', 'MD5 initial hash values'),
    ('MD5 sine table', 'MD5', MD5_SINE_TABLE_PARTIAL, 16, 'HIGH', 'MD5 T[i] round constants (first 4)'),

    ('DES initial permutation', 'DES', DES_IP, 64, 'HIGH', 'DES IP table'),
    ('DES S-box 1', 'DES', DES_SBOX1, 64, 'HIGH', 'DES substitution box 1'),

    ('ChaCha20/Salsa20 constant', 'ChaCha20/Salsa20', CHACHA_CONST, 16, 'HIGH', '"expand 32-byte k"'),
    ('ChaCha20 constant (16-byte key)', 'ChaCha20', CHACHA_CONST16, 16, 'HIGH', '"expand 16-byte k"'),

    ('Blowfish P-array (BE)', 'Blowfish', BLOWFISH_P_PARTIAL, 16, 'HIGH', 'Blowfish P subkey init (first 4, BE)'),
    ('Blowfish P-array (LE)', 'Blowfish', BLOWFISH_P_PARTIAL_LE, 16, 'HIGH', 'Blowfish P subkey init (first 4, LE)'),
    ('Blowfish S-box 0', 'Blowfish', BLOWFISH_S0_PARTIAL, 16, 'HIGH', 'Blowfish S-box 0 init (first 4)'),

    ('Twofish MDS matrix', 'Twofish', TWOFISH_MDS0_PARTIAL, 16, 'MEDIUM', 'Twofish MDS lookup (first 4)'),

    ('CRC32 table (LE)', 'CRC32', CRC32_TABLE_PARTIAL, 16, 'HIGH', 'CRC32 polynomial table (first 4, LE)'),
    ('CRC32 table (BE)', 'CRC32', CRC32_TABLE_PARTIAL_REV, 16, 'HIGH', 'CRC32 polynomial table (first 4, BE)'),

    ('RC4 KSA init (0-255)', 'RC4', RC4_KSA_INIT, 256, 'MEDIUM', 'RC4 identity permutation (key schedule init)'),

    ('TEA/XTEA delta (LE)', 'TEA/XTEA', TEA_DELTA, 4, 'MEDIUM', 'TEA/XTEA/Serpent golden ratio constant 0x9E3779B9'),
    ('TEA/XTEA delta (BE)', 'TEA/XTEA', TEA_DELTA_BE, 4, 'MEDIUM', 'TEA/XTEA golden ratio constant (BE)'),
    ('TEA sum constant', 'TEA', TEA_GOLDEN, 4, 'LOW', 'TEA sum constant 0x61C88647 (= -0x9E3779B9)'),

    ('GOST S-box', 'GOST', GOST_SBOX_PARTIAL, 16, 'MEDIUM', 'GOST 28147-89 S-box (test parameters)'),

    ('Camellia sigma 1', 'Camellia', CAMELLIA_SIGMA1, 8, 'HIGH', 'Camellia key schedule constant sigma1'),
    ('Camellia sigma 2', 'Camellia', CAMELLIA_SIGMA2, 8, 'HIGH', 'Camellia key schedule constant sigma2'),

    ('SEED KC (LE)', 'SEED', SEED_KC_PARTIAL, 16, 'MEDIUM', 'SEED round constants (first 4)'),

    ('Whirlpool S-box', 'Whirlpool', WHIRLPOOL_SBOX_PARTIAL, 16, 'MEDIUM', 'Whirlpool substitution box (first 16)'),

    ('CAST5 S-box 1', 'CAST5', CAST_S1_PARTIAL, 16, 'MEDIUM', 'CAST5/CAST-128 S-box 1 (first 4)'),

    ('Base64 alphabet', 'Base64', BASE64_ALPHABET, 64, 'LOW', 'Standard Base64 encoding alphabet'),
    ('Base64URL alphabet', 'Base64URL', BASE64URL_ALPHABET, 64, 'LOW', 'URL-safe Base64 encoding alphabet'),

    ('RSA small primes', 'RSA', RSA_SMALL_PRIMES_PARTIAL, 32, 'LOW', 'Small prime table (primality testing)'),
]


def scan_constants(data, find_all=False):
    hits = []
    for name, algo, pattern, min_bytes, confidence, notes in SIGNATURES:
        pos = 0
        while True:
            idx = data.find(pattern, pos)
            if idx == -1:
                break
            hits.append({
                'name': name,
                'algorithm': algo,
                'offset': idx,
                'hex_offset': f'0x{idx:X}',
                'size': len(pattern),
                'confidence': confidence,
                'notes': notes,
            })
            if not find_all:
                break
            pos = idx + 1
    return hits


def scan_rc4_schedule(data):
    """Detect RC4 key schedule by looking for the ascending 0-255 byte pattern."""
    hits = []
    # look for partial sequences (at least 64 consecutive ascending bytes starting from 0)
    for start_val in range(0, 4):
        seq = bytes(range(start_val, start_val + 64))
        pos = 0
        while True:
            idx = data.find(seq, pos)
            if idx == -1:
                break
            # check if it extends further
            extend = 64
            while idx + extend < len(data) and extend < 256 and data[idx + extend] == (start_val + extend) & 0xFF:
                extend += 1
            if extend >= 128:
                hits.append({
                    'name': f'RC4 KSA sequence ({extend} bytes from {start_val})',
                    'algorithm': 'RC4',
                    'offset': idx,
                    'hex_offset': f'0x{idx:X}',
                    'size': extend,
                    'confidence': 'HIGH' if extend >= 200 else 'MEDIUM',
                    'notes': f'Sequential byte pattern {start_val}..{(start_val+extend-1)&0xFF} — RC4 key schedule initialization',
                })
            pos = idx + extend
    return hits


def scan_xor_loops(data):
    """Detect XOR encryption loops by looking for common instruction patterns."""
    hits = []
    # x86: xor [reg+offset], reg/imm patterns
    # 30 XX = xor byte [reg], reg
    # 31 XX = xor dword [reg], reg
    # 80 3X XX = xor byte [reg], imm8
    patterns = [
        (b'\x30', 'XOR byte loop (x86)'),
        (b'\x31', 'XOR dword loop (x86)'),
        (b'\x34', 'XOR al, imm8'),
        (b'\x35', 'XOR eax, imm32'),
    ]
    for pat, desc in patterns:
        pos = 0
        count = 0
        while pos < len(data) - 4:
            idx = data.find(pat, pos, pos + 0x10000)
            if idx == -1:
                break
            # check if followed by loop-ish instructions within 16 bytes
            window = data[idx:idx+20]
            has_loop = False
            for i in range(1, min(16, len(window))):
                if window[i:i+1] in (b'\xE2', b'\x75', b'\x7F', b'\x7C'):  # loop, jnz, jg, jl
                    has_loop = True
                    break
                if window[i:i+2] in (b'\x0F\x85', b'\x0F\x8F'):  # jnz near, jg near
                    has_loop = True
                    break
            if has_loop:
                count += 1
                if count <= 10:
                    hits.append({
                        'name': desc,
                        'algorithm': 'XOR cipher',
                        'offset': idx,
                        'hex_offset': f'0x{idx:X}',
                        'size': 2,
                        'confidence': 'LOW',
                        'notes': 'XOR + loop instruction — possible string/data decryption',
                    })
            pos = idx + 1
    return hits


def scan_pe_sections(data):
    """Map offsets to PE sections for context."""
    sections = {}
    if len(data) < 0x40 or data[:2] != b'MZ':
        return sections
    try:
        pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
        if pe_offset + 6 > len(data) or data[pe_offset:pe_offset+4] != b'PE\x00\x00':
            return sections
        num_sections = struct.unpack_from('<H', data, pe_offset + 6)[0]
        opt_size = struct.unpack_from('<H', data, pe_offset + 20)[0]
        section_start = pe_offset + 24 + opt_size
        for i in range(min(num_sections, 96)):
            off = section_start + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
            vsize = struct.unpack_from('<I', data, off + 8)[0]
            rva = struct.unpack_from('<I', data, off + 12)[0]
            raw_size = struct.unpack_from('<I', data, off + 16)[0]
            raw_ptr = struct.unpack_from('<I', data, off + 20)[0]
            sections[name] = {'rva': rva, 'raw_ptr': raw_ptr, 'raw_size': raw_size, 'vsize': vsize}
    except Exception:
        pass
    return sections


def offset_to_section(offset, sections):
    for name, s in sections.items():
        if s['raw_ptr'] <= offset < s['raw_ptr'] + s['raw_size']:
            return name
    return '(overlay/header)'


def extract_context(data, offset, size=64):
    start = max(0, offset - 16)
    end = min(len(data), offset + size + 16)
    before = data[start:offset].hex()
    match = data[offset:min(offset + size, len(data))].hex()
    after = data[min(offset + size, len(data)):end].hex()
    return before, match, after


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'findings': [],
    }

    hits = scan_constants(data, find_all=args.all)
    hits.extend(scan_rc4_schedule(data))
    if args.xor_loops:
        hits.extend(scan_xor_loops(data))

    sections = scan_pe_sections(data)

    for h in hits:
        h['section'] = offset_to_section(h['offset'], sections)
        if args.extract:
            before, match, after = extract_context(data, h['offset'], h['size'])
            h['context'] = {'before': before, 'match': match, 'after': after}

    # sort by confidence then offset
    conf_order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    hits.sort(key=lambda h: (conf_order.get(h['confidence'], 3), h['offset']))

    r['findings'] = hits

    # summary
    algos = {}
    for h in hits:
        algo = h['algorithm']
        if algo not in algos:
            algos[algo] = {'count': 0, 'max_confidence': 'LOW'}
        algos[algo]['count'] += 1
        if conf_order.get(h['confidence'], 3) < conf_order.get(algos[algo]['max_confidence'], 3):
            algos[algo]['max_confidence'] = h['confidence']
    r['algorithms'] = algos

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  CRYPTO ALGORITHM IDENTIFICATION: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:   {r['filepath']}")
    print(f"  size:   {r['size']:,} bytes")
    print(f"  md5:    {r['md5']}")
    print(f"  sha256: {r['sha256']}")

    if r['algorithms']:
        print(f"\n  --- ALGORITHMS DETECTED ({len(r['algorithms'])}) ---\n")
        for algo, info in sorted(r['algorithms'].items(), key=lambda x: x[1]['count'], reverse=True):
            conf_badge = {'HIGH': '[!!!]', 'MEDIUM': '[!! ]', 'LOW': '[!  ]'}
            badge = conf_badge.get(info['max_confidence'], '[?  ]')
            print(f"    {badge}  {algo:<25s}  {info['count']} hit(s)  (confidence: {info['max_confidence']})")
    else:
        print(f"\n  no crypto constants detected")

    if r['findings']:
        print(f"\n  --- FINDINGS ({len(r['findings'])}) ---\n")
        print(f"    {'OFFSET':>12s}  {'SECTION':<12s}  {'CONF':<6s}  {'ALGORITHM':<20s}  DETAIL")
        print(f"    {'─'*12}  {'─'*12}  {'─'*6}  {'─'*20}  {'─'*30}")
        for h in r['findings']:
            print(f"    {h['hex_offset']:>12s}  {h['section']:<12s}  {h['confidence']:<6s}  {h['algorithm']:<20s}  {h['name']}")
            if h.get('context'):
                ctx = h['context']
                print(f"    {'':>12s}  before: {ctx['before'][:40]}")
                print(f"    {'':>12s}  match:  {ctx['match'][:40]}")
                print(f"    {'':>12s}  after:  {ctx['after'][:40]}")
    print()


def main():
    ap = argparse.ArgumentParser(description='crypto_id — cryptographic algorithm identifier. Built by Olivia.')
    ap.add_argument('target', help='binary to scan')
    ap.add_argument('--all', '-a', action='store_true', help='find all occurrences (not just first)')
    ap.add_argument('--extract', '-e', action='store_true', help='show surrounding bytes for each hit')
    ap.add_argument('--xor-loops', '-x', action='store_true', help='also scan for XOR encryption loops')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
