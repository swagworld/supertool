#!/usr/bin/env python3
"""hex_cystrings — recover behavior clues from a Cython/native .pyd's strings.

Cython compiles .pyx -> C -> native and there is NO source decompiler, but the
compiled module still embeds every string literal the code used: qualified
names, docstrings, dict/JSON keys, format strings, error messages, endpoint
URLs, and protocol/field constants. Pulling and categorizing them recovers a lot
of real behavior even when the .pyx is gone.

Categorizes ASCII/UTF-16 strings into: urls, dotted names, format strings,
messages, identifiers/keys, cython-internal (__pyx_...), and other.

Usage:  python hex_cystrings.py <module.pyd> [--out dump.txt] [--min 4]
"""
import argparse
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def ascii_strings(data, minlen):
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode('ascii'))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode('ascii'))
    return out


def utf16_strings(data, minlen):
    # naive UTF-16LE: runs of <ascii><00>
    out = []
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % minlen, data):
        out.append(m.group().decode('utf-16-le'))
    return out


URL = re.compile(r'^[a-z]+://|\.(org|com|net|io)(/|$)')
DOTTED = re.compile(r'^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)+$')
IDENT = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{2,}$')
FMT = re.compile(r'%[sdrfx]|\{[\w:.]*\}')
MSG = re.compile(r'[a-z] [a-z]')          # has a space between lowercase words
NOISE = re.compile(r'^(__pyx|__Pyx|_pyx|Py[A-Z]\w+_|clone|stringsource|'
                   r'src[\\/]|<module>|<stringsource>)')


def categorize(strings):
    cats = {'urls': set(), 'dotted': set(), 'format': set(), 'messages': set(),
            'identifiers': set(), 'cython_internal': set(), 'other': set()}
    for s in strings:
        s = s.strip()
        if len(s) < 3:
            continue
        if NOISE.search(s):
            cats['cython_internal'].add(s)
        elif URL.search(s):
            cats['urls'].add(s)
        elif DOTTED.match(s) and ' ' not in s:
            cats['dotted'].add(s)
        elif FMT.search(s):
            cats['format'].add(s)
        elif MSG.search(s) and ' ' in s:
            cats['messages'].add(s)
        elif IDENT.match(s):
            cats['identifiers'].add(s)
        else:
            cats['other'].add(s)
    return cats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pyd')
    ap.add_argument('--out')
    ap.add_argument('--min', type=int, default=4)
    a = ap.parse_args()
    data = open(a.pyd, 'rb').read()
    strings = ascii_strings(data, a.min) + utf16_strings(data, a.min)
    cats = categorize(strings)
    lines = [f'# hex_cystrings: string/constant recovery from {a.pyd}',
             f'# {len(strings)} raw strings -> categorized (behavior clues, NOT source)', '']
    order = ['urls', 'dotted', 'format', 'messages', 'identifiers', 'other',
             'cython_internal']
    for c in order:
        items = sorted(cats[c])
        if not items:
            continue
        lines.append(f'\n===== {c} ({len(items)}) =====')
        lines += items
    text = '\n'.join(lines)
    if a.out:
        open(a.out, 'w', encoding='utf-8').write(text)
        print(f'{a.pyd}: ' + '  '.join(f'{c}={len(cats[c])}' for c in order))
    else:
        sys.stdout.buffer.write(text.encode('utf-8', 'replace'))


if __name__ == '__main__':
    main()
