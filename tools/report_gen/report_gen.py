#!/usr/bin/env python3
"""
report_gen.py — combine all supertool outputs into a single HTML report.
Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python report_gen.py target.exe
    python report_gen.py target.exe --output report.html
    python report_gen.py target.exe --capa capa_out.txt --die die_out.txt --floss floss_out.txt
    python report_gen.py --from-json pe_analysis.json ida_functions.json
"""

import sys, os, subprocess, json, argparse, html, hashlib
from datetime import datetime

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)
PYTHON = os.environ.get(
    "SUPERTOOL_PYTHON",
    r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
)

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Supertool Report — {filename}</title>
<style>
:root {{
    --bg: #0d1117; --fg: #c9d1d9; --accent: #58a6ff; --warn: #f85149;
    --green: #3fb950; --yellow: #d29922; --border: #30363d; --card: #161b22;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: var(--bg); color: var(--fg); font: 14px/1.6 'Cascadia Code', 'Consolas', monospace; padding: 20px; max-width: 1200px; margin: auto; }}
h1 {{ color: var(--accent); font-size: 20px; border-bottom: 2px solid var(--accent); padding-bottom: 8px; margin-bottom: 16px; }}
h2 {{ color: var(--accent); font-size: 16px; margin: 24px 0 12px; padding: 4px 8px; background: var(--card); border-left: 3px solid var(--accent); }}
h3 {{ color: var(--yellow); font-size: 14px; margin: 16px 0 8px; }}
.card {{ background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 12px 16px; margin: 8px 0; }}
.warn {{ color: var(--warn); }}
.ok {{ color: var(--green); }}
.info {{ color: var(--yellow); }}
table {{ border-collapse: collapse; width: 100%; margin: 8px 0; }}
th, td {{ padding: 6px 12px; text-align: left; border-bottom: 1px solid var(--border); font-size: 13px; }}
th {{ color: var(--accent); background: var(--card); }}
pre {{ background: #0d1117; border: 1px solid var(--border); padding: 12px; overflow-x: auto; font-size: 12px; border-radius: 4px; max-height: 400px; overflow-y: auto; white-space: pre-wrap; }}
.tag {{ display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 11px; margin: 0 2px; }}
.tag-red {{ background: #f8514920; color: var(--warn); border: 1px solid #f8514940; }}
.tag-yellow {{ background: #d2992220; color: var(--yellow); border: 1px solid #d2992240; }}
.tag-green {{ background: #3fb95020; color: var(--green); border: 1px solid #3fb95040; }}
.tag-blue {{ background: #58a6ff20; color: var(--accent); border: 1px solid #58a6ff40; }}
.toc {{ list-style: none; }}
.toc li {{ padding: 2px 0; }}
.toc a {{ color: var(--accent); text-decoration: none; }}
.toc a:hover {{ text-decoration: underline; }}
.footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 12px; color: #484f58; }}
.entropy-bar {{ font-family: monospace; letter-spacing: 1px; }}
</style>
</head>
<body>
<h1>supertool report — {filename}</h1>
<div class="card">
    <strong>generated:</strong> {timestamp}<br>
    <strong>target:</strong> {filepath}<br>
    <strong>size:</strong> {filesize}<br>
    <strong>Built by Olivia</strong> — <a href="https://discord.gg/ojailbreaks" style="color:var(--accent)">discord.gg/ojailbreaks</a>
</div>

<h2 id="toc">Table of Contents</h2>
<ul class="toc">
{toc}
</ul>

{sections}

<div class="footer">
    Built by Olivia — https://discord.gg/ojailbreaks — supertool report generator
</div>
</body>
</html>"""


def _esc(text):
    return html.escape(str(text))


def _run_tool(cmd, timeout=120):
    try:
        # text=True without an encoding decodes the child's output with the
        # console code page, and a single non-ASCII byte from any analyzer
        # raises UnicodeDecodeError inside subprocess's reader thread - which
        # prints a traceback and loses the whole tool's output.  Pin utf-8.
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding='utf-8', errors='replace',
                           stdin=subprocess.DEVNULL)
        out = r.stdout or ''
        err = r.stderr or ''
        return out + (err if r.returncode != 0 else ''), r.returncode
    except FileNotFoundError:
        return f"tool not found: {cmd[0]}", -1
    except subprocess.TimeoutExpired:
        return "timed out", -2


def _find_tool(folder, exe):
    p = os.path.join(SUPERTOOL_ROOT, 'tools', folder, exe)
    return p if os.path.isfile(p) else exe


def _section(sid, title, content):
    return f'<h2 id="{sid}">{_esc(title)}</h2>\n{content}\n'


def _pre(text):
    return f'<pre>{_esc(text)}</pre>'


def _table(headers, rows):
    h = ''.join(f'<th>{_esc(h)}</th>' for h in headers)
    body = ''
    for row in rows:
        body += '<tr>' + ''.join(f'<td>{_esc(str(c))}</td>' for c in row) + '</tr>\n'
    return f'<table><tr>{h}</tr>\n{body}</table>'


def _tag(text, color='blue'):
    return f'<span class="tag tag-{color}">{_esc(text)}</span>'


def generate_report(target, args):
    sections = []
    toc_items = []
    data = open(target, 'rb').read() if os.path.isfile(target) else b''

    def add(sid, title, content):
        sections.append(_section(sid, title, content))
        toc_items.append(f'<li><a href="#{sid}">{_esc(title)}</a></li>')

    # hashes
    if data:
        hashes = {
            'MD5': hashlib.md5(data).hexdigest(),
            'SHA1': hashlib.sha1(data).hexdigest(),
            'SHA256': hashlib.sha256(data).hexdigest(),
        }
        rows = [[algo, h] for algo, h in hashes.items()]
        add('hashes', 'File Hashes', '<div class="card">' + _table(['Algorithm', 'Hash'], rows) + '</div>')

    # pe_analyze
    pe_analyze = os.path.join(SUPERTOOL_ROOT, 'tools', 'pe_analyze', 'pe_analyze.py')
    if os.path.isfile(pe_analyze):
        output, code = _run_tool([PYTHON, pe_analyze, target, '--json'])
        if code == 0:
            try:
                pe = json.loads(output)
                info_rows = [
                    ['Machine', pe.get('machine', '?')],
                    ['Arch', 'x64' if pe.get('is_64') else 'x86'],
                    ['Timestamp', pe.get('timestamp_str', '?')],
                    ['Entry Point', f"0x{pe.get('entry_point', 0):x}"],
                    ['Image Base', f"0x{pe.get('image_base', 0):x}"],
                    ['Subsystem', pe.get('subsystem', '?')],
                    ['Signed', 'Yes' if pe.get('signed') else 'No'],
                ]
                content = '<div class="card">' + _table(['Field', 'Value'], info_rows) + '</div>'

                if pe.get('sections'):
                    sec_rows = [[s['name'], f"0x{s['vsize']:08x}", f"0x{s['rsize']:08x}",
                                 f"{s['entropy']:.4f}", s['permissions']] for s in pe['sections']]
                    content += '<h3>Sections</h3>' + _table(['Name', 'VSize', 'RSize', 'Entropy', 'Perms'], sec_rows)

                if pe.get('entropy_map'):
                    chars = ' ░▒▓█'
                    bar = ''.join(chars[min(int(e / 8 * 4), 4)] for e in pe['entropy_map'])
                    content += f'<h3>Entropy Map ({pe.get("file_entropy", "?")})</h3><pre class="entropy-bar">[{bar}]</pre>'

                if pe.get('warnings'):
                    content += '<h3>Warnings</h3><div class="card">'
                    for w in pe['warnings']:
                        content += f'<div class="warn">[!] {_esc(w)}</div>'
                    content += '</div>'

                add('pe', 'PE Analysis', content)
            except json.JSONDecodeError:
                add('pe', 'PE Analysis', _pre(output))
        else:
            add('pe', 'PE Analysis', _pre(output))

    # DIE
    if args.die and os.path.isfile(args.die):
        add('die', 'Detect It Easy', _pre(open(args.die).read()))
    else:
        die_exe = _find_tool('DIE', 'diec.exe')
        if os.path.isfile(die_exe):
            output, _ = _run_tool([die_exe, target])
            add('die', 'Detect It Easy', _pre(output))

    # capa
    if args.capa and os.path.isfile(args.capa):
        add('capa', 'capa Capabilities', _pre(open(args.capa).read()))
    else:
        capa_exe = _find_tool('capa', 'capa.exe')
        if os.path.isfile(capa_exe):
            output, _ = _run_tool([capa_exe, target], timeout=180)
            add('capa', 'capa Capabilities', _pre(output))

    # FLOSS
    if args.floss and os.path.isfile(args.floss):
        add('floss', 'FLOSS Strings', _pre(open(args.floss).read()))
    else:
        floss_exe = _find_tool('FLOSS', 'floss.exe')
        if os.path.isfile(floss_exe):
            output, _ = _run_tool([floss_exe, target], timeout=180)
            add('floss', 'FLOSS Strings', _pre(output))

    # YARA scan
    yara_gen = os.path.join(SUPERTOOL_ROOT, 'tools', 'yara_gen', 'yara_gen.py')
    if os.path.isfile(yara_gen):
        output, code = _run_tool([PYTHON, yara_gen, target, '--json'])
        if code == 0:
            try:
                yd = json.loads(output)
                if yd.get('rule'):
                    add('yara', 'YARA Rule (auto-generated)', _pre(yd['rule']))
            except Exception:
                pass

    # hash lookup
    hash_lookup = os.path.join(SUPERTOOL_ROOT, 'tools', 'hash_lookup', 'hash_lookup.py')
    if os.path.isfile(hash_lookup) and data:
        sha = hashlib.sha256(data).hexdigest()
        output, code = _run_tool([PYTHON, hash_lookup, sha, '--json'], timeout=30)
        if code == 0:
            try:
                hd = json.loads(output)
                if hd.get('results'):
                    rows = []
                    for svc, info in hd['results'].items():
                        status = info.get('status', '?')
                        det = info.get('detections', info.get('result', ''))
                        rows.append([svc, status, str(det)])
                    add('hash_lookup', 'Hash Lookup', '<div class="card">' + _table(['Service', 'Status', 'Details'], rows) + '</div>')
            except Exception:
                pass

    # C2 extraction
    c2_extract = os.path.join(SUPERTOOL_ROOT, 'tools', 'c2_extract', 'c2_extract.py')
    if os.path.isfile(c2_extract):
        output, code = _run_tool([PYTHON, c2_extract, target, '--json'])
        if code == 0:
            try:
                cd = json.loads(output)
                c2_content = ''
                for family, results in cd.items():
                    if family in ('file', 'size', 'md5', 'sha256'):
                        continue
                    if results:
                        c2_content += f'<h3>{_esc(family)}</h3><pre>{_esc(json.dumps(results, indent=2)[:3000])}</pre>'
                if c2_content:
                    add('c2', 'C2 Extraction', '<div class="card">' + c2_content + '</div>')
            except Exception:
                pass

    # entropy map
    entropy_map_tool = os.path.join(SUPERTOOL_ROOT, 'tools', 'entropy_map', 'entropy_map.py')
    if os.path.isfile(entropy_map_tool):
        output, code = _run_tool([PYTHON, entropy_map_tool, target, '--json'])
        if code == 0:
            try:
                ed = json.loads(output)
                if ed.get('regions'):
                    rows = [[r['start_hex'], r['end_hex'], f"{r['avg_entropy']:.2f}", r['classification']]
                            for r in ed['regions'][:30]]
                    ent_content = _table(['Start', 'End', 'Entropy', 'Type'], rows)
                    add('entropy', 'Entropy Analysis', '<div class="card">' + ent_content + '</div>')
            except Exception:
                pass

    # anti-debug profile
    anti_debug = os.path.join(SUPERTOOL_ROOT, 'tools', 'anti_debug_lab', 'anti_debug_lab.py')
    if os.path.isfile(anti_debug):
        output, code = _run_tool([PYTHON, anti_debug, target, '--json'])
        if code == 0:
            try:
                ad = json.loads(output)
                if ad.get('checks_found'):
                    rows = [[c['name'], c['category'], c['severity'], c.get('bypass', '')]
                            for c in ad['checks_found'][:20]]
                    cls = ad.get('classification', {})
                    cls_tag = _tag(cls.get('level', '?'), 'red' if cls.get('level') in ('heavy',) else 'yellow')
                    ad_content = f'<div>Protection: {cls_tag}</div>' + _table(['Check', 'Category', 'Severity', 'Bypass'], rows)
                    add('antidebug', 'Anti-Debug Profile', '<div class="card">' + ad_content + '</div>')
            except Exception:
                pass

    # obfuscation detection
    obf_detect = os.path.join(SUPERTOOL_ROOT, 'tools', 'obfuscation_detect', 'obfuscation_detect.py')
    if os.path.isfile(obf_detect):
        output, code = _run_tool([PYTHON, obf_detect, target, '--json'])
        if code == 0:
            try:
                od = json.loads(output)
                if od.get('detections'):
                    rows = [[d['category'], str(d.get('score', 0)), d.get('details', '')]
                            for d in od['detections'] if d.get('score', 0) > 0]
                    if rows:
                        cls = od.get('classification', {})
                        cls_tag = _tag(cls.get('level', '?'), 'red' if cls.get('level') in ('heavy', 'extreme') else 'yellow')
                        ob_content = f'<div>Obfuscation: {cls_tag}</div>' + _table(['Category', 'Score', 'Details'], rows)
                        add('obfuscation', 'Obfuscation Detection', '<div class="card">' + ob_content + '</div>')
            except Exception:
                pass

    # IDA exports
    exports_dir = os.path.join(SUPERTOOL_ROOT, 'exports')
    basename = os.path.splitext(os.path.basename(target))[0]
    for suffix, title in [('_functions.json', 'IDA Functions'), ('_imports.json', 'IDA Imports'), ('_strings.json', 'IDA Strings')]:
        path = os.path.join(exports_dir, basename + suffix)
        if os.path.isfile(path):
            try:
                jdata = json.load(open(path, encoding='utf-8-sig'))
                add(f'ida_{suffix[1:-5]}', title, _pre(json.dumps(jdata, indent=2)[:5000]))
            except Exception:
                pass

    # from-json extra files
    if args.from_json:
        for jf in args.from_json:
            if os.path.isfile(jf):
                try:
                    jdata = json.load(open(jf, encoding='utf-8-sig'))
                    sid = os.path.splitext(os.path.basename(jf))[0].replace(' ', '_')
                    add(sid, os.path.basename(jf), _pre(json.dumps(jdata, indent=2)[:8000]))
                except Exception:
                    add(sid, os.path.basename(jf), _pre(open(jf).read()[:8000]))

    # assemble
    toc = '\n'.join(toc_items)
    report = HTML_TEMPLATE.format(
        filename=_esc(os.path.basename(target)),
        timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        filepath=_esc(target),
        filesize=f"{len(data):,} bytes" if data else "?",
        toc=toc,
        sections='\n'.join(sections),
    )
    return report


def html_to_text(html_str):
    import re as _re
    text = _re.sub(r'<style[^>]*>.*?</style>', '', html_str, flags=_re.DOTALL)
    text = _re.sub(r'<h1[^>]*>', '\n=== ', text)
    text = _re.sub(r'</h1>', ' ===\n', text)
    text = _re.sub(r'<h2[^>]*>', '\n--- ', text)
    text = _re.sub(r'</h2>', ' ---\n', text)
    text = _re.sub(r'<h3[^>]*>', '\n  ', text)
    text = _re.sub(r'</h3>', '\n', text)
    text = _re.sub(r'<tr>', '', text)
    text = _re.sub(r'</tr>', '\n', text)
    text = _re.sub(r'<t[hd][^>]*>', '  ', text)
    text = _re.sub(r'</t[hd]>', '\t', text)
    text = _re.sub(r'<br\s*/?>', '\n', text)
    text = _re.sub(r'<[^>]+>', '', text)
    text = html.unescape(text)
    lines = [l.rstrip() for l in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    return '\n'.join(lines)


def main():
    ap = argparse.ArgumentParser(description='report_gen — HTML/text report builder. Built by Olivia.')
    ap.add_argument('target', help='target binary')
    ap.add_argument('--output', '-o', help='output path')
    ap.add_argument('--text', action='store_true', help='export as plain text instead of HTML')
    ap.add_argument('--capa', help='pre-existing capa output file')
    ap.add_argument('--die', help='pre-existing DIE output file')
    ap.add_argument('--floss', help='pre-existing FLOSS output file')
    ap.add_argument('--from-json', nargs='*', help='additional JSON files to include')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    if args.text:
        default_ext = '.txt'
    else:
        default_ext = '.html'
    # The report goes next to the sample by default, which fails on a
    # read-only location (C:\Windows\System32, a mounted evidence image).
    # Fall back to the working directory instead of dying after doing all
    # the analysis work.
    output = args.output or os.path.splitext(args.target)[0] + '_report' + default_ext
    report = generate_report(args.target, args)

    if args.text:
        report = html_to_text(report)

    try:
        with open(output, 'w', encoding='utf-8') as f:
            f.write(report)
    except (PermissionError, OSError) as exc:
        fallback = os.path.join(os.getcwd(),
                                os.path.basename(os.path.splitext(args.target)[0])
                                + '_report' + default_ext)
        with open(fallback, 'w', encoding='utf-8') as f:
            f.write(report)
        print("  [!] %s: %s" % (os.path.basename(output), exc))
        print("      wrote to %s instead" % fallback)
        output = fallback

    print(f"  [+] report saved: {output}")
    if not args.text:
        print(f"  [+] open in browser to view")


if __name__ == '__main__':
    main()
