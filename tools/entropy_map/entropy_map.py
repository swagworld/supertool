#!/usr/bin/env python3
"""
entropy_map.py — Deep entropy visualizer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Generates sliding-window entropy analysis with HTML heatmap output.
Identifies packed, encrypted, compressed, and high-entropy regions.

Usage:
    python entropy_map.py target.exe
    python entropy_map.py target.exe --window 512 --step 128
    python entropy_map.py target.exe --html report.html
    python entropy_map.py target.exe --json
"""

import sys, os, struct, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    length = len(data)
    for f in freq:
        if f > 0:
            p = f / length
            ent -= p * math.log2(p)
    return ent


def sliding_entropy(data, window=256, step=64):
    """Calculate entropy with sliding window."""
    results = []
    for offset in range(0, len(data) - window + 1, step):
        chunk = data[offset:offset + window]
        ent = entropy(chunk)
        results.append({
            'offset': offset,
            'entropy': round(ent, 4),
        })
    return results


def classify_region(avg_entropy, length):
    if avg_entropy >= 7.9:
        return 'encrypted/random', '#FF0000'
    elif avg_entropy >= 7.0:
        return 'compressed/packed', '#FF6600'
    elif avg_entropy >= 5.5:
        return 'mixed code/data', '#FFCC00'
    elif avg_entropy >= 3.5:
        return 'native code', '#66CC00'
    elif avg_entropy >= 1.5:
        return 'structured data', '#0099FF'
    else:
        return 'sparse/null', '#333333'


def find_regions(entropy_data, threshold_high=7.0, threshold_low=4.0, step=64):
    """Find contiguous high-entropy and low-entropy regions."""
    regions = []
    if not entropy_data:
        return regions

    current_type = None
    region_start = 0
    region_values = []

    for entry in entropy_data:
        if entry['entropy'] >= threshold_high:
            etype = 'high'
        elif entry['entropy'] <= threshold_low:
            etype = 'low'
        else:
            etype = 'medium'

        if etype != current_type:
            if current_type and region_values:
                avg = sum(region_values) / len(region_values)
                length = entry['offset'] - region_start
                label, color = classify_region(avg, length)
                regions.append({
                    'start': f'0x{region_start:X}',
                    'end': f'0x{entry["offset"]:X}',
                    'length': length,
                    'avg_entropy': round(avg, 3),
                    'max_entropy': round(max(region_values), 3),
                    'min_entropy': round(min(region_values), 3),
                    'type': current_type,
                    'classification': label,
                    'color': color,
                })
            current_type = etype
            region_start = entry['offset']
            region_values = []

        region_values.append(entry['entropy'])

    # final region
    if current_type and region_values:
        avg = sum(region_values) / len(region_values)
        end_off = entropy_data[-1]['offset'] + step
        length = end_off - region_start
        label, color = classify_region(avg, length)
        regions.append({
            'start': f'0x{region_start:X}',
            'end': f'0x{end_off:X}',
            'length': length,
            'avg_entropy': round(avg, 3),
            'max_entropy': round(max(region_values), 3),
            'min_entropy': round(min(region_values), 3),
            'type': current_type,
            'classification': label,
            'color': color,
        })

    return regions


def get_pe_section_map(data):
    """Get PE sections for overlay on entropy map."""
    sections = []
    if len(data) < 0x40 or data[:2] != b'MZ':
        return sections
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
        return sections

    num_sec = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_start = pe_off + 24 + opt_size

    for i in range(min(num_sec, 96)):
        off = sec_start + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
        raw_size = struct.unpack_from('<I', data, off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, off + 20)[0]
        sections.append({
            'name': name,
            'start': raw_ptr,
            'end': raw_ptr + raw_size,
            'size': raw_size,
        })
    return sections


def byte_histogram(data):
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    return freq


def generate_html(r, output_path):
    """Generate interactive HTML entropy heatmap."""
    entropy_points = r['entropy_data']
    sections = r.get('pe_sections', [])
    file_size = r['size']

    # build heatmap data as JSON for JS
    points_json = json.dumps([{'o': e['offset'], 'e': e['entropy']} for e in entropy_points])
    sections_json = json.dumps(sections)
    regions_json = json.dumps(r.get('regions', []))

    html = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Entropy Map — {os.path.basename(r["filepath"])}</title>
<style>
  body {{ font-family: 'Consolas', 'Courier New', monospace; background: #1a1a2e; color: #e0e0e0; margin: 0; padding: 20px; }}
  h1 {{ color: #00ff88; margin-bottom: 5px; }}
  .subtitle {{ color: #888; margin-bottom: 20px; }}
  .info {{ background: #16213e; padding: 15px; border-radius: 8px; margin-bottom: 20px; }}
  .info span {{ display: inline-block; margin-right: 30px; }}
  .info .label {{ color: #888; }}
  .info .value {{ color: #00ff88; }}
  canvas {{ border: 1px solid #333; border-radius: 4px; }}
  .canvas-container {{ margin-bottom: 20px; position: relative; }}
  .tooltip {{ position: absolute; background: #0f3460; padding: 8px 12px; border-radius: 4px; pointer-events: none; display: none; border: 1px solid #00ff88; z-index: 10; }}
  .legend {{ display: flex; gap: 20px; margin: 10px 0; flex-wrap: wrap; }}
  .legend-item {{ display: flex; align-items: center; gap: 6px; }}
  .legend-color {{ width: 16px; height: 16px; border-radius: 3px; }}
  .regions {{ margin-top: 20px; }}
  .region {{ background: #16213e; padding: 10px 15px; margin: 5px 0; border-radius: 4px; border-left: 4px solid; }}
  .region .rtype {{ font-weight: bold; }}
  .region .rdetail {{ color: #888; font-size: 0.9em; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 10px; }}
  th, td {{ padding: 6px 12px; text-align: left; border-bottom: 1px solid #333; }}
  th {{ color: #00ff88; }}
  .section-bar {{ display: flex; margin: 15px 0; height: 30px; border-radius: 4px; overflow: hidden; }}
  .section-bar div {{ display: flex; align-items: center; justify-content: center; font-size: 11px; color: #fff; border-right: 1px solid #1a1a2e; }}
  footer {{ color: #555; margin-top: 30px; font-size: 0.85em; }}
  footer a {{ color: #00ff88; }}
</style>
</head>
<body>
<h1>Entropy Map</h1>
<div class="subtitle">{os.path.basename(r["filepath"])} — Built by Olivia</div>

<div class="info">
  <span><span class="label">Size:</span> <span class="value">{r["size"]:,} bytes</span></span>
  <span><span class="label">MD5:</span> <span class="value">{r["md5"]}</span></span>
  <span><span class="label">Overall entropy:</span> <span class="value">{r["overall_entropy"]}</span></span>
  <span><span class="label">Window:</span> <span class="value">{r.get("window", 256)}B</span></span>
</div>

<div class="legend">
  <div class="legend-item"><div class="legend-color" style="background:#FF0000"></div> Encrypted/Random (>7.9)</div>
  <div class="legend-item"><div class="legend-color" style="background:#FF6600"></div> Compressed/Packed (7.0-7.9)</div>
  <div class="legend-item"><div class="legend-color" style="background:#FFCC00"></div> Mixed Code/Data (5.5-7.0)</div>
  <div class="legend-item"><div class="legend-color" style="background:#66CC00"></div> Native Code (3.5-5.5)</div>
  <div class="legend-item"><div class="legend-color" style="background:#0099FF"></div> Structured Data (1.5-3.5)</div>
  <div class="legend-item"><div class="legend-color" style="background:#333333"></div> Sparse/Null (<1.5)</div>
</div>

<div class="canvas-container">
  <canvas id="heatmap" width="1000" height="120"></canvas>
  <div class="tooltip" id="tip"></div>
</div>

<div class="canvas-container">
  <canvas id="chart" width="1000" height="300"></canvas>
  <div class="tooltip" id="tip2"></div>
</div>

<div id="section-bar"></div>

<div class="regions" id="regions"></div>

<footer>Built by Olivia — <a href="https://discord.gg/ojailbreaks">discord.gg/ojailbreaks</a></footer>

<script>
const points = {points_json};
const sections = {sections_json};
const regions = {regions_json};
const fileSize = {file_size};

function entColor(e) {{
  if (e >= 7.9) return '#FF0000';
  if (e >= 7.0) return '#FF6600';
  if (e >= 5.5) return '#FFCC00';
  if (e >= 3.5) return '#66CC00';
  if (e >= 1.5) return '#0099FF';
  return '#333333';
}}

// heatmap
const hm = document.getElementById('heatmap');
const hctx = hm.getContext('2d');
const barW = Math.max(1, hm.width / points.length);
for (let i = 0; i < points.length; i++) {{
  hctx.fillStyle = entColor(points[i].e);
  hctx.fillRect(i * barW, 0, barW + 1, hm.height);
}}

// line chart
const ch = document.getElementById('chart');
const cctx = ch.getContext('2d');
const pad = {{l: 50, r: 10, t: 10, b: 30}};
const cw = ch.width - pad.l - pad.r;
const chy = ch.height - pad.t - pad.b;

cctx.fillStyle = '#16213e';
cctx.fillRect(0, 0, ch.width, ch.height);

// grid
cctx.strokeStyle = '#333';
cctx.lineWidth = 0.5;
for (let e = 0; e <= 8; e++) {{
  let y = pad.t + chy - (e / 8) * chy;
  cctx.beginPath(); cctx.moveTo(pad.l, y); cctx.lineTo(ch.width - pad.r, y); cctx.stroke();
  cctx.fillStyle = '#888'; cctx.font = '11px monospace';
  cctx.fillText(e.toString(), pad.l - 20, y + 4);
}}

// section boundaries
const secColors = ['#2a4a7f','#4a2a7f','#7f4a2a','#2a7f4a','#7f2a6a','#6a7f2a'];
sections.forEach((s, i) => {{
  let x1 = pad.l + (s.start / fileSize) * cw;
  let x2 = pad.l + (s.end / fileSize) * cw;
  cctx.fillStyle = secColors[i % secColors.length] + '30';
  cctx.fillRect(x1, pad.t, x2 - x1, chy);
  cctx.fillStyle = '#aaa'; cctx.font = '10px monospace';
  if (x2 - x1 > 30) cctx.fillText(s.name, x1 + 3, pad.t + 12);
}});

// entropy line
cctx.beginPath();
cctx.strokeStyle = '#00ff88';
cctx.lineWidth = 1.5;
for (let i = 0; i < points.length; i++) {{
  let x = pad.l + (points[i].o / fileSize) * cw;
  let y = pad.t + chy - (points[i].e / 8) * chy;
  if (i === 0) cctx.moveTo(x, y); else cctx.lineTo(x, y);
}}
cctx.stroke();

// threshold lines
[7.0, 5.5].forEach(t => {{
  let y = pad.t + chy - (t / 8) * chy;
  cctx.strokeStyle = t === 7.0 ? '#FF660066' : '#FFCC0044';
  cctx.setLineDash([5, 5]);
  cctx.beginPath(); cctx.moveTo(pad.l, y); cctx.lineTo(ch.width - pad.r, y); cctx.stroke();
  cctx.setLineDash([]);
}});

// tooltip
ch.addEventListener('mousemove', e => {{
  const rect = ch.getBoundingClientRect();
  const mx = e.clientX - rect.left - pad.l;
  const frac = mx / cw;
  const off = Math.floor(frac * fileSize);
  const idx = Math.floor(frac * points.length);
  const tip = document.getElementById('tip2');
  if (idx >= 0 && idx < points.length) {{
    tip.style.display = 'block';
    tip.style.left = (e.clientX - ch.parentElement.getBoundingClientRect().left + 10) + 'px';
    tip.style.top = (e.clientY - ch.parentElement.getBoundingClientRect().top - 30) + 'px';
    tip.textContent = '0x' + points[idx].o.toString(16).toUpperCase() + ' — entropy: ' + points[idx].e.toFixed(3);
  }}
}});
ch.addEventListener('mouseleave', () => {{ document.getElementById('tip2').style.display = 'none'; }});

// section bar
if (sections.length) {{
  let bar = document.getElementById('section-bar');
  let html = '<div class="section-bar">';
  sections.forEach((s, i) => {{
    let pct = ((s.size / fileSize) * 100).toFixed(1);
    html += '<div style="width:' + pct + '%;background:' + secColors[i % secColors.length] + '">' + s.name + '</div>';
  }});
  html += '</div>';
  bar.innerHTML = html;
}}

// regions
let rhtml = '<h3 style="color:#00ff88">Notable Regions</h3><table><tr><th>Offset</th><th>Length</th><th>Avg Entropy</th><th>Classification</th></tr>';
regions.filter(r => r.type !== 'medium' && r.length > 256).forEach(r => {{
  rhtml += '<tr><td>' + r.start + ' — ' + r.end + '</td><td>' + r.length.toLocaleString() + '</td><td>' + r.avg_entropy + '</td><td style="color:' + r.color + '">' + r.classification + '</td></tr>';
}});
rhtml += '</table>';
document.getElementById('regions').innerHTML = rhtml;
</script>
</body>
</html>'''

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    return output_path


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'overall_entropy': round(entropy(data), 4),
        'window': args.window,
        'step': args.step,
    }

    entropy_data = sliding_entropy(data, args.window, args.step)
    r['entropy_data'] = entropy_data

    if entropy_data:
        values = [e['entropy'] for e in entropy_data]
        r['stats'] = {
            'min': round(min(values), 4),
            'max': round(max(values), 4),
            'mean': round(sum(values) / len(values), 4),
            'samples': len(values),
        }

    regions = find_regions(entropy_data, step=args.step)
    r['regions'] = regions

    pe_sections = get_pe_section_map(data)
    r['pe_sections'] = pe_sections

    # byte frequency histogram
    hist = byte_histogram(data)
    r['byte_histogram'] = {
        'null_bytes': hist[0],
        'null_pct': round(hist[0] / len(data) * 100, 2) if data else 0,
        'most_common': sorted(range(256), key=lambda i: -hist[i])[:5],
    }

    if args.html:
        html_path = generate_html(r, args.html)
        r['html_output'] = html_path

    return r


def print_result(r, args):
    if args.json:
        # trim entropy_data for JSON (too large)
        out = dict(r)
        out['entropy_data'] = f'({len(r["entropy_data"])} samples — use --html for visualization)'
        print(json.dumps(out, indent=2, default=str))
        return

    print(f"\n  {'='*70}")
    print(f"  ENTROPY MAP: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:      {r['filepath']}")
    print(f"  size:      {r['size']:,} bytes")
    print(f"  overall:   {r['overall_entropy']}")
    print(f"  window:    {r['window']}B  step: {r['step']}B")

    if r.get('stats'):
        s = r['stats']
        print(f"  min:       {s['min']}")
        print(f"  max:       {s['max']}")
        print(f"  mean:      {s['mean']}")
        print(f"  samples:   {s['samples']}")

    bh = r.get('byte_histogram', {})
    if bh:
        print(f"  null bytes: {bh['null_bytes']:,} ({bh['null_pct']}%)")

    if r.get('pe_sections'):
        print(f"\n  --- SECTIONS ---\n")
        for sec in r['pe_sections']:
            sec_data_start = sec['start']
            sec_data_end = sec['end']
            # find entropy range for this section
            sec_ent = [e['entropy'] for e in r['entropy_data']
                       if sec_data_start <= e['offset'] < sec_data_end]
            avg = sum(sec_ent) / len(sec_ent) if sec_ent else 0
            label, _ = classify_region(avg, sec['size'])
            print(f"    {sec['name']:<12s}  0x{sec['start']:08X}-0x{sec['end']:08X}"
                  f"  avg={avg:.3f}  [{label}]")

    notable = [reg for reg in r.get('regions', [])
               if reg['type'] != 'medium' and reg['length'] > 256]
    if notable:
        print(f"\n  --- NOTABLE REGIONS ({len(notable)}) ---\n")
        for reg in notable[:20]:
            print(f"    {reg['start']}-{reg['end']}"
                  f"  len={reg['length']:,}  avg={reg['avg_entropy']:.3f}"
                  f"  [{reg['classification']}]")

    # ASCII entropy bar
    if r['entropy_data']:
        print(f"\n  --- ENTROPY BAR ---\n    ", end='')
        bar_width = 70
        step = max(1, len(r['entropy_data']) // bar_width)
        for i in range(0, len(r['entropy_data']), step):
            e = r['entropy_data'][i]['entropy']
            if e >= 7.9:
                c = '#'
            elif e >= 7.0:
                c = '='
            elif e >= 5.5:
                c = '~'
            elif e >= 3.5:
                c = '-'
            elif e >= 1.5:
                c = '.'
            else:
                c = ' '
            print(c, end='')
        print()
        print(f"    {'[# encrypted  = packed  ~ mixed  - code  . data  (space) null]':^70}")

    if r.get('html_output'):
        print(f"\n  [+] HTML heatmap: {r['html_output']}")

    print()


def main():
    ap = argparse.ArgumentParser(description='entropy_map — deep entropy visualizer. Built by Olivia.')
    ap.add_argument('target', help='binary to analyze')
    ap.add_argument('--window', '-w', type=int, default=256, help='sliding window size (default: 256)')
    ap.add_argument('--step', '-s', type=int, default=64, help='step size (default: 64)')
    ap.add_argument('--html', help='generate HTML heatmap report')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
