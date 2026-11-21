#!/usr/bin/env python3
"""
live_sync.py — Bidirectional IDA/Ghidra sync server for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

File-based sync with optional HTTP server. Push renames, comments, types
between supertool and IDA/Ghidra in real time.

Usage:
    python live_sync.py server                          # start sync server on :7723
    python live_sync.py server --port 8080              # custom port
    python live_sync.py push rename 0x401000 main       # push a rename
    python live_sync.py push comment 0x401050 "decrypt" # push a comment
    python live_sync.py push type 0x401000 "int __cdecl main(int, char**)"
    python live_sync.py pull                             # pull pending changes from IDA/Ghidra
    python live_sync.py status                           # show sync state
    python live_sync.py clear                            # clear all pending changes
    python live_sync.py export-script ida                # generate IDAPython sync script
    python live_sync.py export-script ghidra             # generate Ghidra sync script
"""

import sys, os, json, argparse, time
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)
SYNC_DIR = os.path.join(SUPERTOOL_ROOT, "sync")
SYNC_FILE = os.path.join(SYNC_DIR, "sync_state.json")


def _ensure_sync():
    os.makedirs(SYNC_DIR, exist_ok=True)
    if not os.path.isfile(SYNC_FILE):
        state = {
            'version': 1,
            'created': datetime.now().isoformat(),
            'to_ida': [],
            'to_ghidra': [],
            'from_ida': [],
            'from_ghidra': [],
            'applied': [],
        }
        _save(state)
    return _load()


def _load():
    try:
        with open(SYNC_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {'version': 1, 'to_ida': [], 'to_ghidra': [], 'from_ida': [], 'from_ghidra': [], 'applied': []}


def _save(state):
    os.makedirs(SYNC_DIR, exist_ok=True)
    with open(SYNC_FILE, 'w', encoding='utf-8') as f:
        json.dump(state, f, indent=2)


def cmd_push(args):
    state = _ensure_sync()
    entry = {
        'type': args.push_type,
        'address': args.address,
        'value': args.value,
        'timestamp': datetime.now().isoformat(),
        'source': 'supertool',
    }
    state['to_ida'].append(entry)
    state['to_ghidra'].append(entry)
    _save(state)
    print(f"  [+] queued {args.push_type} @ {args.address} = {args.value}")
    print(f"  [+] pending: {len(state['to_ida'])} to IDA, {len(state['to_ghidra'])} to Ghidra")


def cmd_pull(args):
    state = _ensure_sync()
    from_ida = state.get('from_ida', [])
    from_ghidra = state.get('from_ghidra', [])

    if not from_ida and not from_ghidra:
        print("  [*] no pending changes from IDA/Ghidra")
        return

    if from_ida:
        print(f"\n  === FROM IDA ({len(from_ida)} changes) ===\n")
        for e in from_ida:
            print(f"    {e.get('type', '?'):<10s}  {e.get('address', '?')}  {e.get('value', '')}")

    if from_ghidra:
        print(f"\n  === FROM GHIDRA ({len(from_ghidra)} changes) ===\n")
        for e in from_ghidra:
            print(f"    {e.get('type', '?'):<10s}  {e.get('address', '?')}  {e.get('value', '')}")

    if args.apply:
        for e in from_ida + from_ghidra:
            e['applied_at'] = datetime.now().isoformat()
            state['applied'].append(e)
        state['from_ida'] = []
        state['from_ghidra'] = []
        _save(state)
        print(f"\n  [+] applied {len(from_ida) + len(from_ghidra)} changes")

    print()


def cmd_status(args):
    state = _ensure_sync()
    print(f"\n  {'='*50}")
    print(f"  LIVE SYNC STATUS")
    print(f"  {'='*50}\n")
    print(f"  sync file: {SYNC_FILE}")
    print(f"  to IDA:      {len(state.get('to_ida', []))} pending")
    print(f"  to Ghidra:   {len(state.get('to_ghidra', []))} pending")
    print(f"  from IDA:    {len(state.get('from_ida', []))} incoming")
    print(f"  from Ghidra: {len(state.get('from_ghidra', []))} incoming")
    print(f"  applied:     {len(state.get('applied', []))} total")

    for label, key in [('to IDA', 'to_ida'), ('to Ghidra', 'to_ghidra'),
                        ('from IDA', 'from_ida'), ('from Ghidra', 'from_ghidra')]:
        items = state.get(key, [])
        if items:
            print(f"\n  [{label}]:")
            for e in items[-10:]:
                print(f"    {e.get('type', '?'):<10s}  {e.get('address', '?')}  {e.get('value', '')}")
            if len(items) > 10:
                print(f"    ... ({len(items) - 10} more)")
    print()


def cmd_clear(args):
    state = _ensure_sync()
    state['to_ida'] = []
    state['to_ghidra'] = []
    state['from_ida'] = []
    state['from_ghidra'] = []
    _save(state)
    print("  [+] cleared all pending sync entries")


def cmd_export_script(args):
    target = args.target.lower()
    if target == 'ida':
        _export_ida_script()
    elif target == 'ghidra':
        _export_ghidra_script()
    else:
        print(f"  [!] unknown target: {target} (use ida or ghidra)")


def _export_ida_script():
    script_path = os.path.join(SYNC_DIR, 'ida_live_sync.py')
    script = '''"""
IDAPython live sync script for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Run in IDA: File -> Script file -> ida_live_sync.py
Or: Alt+F7 -> ida_live_sync.py

Polls supertool sync file, applies renames/comments/types,
and pushes IDA changes back.
"""
import json, os, time, threading
import ida_kernwin, ida_name, ida_funcs, ida_bytes, idautils, idc

SYNC_FILE = os.environ.get('SUPERTOOL_SYNC', r'{sync_file}')
POLL_INTERVAL = 2

def _load():
    try:
        with open(SYNC_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None

def _save(state):
    with open(SYNC_FILE, 'w', encoding='utf-8') as f:
        json.dump(state, f, indent=2)

def apply_changes():
    state = _load()
    if not state:
        return 0
    pending = state.get('to_ida', [])
    if not pending:
        return 0
    applied = 0
    for entry in pending:
        addr = int(entry['address'], 16) if isinstance(entry['address'], str) else entry['address']
        etype = entry.get('type', '')
        value = entry.get('value', '')
        try:
            if etype == 'rename':
                ida_name.set_name(addr, value, ida_name.SN_NOWARN)
                applied += 1
            elif etype == 'comment':
                idc.set_cmt(addr, value, 0)
                applied += 1
            elif etype == 'type':
                idc.SetType(addr, value)
                applied += 1
        except Exception as e:
            ida_kernwin.msg(f"[sync] failed: {{etype}} @ 0x{{addr:x}}: {{e}}\\n")
    state['to_ida'] = []
    for e in pending:
        e['applied_by'] = 'ida'
        state.setdefault('applied', []).append(e)
    _save(state)
    if applied:
        ida_kernwin.msg(f"[supertool sync] applied {{applied}} changes from supertool\\n")
    return applied

def push_renames():
    state = _load()
    if not state:
        return
    changes = []
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea)
        if name and not name.startswith('sub_'):
            changes.append({{
                'type': 'rename',
                'address': f'0x{{ea:x}}',
                'value': name,
                'source': 'ida',
            }})
    if changes:
        state.setdefault('from_ida', []).extend(changes)
        _save(state)
        ida_kernwin.msg(f"[supertool sync] pushed {{len(changes)}} renames to supertool\\n")

class SyncTimer(object):
    def __init__(self):
        self.running = False
        self.thread = None
    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        ida_kernwin.msg("[supertool sync] live sync started (polling every 2s)\\n")
    def stop(self):
        self.running = False
        ida_kernwin.msg("[supertool sync] live sync stopped\\n")
    def _loop(self):
        while self.running:
            try:
                apply_changes()
            except Exception:
                pass
            time.sleep(POLL_INTERVAL)

_sync_timer = SyncTimer()

def start_sync():
    _sync_timer.start()

def stop_sync():
    _sync_timer.stop()

ida_kernwin.msg("[supertool] live sync script loaded.\\n")
ida_kernwin.msg("[supertool] call start_sync() to begin, stop_sync() to end\\n")
ida_kernwin.msg("[supertool] call push_renames() to push all named functions\\n")
ida_kernwin.msg("[supertool] call apply_changes() for one-shot pull\\n")
'''.replace('{sync_file}', SYNC_FILE.replace('\\', '\\\\'))

    with open(script_path, 'w', encoding='utf-8') as f:
        f.write(script)
    print(f"  [+] IDA sync script: {script_path}")
    print(f"  [*] load in IDA: File → Script file → {os.path.basename(script_path)}")
    print(f"  [*] then: start_sync() / stop_sync() / push_renames() / apply_changes()")


def _export_ghidra_script():
    script_path = os.path.join(SYNC_DIR, 'ghidra_live_sync.py')
    script = '''# Ghidra live sync script for supertool.
# Built by Olivia — https://discord.gg/ojailbreaks
# Run in Ghidra: Script Manager -> Run
# @category supertool

import json, os
from ghidra.program.model.symbol import SourceType

SYNC_FILE = os.environ.get('SUPERTOOL_SYNC', r'{sync_file}')

def load_state():
    try:
        with open(SYNC_FILE, 'r') as f:
            return json.load(f)
    except:
        return None

def save_state(state):
    with open(SYNC_FILE, 'w') as f:
        json.dump(state, f, indent=2)

def apply_changes():
    state = load_state()
    if not state:
        print("[sync] no sync file found")
        return
    pending = state.get('to_ghidra', [])
    if not pending:
        print("[sync] nothing pending")
        return
    applied = 0
    for entry in pending:
        addr_str = entry.get('address', '0')
        addr_int = int(addr_str, 16) if isinstance(addr_str, str) else addr_str
        addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(addr_int)
        etype = entry.get('type', '')
        value = entry.get('value', '')
        try:
            if etype == 'rename':
                sym = currentProgram.getSymbolTable().getPrimarySymbol(addr)
                if sym:
                    sym.setName(value, SourceType.USER_DEFINED)
                else:
                    currentProgram.getSymbolTable().createLabel(addr, value, SourceType.USER_DEFINED)
                applied += 1
            elif etype == 'comment':
                currentProgram.getListing().setComment(addr, 0, value)
                applied += 1
        except Exception as e:
            print("[sync] failed: %s @ %s: %s" % (etype, addr_str, str(e)))
    state['to_ghidra'] = []
    for e in pending:
        e['applied_by'] = 'ghidra'
        state.setdefault('applied', []).append(e)
    save_state(state)
    print("[supertool sync] applied %d changes" % applied)

def push_functions():
    state = load_state()
    if not state:
        return
    fm = currentProgram.getFunctionManager()
    changes = []
    for f in fm.getFunctions(True):
        name = f.getName()
        if not name.startswith('FUN_'):
            changes.append({{
                'type': 'rename',
                'address': str(f.getEntryPoint()),
                'value': name,
                'source': 'ghidra',
            }})
    state.setdefault('from_ghidra', []).extend(changes)
    save_state(state)
    print("[supertool sync] pushed %d renames" % len(changes))

print("[supertool] sync script loaded")
print("[supertool] run apply_changes() or push_functions()")
apply_changes()
'''.replace('{sync_file}', SYNC_FILE.replace('\\', '\\\\'))

    with open(script_path, 'w', encoding='utf-8') as f:
        f.write(script)
    print(f"  [+] Ghidra sync script: {script_path}")
    print(f"  [*] load in Ghidra: Script Manager → Run Script → {os.path.basename(script_path)}")


class _SyncHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *a):
        pass

    def do_GET(self):
        state = _load()
        if self.path == '/pull/ida':
            data = state.get('to_ida', [])
            self._json_response(data)
        elif self.path == '/pull/ghidra':
            data = state.get('to_ghidra', [])
            self._json_response(data)
        elif self.path == '/status':
            self._json_response({
                'to_ida': len(state.get('to_ida', [])),
                'to_ghidra': len(state.get('to_ghidra', [])),
                'from_ida': len(state.get('from_ida', [])),
                'from_ghidra': len(state.get('from_ghidra', [])),
            })
        else:
            self._json_response({'error': 'unknown endpoint'}, 404)

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(length)) if length else {}
        state = _load()

        if self.path == '/push/ida':
            entries = body if isinstance(body, list) else [body]
            state.setdefault('from_ida', []).extend(entries)
            _save(state)
            self._json_response({'ok': True, 'queued': len(entries)})
        elif self.path == '/push/ghidra':
            entries = body if isinstance(body, list) else [body]
            state.setdefault('from_ghidra', []).extend(entries)
            _save(state)
            self._json_response({'ok': True, 'queued': len(entries)})
        elif self.path == '/ack/ida':
            state['to_ida'] = []
            _save(state)
            self._json_response({'ok': True})
        elif self.path == '/ack/ghidra':
            state['to_ghidra'] = []
            _save(state)
            self._json_response({'ok': True})
        elif self.path == '/rename':
            entry = {
                'type': 'rename',
                'address': body.get('address', ''),
                'value': body.get('name', ''),
                'timestamp': datetime.now().isoformat(),
                'source': 'api',
            }
            state.setdefault('to_ida', []).append(entry)
            state.setdefault('to_ghidra', []).append(entry)
            _save(state)
            self._json_response({'ok': True})
        elif self.path == '/comment':
            entry = {
                'type': 'comment',
                'address': body.get('address', ''),
                'value': body.get('text', ''),
                'timestamp': datetime.now().isoformat(),
                'source': 'api',
            }
            state.setdefault('to_ida', []).append(entry)
            state.setdefault('to_ghidra', []).append(entry)
            _save(state)
            self._json_response({'ok': True})
        else:
            self._json_response({'error': 'unknown endpoint'}, 404)

    def _json_response(self, data, code=200):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.end_headers()
        self.wfile.write(body)


def cmd_server(args):
    _ensure_sync()
    port = args.port or 7723
    server = HTTPServer(('127.0.0.1', port), _SyncHandler)
    print(f"  [+] supertool sync server on http://127.0.0.1:{port}")
    print(f"  [*] endpoints:")
    print(f"       GET  /pull/ida         — pending changes for IDA")
    print(f"       GET  /pull/ghidra      — pending changes for Ghidra")
    print(f"       GET  /status           — sync status")
    print(f"       POST /push/ida         — push changes from IDA")
    print(f"       POST /push/ghidra      — push changes from Ghidra")
    print(f"       POST /ack/ida          — acknowledge IDA received")
    print(f"       POST /ack/ghidra       — acknowledge Ghidra received")
    print(f"       POST /rename           — push rename to both")
    print(f"       POST /comment          — push comment to both")
    print(f"  [*] Ctrl+C to stop\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  [*] server stopped")
        server.server_close()


def main():
    ap = argparse.ArgumentParser(description='live_sync — IDA/Ghidra bidirectional sync. Built by Olivia.')
    sub = ap.add_subparsers(dest='command')

    p = sub.add_parser('server', help='start sync HTTP server')
    p.add_argument('--port', '-p', type=int, default=7723)

    p = sub.add_parser('push', help='push a change to IDA/Ghidra')
    p.add_argument('push_type', choices=['rename', 'comment', 'type'])
    p.add_argument('address', help='hex address (e.g. 0x401000)')
    p.add_argument('value', help='new name, comment text, or type signature')

    p = sub.add_parser('pull', help='pull changes from IDA/Ghidra')
    p.add_argument('--apply', '-a', action='store_true', help='mark as applied')

    sub.add_parser('status', help='show sync state')
    sub.add_parser('clear', help='clear all pending changes')

    p = sub.add_parser('export-script', help='generate sync script for IDA or Ghidra')
    p.add_argument('target', choices=['ida', 'ghidra'])

    args = ap.parse_args()
    if not args.command:
        ap.print_help()
        return

    cmds = {
        'server': cmd_server, 'push': cmd_push, 'pull': cmd_pull,
        'status': cmd_status, 'clear': cmd_clear, 'export-script': cmd_export_script,
    }
    cmds[args.command](args)


if __name__ == '__main__':
    main()
