#!/usr/bin/env python3
"""
frida_bridge.py — live frida attach + script runner from supertool CLI.
Built by Olivia — https://discord.gg/ojailbreaks

Requires: pip install frida frida-tools

Usage:
    python frida_bridge.py attach <process_name_or_pid>
    python frida_bridge.py attach target.exe --script hook.js
    python frida_bridge.py spawn <package> --script ssl_bypass.js
    python frida_bridge.py list
    python frida_bridge.py list --usb
    python frida_bridge.py apps --usb
    python frida_bridge.py quick-ssl <package>
    python frida_bridge.py quick-trace <process> <module!func>
"""

import sys, os, argparse, json, time

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)

try:
    import frida
    HAS_FRIDA = True
except ImportError:
    HAS_FRIDA = False


def get_device(usb=False):
    if usb:
        return frida.get_usb_device(timeout=5)
    return frida.get_local_device()


def on_message(message, data):
    if message['type'] == 'send':
        print(f"  [msg] {message['payload']}")
    elif message['type'] == 'error':
        print(f"  [err] {message['description']}")
    else:
        print(f"  [{message['type']}] {message}")


def cmd_list(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed. pip install frida frida-tools")
        return

    device = get_device(args.usb)
    processes = device.enumerate_processes()
    print(f"\n  === PROCESSES ({device.name}) ===\n")
    print(f"  {'PID':>8s}  {'name'}")
    print(f"  {'-'*8}  {'-'*40}")
    for p in sorted(processes, key=lambda x: x.name.lower()):
        print(f"  {p.pid:>8d}  {p.name}")
    print(f"\n  total: {len(processes)}")


def cmd_apps(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed. pip install frida frida-tools")
        return

    device = get_device(args.usb)
    apps = device.enumerate_applications()
    print(f"\n  === APPLICATIONS ({device.name}) ===\n")
    for app in sorted(apps, key=lambda x: x.name.lower()):
        pid = app.pid if app.pid else '-'
        print(f"  {str(pid):>8s}  {app.identifier:<45s}  {app.name}")
    print(f"\n  total: {len(apps)}")


def cmd_attach(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed. pip install frida frida-tools")
        return

    device = get_device(args.usb)
    target = args.target

    try:
        pid = int(target)
        session = device.attach(pid)
        print(f"  [+] attached to PID {pid}")
    except ValueError:
        session = device.attach(target)
        print(f"  [+] attached to {target}")

    if args.script:
        if not os.path.isfile(args.script):
            print(f"  [!] script not found: {args.script}")
            return
        code = open(args.script).read()
        script = session.create_script(code)
        script.on('message', on_message)
        script.load()
        print(f"  [+] loaded script: {args.script}")
        print(f"  [*] press Ctrl+C to detach\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        session.detach()
        print("\n  [+] detached")
    else:
        print(f"  [+] session open — use --script to inject JS")
        session.detach()


def cmd_spawn(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed. pip install frida frida-tools")
        return

    device = get_device(args.usb)
    pid = device.spawn([args.package])
    print(f"  [+] spawned {args.package} (PID {pid})")

    session = device.attach(pid)

    if args.script:
        if not os.path.isfile(args.script):
            print(f"  [!] script not found: {args.script}")
            device.kill(pid)
            return
        code = open(args.script).read()
        script = session.create_script(code)
        script.on('message', on_message)
        script.load()
        print(f"  [+] loaded: {args.script}")

    device.resume(pid)
    print(f"  [+] resumed — Ctrl+C to stop\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    session.detach()
    print("\n  [+] detached")


def cmd_quick_ssl(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed. pip install frida frida-tools")
        return

    kit_dir = os.path.join(SUPERTOOL_ROOT, 'tools', 'frida_kit')
    sys.path.insert(0, kit_dir)

    script_path = os.path.join(kit_dir, '_tmp_ssl.js')
    try:
        from frida_kit import TEMPLATES
        platform = 'ios' if 'ios' in args.package.lower() else 'android'
        content = TEMPLATES.get(f'ssl_bypass_{platform}', TEMPLATES['ssl_bypass_android'])
        with open(script_path, 'w') as f:
            f.write(content)
        print(f"  [+] generated SSL bypass for {platform}")
    except ImportError:
        if os.path.isfile(os.path.join(kit_dir, 'ssl_bypass_android.js')):
            script_path = os.path.join(kit_dir, 'ssl_bypass_android.js')
        else:
            print("  [!] could not find SSL bypass template")
            return

    device = get_device(usb=True)
    pid = device.spawn([args.package])
    session = device.attach(pid)
    code = open(script_path).read()
    script = session.create_script(code)
    script.on('message', on_message)
    script.load()
    device.resume(pid)
    print(f"  [+] {args.package} spawned with SSL bypass — Ctrl+C to stop\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    session.detach()
    if os.path.basename(script_path) == '_tmp_ssl.js':
        os.unlink(script_path)


def cmd_quick_trace(args):
    if not HAS_FRIDA:
        print("  [!] frida not installed")
        return

    if '!' in args.func:
        module, func = args.func.split('!', 1)
    else:
        module, func = None, args.func

    js = f'''
Interceptor.attach(Module.findExportByName({json.dumps(module)}, {json.dumps(func)}), {{
    onEnter: function(args) {{
        console.log('[+] {func} called');
        console.log('    arg0=' + args[0] + ' arg1=' + args[1] + ' arg2=' + args[2]);
        console.log('    ' + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\\n    '));
    }},
    onLeave: function(retval) {{
        console.log('    ret=' + retval);
    }}
}});
'''

    device = get_device(usb=False)
    try:
        pid = int(args.process)
        session = device.attach(pid)
    except ValueError:
        session = device.attach(args.process)

    script = session.create_script(js)
    script.on('message', on_message)
    script.load()
    print(f"  [+] tracing {args.func} — Ctrl+C to stop\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    session.detach()


def main():
    ap = argparse.ArgumentParser(description='frida_bridge — live frida from supertool. Built by Olivia.')
    sub = ap.add_subparsers(dest='command')

    p = sub.add_parser('list', help='list running processes')
    p.add_argument('--usb', action='store_true')

    p = sub.add_parser('apps', help='list installed apps (USB)')
    p.add_argument('--usb', action='store_true', default=True)

    p = sub.add_parser('attach', help='attach to process')
    p.add_argument('target', help='process name or PID')
    p.add_argument('--script', '-s', help='JS script to inject')
    p.add_argument('--usb', action='store_true')

    p = sub.add_parser('spawn', help='spawn + attach')
    p.add_argument('package', help='package name')
    p.add_argument('--script', '-s', help='JS script to inject')
    p.add_argument('--usb', action='store_true', default=True)

    p = sub.add_parser('quick-ssl', help='spawn with SSL bypass')
    p.add_argument('package')

    p = sub.add_parser('quick-trace', help='trace a function')
    p.add_argument('process', help='process name or PID')
    p.add_argument('func', help='module!function to trace')

    args = ap.parse_args()
    if not args.command:
        ap.print_help()
        return

    cmds = {
        'list': cmd_list, 'apps': cmd_apps, 'attach': cmd_attach,
        'spawn': cmd_spawn, 'quick-ssl': cmd_quick_ssl, 'quick-trace': cmd_quick_trace,
    }
    cmds[args.command](args)


if __name__ == '__main__':
    main()
