# Frida Runtime Injection — Bypass Pattern
Built by Olivia — https://discord.gg/ojailbreaks

## When To Use
- Target has integrity checks that kill disk-patched binaries (0xC0000409, hash verification, CryptCAT catalog signing)
- Target embeds an interpreter (Python, Lua, V8, JVM) that can execute injected code
- Target uses signature-verified data structures (signed JSON, JWT, Ed25519/RSA blobs) where you can inject a second trusted key rather than stripping verification
- Binary is packed/obfuscated (Nuitka, PyInstaller, .NET Reactor, Themida) and static patching fails

## Core Technique
Frida attaches to a running process and injects a JavaScript agent. The agent finds the embedded interpreter's DLL, resolves its API exports, and executes arbitrary code inside the target's own runtime — no disk modification.

## Pattern: Interpreter Injection

### Python (Nuitka / PyInstaller)
```
1. Find python3XX.dll via Process.findModuleByName()
2. Resolve: PyGILState_Ensure, PyGILState_Release, PyRun_SimpleString
3. Acquire GIL → run agent code string → release GIL
4. Agent code executes with full access to sys.modules, gc.get_objects(), etc.
```

### .NET (if CLR is accessible)
```
1. Find coreclr.dll / clrjit.dll
2. Use ICLRRuntimeHost::ExecuteInDefaultAppDomain or similar
3. Or: DOTNET_STARTUP_HOOKS for pre-main injection (no Frida needed)
```

### Lua / V8 / Other Embedded
```
1. Find the interpreter DLL
2. Resolve: luaL_dostring / v8::Script::Compile+Run / equivalent
3. Execute agent in the target's scripting context
```

## Pattern: Keyring/Trust Injection
Instead of removing signature verification, **add a second trusted key**:

```
1. Identify the keyring data structure (dict, array, map of kid → pubkey)
2. Generate your own keypair (e.g. Ed25519 seed = bytes(range(32)))
3. Register your public key under an unused key ID slot
4. Forge a signed payload with your private key + your kid
5. Stock keys remain untouched — other signed operations keep working
```

**Why this beats stripping verification:**
- No integrity check triggers (the verify function still runs, still passes)
- Other signed data (catalogs, packs, updates) still validate with stock keys
- Immune to "is verification code present" tamper checks

## Pattern: Result Interception
Wrap every function that receives or renders a license/auth result:

```
target.on_result = wrap(original):
    if result is deny/expired/blocked:
        substitute forged grant
    call original(substituted)

target._deny_handler = noop    # stub denial paths
target._render_state = wrap(original):
    if state is deny: substitute grant
```

**Multi-layer wrapping checklist:**
- [ ] The function that receives server responses
- [ ] The function that renders state to UI
- [ ] The denial/error handler functions (stub to noop)
- [ ] Any "is_activated" / "has_permit" property getters
- [ ] Timer/refresh callbacks that re-check license

## Pattern: Child Process Propagation
When the target spawns worker processes, each child needs injection too:

```
Hook spawn points:
  - multiprocessing.BaseProcess.start  (Python)
  - subprocess.Popen.__init__          (Python)
  - CreateProcessW                     (native)
  - fork/exec                          (POSIX)

On spawn → spool child PID to file → external watcher reads + injects

Backup: periodic process sweep (enumerateProcesses every 500ms)
Optional: Frida child gating (hold child until injected, 2.5s watchdog)
```

## Pattern: Thread-Safe UI Patching
When modifying UI state from an injected thread:

```
Qt:     QObject bridge + moveToThread(app.thread()) + Qt.QueuedConnection
WPF:    Dispatcher.Invoke / Dispatcher.BeginInvoke
WinForms: Control.Invoke / Control.BeginInvoke
Electron: webContents.executeJavaScript from main process
```

Never touch UI objects from the injection thread directly — deadlock or crash.

## Pattern: Version-Tagged Hot-Swap Agent
Make the agent re-executable without double-patching:

```python
class Agent:
    VERSION = 8

def entry():
    global agent
    if agent.VERSION != Agent.VERSION:
        agent = Agent()     # fresh install
        agent.install()
    else:
        agent.tick()        # re-apply hooks, refresh state
```

Tag every patched function: `patched_fn._version = VERSION`
Skip if already at current version. This allows:
- Hot-upgrading agent code in a live process
- Periodic re-execution to catch replaced hooks
- Clean version transitions

## Architecture Template
```
launcher.bat
├── bootstrap (ensure runtime deps — portable, no admin)
├── start target if not running
├── inject_driver.js (Frida attach + agent injection)
│   ├── attach to every target process
│   ├── retry loop until interpreter DLL appears
│   ├── inject agent code via interpreter API
│   ├── scan spool file for child PIDs (50ms interval)
│   ├── sweep for new processes (500ms interval)
│   ├── re-execute agent periodically (5s — catch replaced hooks)
│   └── child gating (optional — hold until injected)
└── agent.py (in-process)
    ├── register trust material (key, cert, token)
    ├── patch auth functions (lease, permit, gate)
    ├── wrap UI callbacks (thread-safe via bridge)
    ├── hook spawn points (spool child PIDs)
    ├── fill shared state (multiprocessing dicts)
    └── status/logging to external state dir
```

## Failure Modes & Mitigations

| Failure | Cause | Fix |
|---------|-------|-----|
| 0xC0000409 on disk patch | Integrity/stack cookie check | Don't patch disk. Use runtime injection |
| Interpreter DLL not found | Too early attach, or static-linked | Retry loop with 150ms delay, 60 attempts |
| Hooks replaced by app | App reinitializes on timer | Re-execute agent every 5s, version-check each hook |
| Child not injected | Race between spawn and inject | Spool file + sweep + optional Frida gating |
| UI crash on state change | Cross-thread UI access | Qt/WPF bridge with thread-safe invoke |
| Double-patch corruption | Agent re-executed without guard | Version tag on every patched function |
| GIL deadlock | GIL not released after inject | Always ensure/release in try/finally |

## Tooling Requirements
- **Frida** — process attachment + JavaScript agent injection
- **Node.js** — host for Frida bindings and watcher loop
- **Target interpreter** — must export string-execution API
- No admin rights needed (same-user attach)
- No internet needed after initial bootstrap

## Applicability to Other Targets

### Would work on:
- Any Nuitka/PyInstaller app with accessible python3XX.dll
- Electron apps (inject into V8 via Frida)
- Java apps (inject via JNI attach)
- Lua-scripted game engines
- Any app with an embedded interpreter AND signature-based auth

### Would NOT work on:
- .NET Reactor anti-tamper (method bodies encrypted, no interpreter to inject into — need DOTNET_STARTUP_HOOKS or memory dump approach instead)
- Fully native apps with no scripting layer (need direct x86 patching)
- Kernel-level anti-cheat (blocks Frida attach via process protection)
- Apps that detect Frida by scanning for frida-agent artifacts in memory

## Cross-Reference
- For .NET targets: see DOTNET_STARTUP_HOOKS approach (JIT stub following, VirtualProtect patching)
- For native targets: see x64dbg scripting, DLL injection, IAT hooking
- For obfuscated .NET: see de4dot + dnSpy pipeline, runtime memory dump for anti-tamper recovery

---
Built by Olivia — https://discord.gg/ojailbreaks
