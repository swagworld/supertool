# SUPERTOOL — REVERSE ENGINEERING PLAYBOOK

Built by Olivia — https://discord.gg/ojailbreaks

> Mechanical walkthroughs for cracking, unpacking, and bypassing — each technique sourced from published books, conference talks, official documentation, or established RE research. Hand this to any AI agent alongside SUPERTOOL.md.

---

## SOURCE KEY

Each technique cites its source as `[SRC-XX]`. Full bibliography at the end.

| Code | Source |
|------|--------|
| SRC-01 | Eilam, E. — *Reversing: Secrets of Reverse Engineering* (Wiley, 2005, ISBN 978-0764574818) |
| SRC-02 | Sikorski, M. & Honig, A. — *Practical Malware Analysis* (No Starch Press, 2012, ISBN 978-1593272906) |
| SRC-03 | Eagle, C. — *The IDA Pro Book, 2nd Ed.* (No Starch Press, 2011, ISBN 978-1593272890) |
| SRC-04 | Andriesse, D. — *Practical Binary Analysis* (No Starch Press, 2018, ISBN 978-1593279127) |
| SRC-05 | Cano, N. — *Game Hacking* (No Starch Press, 2016, ISBN 978-1593276690) |
| SRC-06 | Microsoft — *PE Format Specification* (learn.microsoft.com/en-us/windows/win32/debug/pe-format) |
| SRC-07 | Intel — *Intel 64 and IA-32 Architectures Software Developer's Manual* (intel.com/sdm) |
| SRC-08 | Microsoft — *PEB Structure* (learn.microsoft.com, ntinternals/undocumented) |
| SRC-09 | x64dbg — *Official Documentation & Wiki* (help.x64dbg.com) |
| SRC-10 | Frida — *Official Documentation* (frida.re/docs/) |
| SRC-11 | OALabs — *Malware Analysis Research* (youtube.com/@OALabs, oalabs.openanalysis.net) |
| SRC-12 | OpenSecurityTraining2 — *RE Courses* (opensecuritytraining.info → ost2.fyi) |
| SRC-13 | RPISEC — *Modern Binary Exploitation* (github.com/RPISEC/MBE) |
| SRC-14 | NSA/Ghidra — *Official Repository* (github.com/NationalSecurityAgency/ghidra) |
| SRC-15 | Ferrie, P. — *Anti-Unpacker Tricks* (pferrie.tripod.com / VB2008) |
| SRC-16 | Branco, R. et al. — *Scientific but not Academical Overview of Malware Anti-Debugging, Anti-Disassembly and Anti-VM* (BlackHat USA 2012) |
| SRC-17 | Yason, M. — *The Art of Unpacking* (BlackHat USA 2007) |
| SRC-18 | Shields, T. — *Anti-Debugging: A Developers View* (Veracode whitepaper) |
| SRC-19 | Plohmann, D. et al. — *Malpedia* (malpedia.caad.fkie.fraunhofer.de) |
| SRC-20 | MITRE — *ATT&CK Framework* (attack.mitre.org) |

---

## 1. LICENSE CHECK IDENTIFICATION & PATCHING

### 1.1 Finding the License Check Function

**Source:** [SRC-01] Ch. 11 "Breaking Protections", [SRC-02] Ch. 1 "Static Analysis Basics"

**String reference method:**
```
1. Open target in x64dbg or IDA
2. Search → All referenced strings (x64dbg: right-click → Search for → All referenced strings)
3. Filter for license-related strings:
   - "license", "licensed", "unlicensed"
   - "trial", "expired", "expir"
   - "register", "registration", "activate", "activation"
   - "serial", "key", "invalid key"
   - "days remaining", "days left"
   - "purchase", "buy", "upgrade"
   - "nag", "reminder"
4. Double-click string → lands in code that references it
5. Scroll up to find the function prologue (push rbp / sub rsp)
6. The conditional branch ABOVE the string reference is usually the check
```

**Import-based method:**
```
1. Check imports for license-related APIs:
   - Registry: RegOpenKeyExA/W, RegQueryValueExA/W, RegSetValueExA/W
   - File: CreateFileA/W (reading license files)
   - Crypto: CryptDecrypt, CryptVerifySignature, BCryptDecrypt
   - Time: GetSystemTime, GetLocalTime, GetTickCount (trial checks)
   - Network: InternetOpenA, HttpSendRequestA, WinHttpConnect (online validation)
   - Hardware: GetVolumeInformationA (HWID), GetAdaptersInfo (MAC)
2. Set breakpoints on these APIs
3. Run → break hits → check call stack → trace back to the check function
```

**Source:** [SRC-03] Ch. 21 "Identifying Key Code Sequences"

### 1.2 Common License Check Assembly Patterns

**Source:** [SRC-01] Ch. 11, [SRC-07] Vol. 1 Ch. 7 (conditional branches)

**Pattern A — Boolean return check:**
```asm
call    check_license        ; returns 0 = invalid, 1 = valid
test    eax, eax             ; ZF=1 if eax==0 (invalid)
jz      show_nag_screen      ; ← PATCH TARGET: change JZ to JMP over nag
                             ;    or NOP the JZ (6 bytes: 0F 84 xx xx xx xx → 90 90 90 90 90 90)
                             ;    or change JZ to JNZ to invert logic
```
Patch options:
| Original bytes | Patched bytes | Effect |
|----------------|---------------|--------|
| `0F 84 xx xx xx xx` (JZ near) | `0F 85 xx xx xx xx` (JNZ) | Invert check |
| `0F 84 xx xx xx xx` (JZ near) | `90 90 90 90 90 90` (NOP) | Skip check |
| `0F 84 xx xx xx xx` (JZ near) | `E9 xx xx xx xx 90` (JMP) | Force valid path |
| `74 xx` (JZ short) | `75 xx` (JNZ short) | Invert check |
| `74 xx` (JZ short) | `EB xx` (JMP short) | Force valid path |
| `74 xx` (JZ short) | `90 90` (NOP) | Skip check |

**Pattern B — String comparison:**
```asm
lea     rcx, [entered_key]
lea     rdx, [valid_key]     ; ← the real key might be visible in memory here
call    strcmp                ; or lstrcmpA, _stricmp
test    eax, eax             ; 0 = match
jnz     invalid_key          ; ← PATCH: NOP this jump
```

**Pattern C — Return value override:**
```asm
check_license:
    ; ... complex validation ...
    xor     eax, eax         ; return 0 (invalid)
    ret
```
Patch: change `xor eax, eax` → `mov eax, 1` (`B8 01 00 00 00`) + `ret` (`C3`)
```
Original:  31 C0 C3        (xor eax,eax; ret)
Patched:   B8 01 00 00 00  (mov eax, 1)
           C3              (ret)
```

**Pattern D — Time/trial check:**
```asm
call    GetSystemTime        ; or GetLocalTime
; ... extract day/month/year ...
cmp     eax, expiry_date     ; compare current date vs expiry
jg      trial_expired        ; ← PATCH: NOP this jump
```

**Source:** [SRC-01] pp. 283-312, [SRC-07] Vol. 2 Ch. 3 (JCC encoding)

### 1.3 KeyAuth / Online License Bypass

**Source:** [SRC-02] Ch. 14 "Network Signatures", [SRC-20] T1071 (Application Layer Protocol)

KeyAuth (keyauth.win) and similar online validators follow a pattern:
```
1. App sends HTTP/HTTPS request to license server
2. Server responds with JSON/encrypted blob
3. App checks response → grants or denies access
```

**Bypass approaches:**
```
Method A — DNS/hosts redirect:
  1. Add to C:\Windows\System32\drivers\etc\hosts:
     127.0.0.1 keyauth.win
     127.0.0.1 api.keyauth.win
  2. Run a local HTTP server returning success responses

Method B — Patch the check:
  1. Find string refs: "keyauth.win", "api/1.3", "sessionid", "ownerid"
  2. Trace to the response parser
  3. Find the conditional branch after parsing
  4. Patch to force success path

Method C — API hook:
  1. bp InternetOpenA → trace the HTTP flow
  2. bp HttpSendRequestA → see what's being sent
  3. bp InternetReadFile → see/modify the response
  4. Patch the response validation branch
```

---

## 2. ANTI-DEBUG BYPASS COOKBOOK

### 2.1 PEB-Based Checks

**Source:** [SRC-08] Microsoft PEB documentation, [SRC-16] BlackHat 2012, [SRC-18] Veracode whitepaper

**IsDebuggerPresent / PEB.BeingDebugged:**
```
Location: PEB + 0x02 (byte)
Value: 1 when debugged, 0 when not

Manual patch in x64dbg:
  1. In command bar: dump gs:[60]     (64-bit) or dump fs:[30] (32-bit)
  2. Navigate to offset +0x02
  3. Change 01 → 00

API patch (patch IsDebuggerPresent itself):
  Address: kernel32!IsDebuggerPresent
  Original: varies (reads PEB)
  Patch to: xor eax, eax; ret  →  31 C0 C3

Supertool: ScyllaHide plugin handles this automatically
```

**NtGlobalFlag:**
```
Location: PEB + 0x68 (x86) or PEB + 0xBC (x64)
Value when debugged: 0x70 (FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS)
Value when not debugged: 0x00

Manual patch:
  1. dump PEB address
  2. Navigate to +0x68 (x86) or +0xBC (x64)
  3. Change 70 → 00
```

**Heap flags:**
```
Location: PEB.ProcessHeap + 0x0C (x86) / +0x70 (x64) = Flags
          PEB.ProcessHeap + 0x10 (x86) / +0x74 (x64) = ForceFlags

When debugged: Flags = 0x40000062, ForceFlags = 0x40000060
When not debugged: Flags = 0x00000002, ForceFlags = 0x00000000

Manual patch: set ForceFlags to 0
```

**Source:** [SRC-02] Ch. 16 "Anti-Debugging", [SRC-15] Ferrie anti-unpacker tricks

### 2.2 API-Based Checks

**Source:** [SRC-16] BlackHat 2012, [SRC-02] Ch. 16

**NtQueryInformationProcess — ProcessDebugPort (0x07):**
```asm
push    0                    ; ReturnLength
push    4                    ; Length
lea     eax, [ebp+debugPort]
push    eax                  ; ProcessInformation
push    7                    ; ProcessDebugPort
push    -1                   ; current process
call    NtQueryInformationProcess
cmp     dword [ebp+debugPort], 0
jnz     debugger_detected    ; ← PATCH: NOP this jump
```
Bypass: bp NtQueryInformationProcess → when InfoClass=7, set output buffer to 0 on return.

**NtQueryInformationProcess — ProcessDebugFlags (0x1F):**
```
InfoClass 0x1F → returns 0 if debugged, 1 if not
Bypass: set output to 1 on return
```

**NtQueryInformationProcess — ProcessDebugObjectHandle (0x1E):**
```
InfoClass 0x1E → returns valid handle if debugged, STATUS_PORT_NOT_SET if not
Bypass: set return value to STATUS_PORT_NOT_SET (0xC0000353)
```

**NtSetInformationThread — ThreadHideFromDebugger (0x11):**
```asm
push    0                    ; Length
push    0                    ; ThreadInformation
push    11h                  ; ThreadHideFromDebugger
push    -2                   ; current thread
call    NtSetInformationThread
```
Bypass: NOP the entire call, or patch NtSetInformationThread to `ret 0x10` when InfoClass=0x11.

**CheckRemoteDebuggerPresent:**
```
Calls NtQueryInformationProcess with ProcessDebugPort internally
Bypass: patch to xor eax,eax; mov [rdx],eax; ret
```

**Source:** [SRC-18] Veracode, [SRC-02] pp. 353-372

### 2.3 Timing Checks

**Source:** [SRC-02] Ch. 16, [SRC-16] BlackHat 2012

**RDTSC (opcode: 0F 31):**
```asm
rdtsc                        ; EDX:EAX = timestamp counter
mov     [save_low], eax
; ... protected code ...
rdtsc
sub     eax, [save_low]
cmp     eax, threshold       ; too many cycles = debugger
ja      debugger_detected    ; ← PATCH: NOP
```
Bypass: NOP both `rdtsc` instructions (`0F 31` → `90 90`), or NOP the `ja`.

**QueryPerformanceCounter:**
```
Bypass: bp QueryPerformanceCounter → modify the returned LARGE_INTEGER
        or NOP the subtraction/comparison after the second call
```

**GetTickCount:**
```
Bypass: bp GetTickCount → return same value both times
        or NOP the comparison
```

### 2.4 Hardware Breakpoint Detection

**Source:** [SRC-02] Ch. 16, [SRC-07] Vol. 3 Ch. 17 (Debug Registers)

```asm
; Detection via GetThreadContext
call    GetThreadContext      ; fills CONTEXT struct
mov     eax, [ctx+0x04]      ; Dr0
or      eax, [ctx+0x08]      ; Dr1
or      eax, [ctx+0x0C]      ; Dr2
or      eax, [ctx+0x10]      ; Dr3
jnz     hw_breakpoint_found  ; ← PATCH: NOP
```
Bypass: bp GetThreadContext → on return, zero out Dr0-Dr3 in the CONTEXT buffer.

**Debug register layout (CONTEXT structure offsets, x86):**
| Offset | Register | Purpose |
|--------|----------|---------|
| 0x04 | Dr0 | HW breakpoint address 1 |
| 0x08 | Dr1 | HW breakpoint address 2 |
| 0x0C | Dr2 | HW breakpoint address 3 |
| 0x10 | Dr3 | HW breakpoint address 4 |
| 0x14 | Dr6 | Debug status |
| 0x18 | Dr7 | Debug control |

### 2.5 Exception-Based Anti-Debug

**Source:** [SRC-15] Ferrie, [SRC-16] BlackHat 2012

**INT 2D (kernel debug break):**
```asm
push    offset seh_handler   ; set up SEH
push    dword [fs:0]
mov     [fs:0], esp
int     2Dh                  ; if debugger attached, it swallows this
                             ; if no debugger, exception → SEH handler
nop                          ; debugger skips this byte (eip+1)
; code here = debugger present
seh_handler:
; code here = no debugger
```
Bypass: set bp on the SEH handler, ensure it always executes.

**INT 3 with SEH:**
```asm
; similar pattern — debugger swallows INT 3, no-debugger hits SEH
; Bypass: pass exception to application (Shift+F9 in x64dbg)
```

**Source:** [SRC-02] pp. 366-368

### 2.6 ScyllaHide Quick Setup

**Source:** [SRC-09] x64dbg plugin documentation

```
1. x64dbg → Plugins → ScyllaHide → Options
2. Check ALL boxes:
   ☑ PEB.BeingDebugged
   ☑ PEB.NtGlobalFlag
   ☑ PEB.HeapFlags
   ☑ NtSetInformationThread (HideFromDebugger)
   ☑ NtQueryInformationProcess (DebugPort)
   ☑ NtQueryInformationProcess (DebugFlags)
   ☑ NtQueryInformationProcess (DebugObjectHandle)
   ☑ NtQuerySystemInformation (SystemKernelDebuggerInformation)
   ☑ NtClose (InvalidHandle)
   ☑ Remove Debug Privileges
   ☑ OutputDebugStringA
   ☑ BlockInput
   ☑ GetTickCount
   ☑ Protect DRx
3. Profile → Save as "Full Bypass"
4. This handles ~90% of anti-debug in the wild
```

---

## 3. UNPACKING WALKTHROUGHS

### 3.1 The ESP Trick (Universal OEP Finder)

**Source:** [SRC-17] Yason "The Art of Unpacking" (BlackHat 2007), [SRC-01] Ch. 10

The ESP trick exploits the fact that packers save all registers at entry (PUSHAD) and restore them before jumping to the Original Entry Point (POPAD).

```
Step-by-step:
1. Load packed binary in x64dbg
2. Run to entry point (x64dbg does this automatically)
3. First instruction is usually PUSHAD or equivalent
4. Step over PUSHAD (F8)
5. Note ESP value → right-click ESP in register panel → Follow in Dump
6. In hex dump: select first 4 bytes → Breakpoint → Hardware, DWORD, Access
7. Run (F9)
8. Break hits after POPAD — you're at or very near OEP
9. Single-step (F7) through any remaining jumps until you reach a CALL or 
   code that looks like a compiler entry point:
   
   MSVC entry:    call __security_init_cookie → jmp __tmainCRTStartup
   Delphi entry:  push ebp / mov ebp, esp / add esp, -XX
   Borland entry: push offset ... / call InitExe
   MinGW entry:   call __mingw_CRTStartup
   
10. You're at OEP. Note the address.
```

**Source:** [SRC-17] pp. 18-22

### 3.2 Dumping at OEP

**Source:** [SRC-17] BlackHat 2007, [SRC-09] x64dbg/Scylla docs

```
1. At OEP in x64dbg
2. Plugins → Scylla
3. "IAT Autosearch" → finds Import Address Table boundaries
4. "Get Imports" → resolves all imports
5. Check for invalid/unresolved imports → right-click → delete if garbage
6. "Dump" → creates the dumped PE
7. "Fix Dump" → select the dumped file → fixes PE header
8. Result: unpacked, working executable with reconstructed imports
```

**Scylla troubleshooting:**
| Problem | Fix |
|---------|-----|
| IAT Autosearch fails | Manually set IAT VA and Size from import analysis |
| Missing imports | Some may be forwarded — check delay imports |
| Dump crashes on run | Section alignment wrong — use PE-bear to fix SectionAlignment |
| Too many invalid imports | Unpack didn't reach true OEP — go deeper |

### 3.3 UPX Unpacking

**Source:** [SRC-02] Ch. 18 "Packers and Unpacking", UPX official docs (github.com/upx/upx)

```
Automatic:
  upx -d packed.exe -o unpacked.exe

If modified UPX (upx -d fails):
  1. Load in x64dbg
  2. Entry: PUSHAD → ESP trick (Section 3.1)
  3. OEP usually in first section (.text)
  4. Dump with Scylla
  
  OR: fix UPX headers manually:
  1. Find UPX! signatures in section names
  2. Restore original section names (UPX0 → .text, UPX1 → .rdata)
  3. Retry upx -d
```

### 3.4 VMProtect Approach

**Source:** [SRC-01] Ch. 10 "Antireversing", [SRC-04] Ch. 13 "Binary Instrumentation"

VMProtect converts code to custom bytecode executed by an embedded VM. Full devirtualization is hard — practical approach:

```
1. Identify VMProtect: DIE shows "VMProtect", section names like .vmp0/.vmp1
2. Try NoVmp first:
   NoVmp.exe target.exe
   
3. If NoVmp fails — partial approach:
   a. Find VM entry points (virtualized functions)
   b. Set bp on VirtualAlloc/VirtualProtect — VM allocates handler tables
   c. At each VM entry: log inputs/outputs without tracing VM internals
   d. Treat virtualized functions as black boxes
   e. Patch at the CALL to the VM entry, not inside the VM

4. Anti-debug: VMProtect includes anti-debug
   - ScyllaHide first
   - If still detected: TitanHide (kernel-level)
   - VMProtect checks: IsDebuggerPresent, NtQueryInformationProcess,
     timing checks, DR register checks, int 2Dh, hardware breakpoint
     detection via exception handlers
```

### 3.5 Themida / WinLicense Approach

**Source:** [SRC-15] Ferrie "Anti-Unpacker Tricks", [SRC-17] Yason

```
1. Identify: DIE shows "Themida/WinLicense", section names .themida/.winlice
2. Anti-debug is heavy — enable everything:
   - ScyllaHide: all options ON
   - TitanHide: if ScyllaHide isn't enough
   
3. Themida-specific tricks:
   - Uses nanomites (INT3 replacing original JCC instructions)
   - Uses stolen bytes (moves first N bytes of functions into protection code)
   - VM for critical code paths
   
4. Finding OEP:
   a. bp VirtualProtect — Themida calls it to mark sections executable
   b. After several hits, look for VirtualProtect on .text section
   c. When .text becomes executable, OEP is being prepared
   d. bp on the .text section start → run → break = near OEP
   
5. Nanomite reconstruction:
   - Each INT3 was originally a JCC (conditional jump)
   - Themida handles INT3 exception → checks a table → emulates the jump
   - Reconstruction: find the nanomite table, match each INT3 to its JCC
   - Tools: x64dbg script to log each INT3 + the emulated jump target
   
6. Stolen bytes:
   - First N bytes of functions moved to Themida's code section
   - At OEP, first instructions may be missing
   - Trace Themida's execution to find where stolen bytes are executed
   - Copy them back to original location
```

---

## 4. INTEGRITY / CRC BYPASS

### 4.1 Finding CRC/Hash Check Routines

**Source:** [SRC-02] Ch. 16, [SRC-01] Ch. 11

```
1. String search for: "integrity", "tamper", "modified", "checksum", "crc", "hash"
2. Import search for: CryptCreateHash, CryptHashData, CryptGetHashParam,
   BCryptCreateHash, RtlComputeCrc32
3. Constant search (use supertool's crypto_id):
   - CRC32 table: look for 0xEDB88320 or 0x04C11DB7
   - MD5 init: 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
   - SHA-1 init: 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
   - SHA-256 init: 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A

4. Pattern: CRC check reads file/section → computes hash → compares to stored hash
```

### 4.2 Patching CRC Checks

**Source:** [SRC-01] Ch. 11, [SRC-02] Ch. 16

```
Method A — NOP the comparison:
  Find:  cmp eax, [stored_hash]
         jnz integrity_fail
  Patch: NOP the jnz (or change to jmp over the fail path)

Method B — Force hash match:
  Find where the computed hash is compared
  Patch: mov eax, [stored_hash] right before the cmp
  (makes computed = stored, always passes)

Method C — Patch stored hash:
  After making your patches to the binary, recompute the CRC
  Find the stored expected hash value in the binary
  Overwrite it with the new hash of the patched binary

Method D — NOP the entire check function:
  Find function entry → patch to: xor eax,eax; ret (return 0 = OK)
  or: mov eax, 1; ret (return TRUE)
```

---

## 5. ONLINE CHECK / PHONE-HOME BYPASS

### 5.1 Identifying Network Validation

**Source:** [SRC-02] Ch. 14 "Network Signatures", [SRC-20] T1071

```
1. Import search:
   - WinINet: InternetOpenA/W, InternetConnectA/W, HttpOpenRequestA/W,
     HttpSendRequestA/W, InternetReadFile
   - WinHTTP: WinHttpOpen, WinHttpConnect, WinHttpSendRequest
   - Winsock: connect, send, recv, WSAConnect
   - WinSock2: WSASend, WSARecv
   
2. String search:
   - Domain names, URLs, IP addresses
   - API endpoints ("/api/", "/auth/", "/license/", "/verify/")
   - "keyauth", "auth", "token", "session"
   
3. bp on network APIs → run → trace the validation flow
```

### 5.2 Bypass Methods

**Source:** [SRC-02] Ch. 14, [SRC-04] Ch. 10 "Dynamic Taint Analysis"

```
Method A — DNS block (hosts file):
  C:\Windows\System32\drivers\etc\hosts
  Add: 127.0.0.1 license-server.com
  (requires admin)

Method B — Patch the connection:
  Find: call InternetOpenA / call WinHttpOpen
  Patch the return value check:
    test eax, eax
    jz   connection_failed    ; ← make this always jump (skip network)
  Then patch the response parser to return success

Method C — Patch the conditional after response parsing:
  The server response is parsed → result = valid/invalid
  Find the branch after parsing → patch to force valid path

Method D — Local server emulation:
  1. Block real server (hosts file → 127.0.0.1)
  2. Run local HTTP server on same port
  3. Return the expected success response
  4. Useful for complex protocols where patching is harder
```

---

## 6. COMMON PROTECTION PATTERNS

### 6.1 Nag Screen Removal

**Source:** [SRC-01] Ch. 11, [SRC-03] Ch. 21

```
1. Find the nag: search imports for MessageBoxA/W, DialogBoxParamA/W,
   CreateWindowExA/W, ShowWindow
2. bp MessageBoxA → run → break on nag → check call stack
3. The caller has a conditional branch deciding whether to show the nag
4. Patch the branch to skip the MessageBox call entirely

Common pattern:
  call    check_registered
  test    eax, eax
  jnz     skip_nag          ; registered users skip
  push    MB_OK
  push    offset title
  push    offset nag_text
  push    0
  call    MessageBoxA        ; ← or NOP this entire block
  skip_nag:

Patch: change jnz → jmp (EB xx), or NOP the MessageBox call block
```

### 6.2 Feature Lock Bypass

**Source:** [SRC-01] Ch. 11

```
Pattern: disabled menu items, grayed buttons, hidden tabs
1. Search for EnableWindow(hWnd, FALSE) or EnableMenuItem with MF_GRAYED
2. Find the condition that decides enabled vs disabled
3. Patch to always enable

Or: search for WM_INITDIALOG handler, find where controls are disabled
```

### 6.3 Hardware ID (HWID) Checks

**Source:** [SRC-02] Ch. 16, [SRC-05] Ch. 7 "Advanced Game Hacking"

```
Common HWID sources:
  - GetVolumeInformationA → volume serial number
  - GetAdaptersInfo → MAC address
  - CPUID instruction → processor serial
  - GetComputerNameA → machine name
  - RegOpenKeyExA on HKLM\SOFTWARE\Microsoft\Cryptography → MachineGuid
  - WMI: Win32_BaseBoard, Win32_BIOS serial numbers

Bypass:
  1. bp on the HWID-gathering API
  2. Modify return values to match expected HWID
  Or: find where HWID is compared to stored value → patch comparison
  Or: find the hash/combine function → patch to return constant
```

### 6.4 Dongle / Hardware Key Bypass

**Source:** [SRC-01] Ch. 11 "Dongle-Based Protection"

```
Dongle types:
  - HASP (Aladdin/SafeNet): hasp_login, hasp_encrypt, hasp_get_info
  - Sentinel (SafeNet): SFNTReadLicense
  - ROCKEY: Rockey
  - WibuKey: WkbAccess

Bypass approaches:
  1. Find dongle API calls (import or GetProcAddress for DLL)
  2. Trace what the app expects back from the dongle
  3. Patch dongle presence check (usually a test eax,eax after dongle_open)
  4. For challenge-response: log responses, build lookup table
  5. Dongle emulators: MultiKey, Sentinel Emulator (if available for type)
```

---

## 7. TLS CALLBACK ANTI-DEBUG

### 7.1 Understanding TLS Callbacks

**Source:** [SRC-06] PE Format Spec (TLS Directory), [SRC-02] Ch. 16, [SRC-15] Ferrie

```
TLS callbacks execute BEFORE the entry point. Anti-debug checks here
run before the debugger's initial breakpoint.

Detection:
  1. pe_analyze target.exe → check for TLS directory entry
  2. In x64dbg: Options → Preferences → Events → ☑ TLS Callbacks
     (x64dbg will now break on TLS callbacks)
  3. Or: manually check IMAGE_DIRECTORY_ENTRY_TLS (index 9) in PE header
     → TLS directory → AddressOfCallBacks → array of function pointers

Bypass:
  1. x64dbg breaks on TLS callback → step through → NOP any anti-debug
  2. Or: zero out the TLS AddressOfCallBacks pointer in the PE header
  3. Or: patch the TLS callback function to just RET (C3)
```

---

## 8. .NET PROTECTION BYPASS

### 8.1 .NET Deobfuscation Pipeline

**Source:** [SRC-04] Ch. 10, de4dot documentation (github.com/de4dot/de4dot)

```
Standard pipeline:
1. dotnet_analyze target.exe               # identify protector
2. de4dot.exe -f target.exe -o cleaned.exe # remove obfuscation
3. dnSpy cleaned.exe                       # decompile + inspect

If runtime-encrypted (methods decrypted at load time):
1. Run the target (let it decrypt in memory)
2. ExtremeDumper → attach → Dump All
3. de4dot.exe -f dumped.dll -o cleaned.dll
4. dnSpy cleaned.dll

For encrypted strings with delegate resolver:
  de4dot.exe -f target.exe --strtyp delegate --strtok 0x06000XXX -o final.exe
  (token from dnSpy: find the string decryptor method → copy its token)
```

### 8.2 Common .NET Protectors

**Source:** [SRC-04] Ch. 10, de4dot project documentation

| Protector | de4dot flag | Manual approach |
|-----------|-------------|-----------------|
| ConfuserEx | auto-detected | de4dot-cex variant for newer versions |
| .NET Reactor | auto-detected | ExtremeDumper first if runtime-encrypted |
| Dotfuscator | auto-detected | mostly renaming — de4dot restores |
| SmartAssembly | auto-detected | string encryption + resource embed |
| Babel | auto-detected | heavy control flow — de4dot handles |
| Agile.NET (CliSecure) | auto-detected | code virtualization in some versions |
| ILProtector | `--un-name` | dynamic method resolution — dump at runtime |
| Eazfuscator | auto-detected | control flow + string encryption |
| Crypto Obfuscator | auto-detected | string + resource encryption |

---

## 9. GAME-SPECIFIC RE PATTERNS

### 9.1 External Cheat Architecture

**Source:** [SRC-05] Ch. 1-4, [SRC-13] RPISEC MBE

```
Standard external cheat structure:
1. OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid)
2. ReadProcessMemory(hProcess, baseAddr + offset, &value, size, NULL)
3. Process value → apply game logic
4. WriteProcessMemory(hProcess, baseAddr + offset, &newValue, size, NULL)

Key APIs to trace:
  - OpenProcess → gets handle to game
  - ReadProcessMemory → reads game memory
  - WriteProcessMemory → modifies game memory  
  - Module32First/Next → finds game module base address
  - CreateToolhelp32Snapshot → process/module enumeration
```

### 9.2 Pointer Chain Resolution

**Source:** [SRC-05] Ch. 5 "Advanced Memory Forensics", SigPath paper (in your hacking-online-games PDF)

```
Game values are usually behind pointer chains:
  base → [ptr1 + 0x10] → [ptr2 + 0x48] → [ptr3 + 0x0C] = health

Finding pointer chains:
1. Cheat Engine: find value → pointer scan → rescan after restart
2. ReClass.NET: attach → follow pointers visually → reconstruct struct

In code:
  uintptr_t base = GetModuleBase("game.exe");
  uintptr_t ptr1 = RPM<uintptr_t>(base + 0x17433D8);
  uintptr_t ptr2 = RPM<uintptr_t>(ptr1 + 0x10);
  uintptr_t ptr3 = RPM<uintptr_t>(ptr2 + 0x48);
  float health = RPM<float>(ptr3 + 0x0C);
```

### 9.3 vtable Hooking

**Source:** [SRC-05] Ch. 6, [SRC-07] Vol. 1 Ch. 6 (procedure calls)

```
C++ virtual functions are called through vtable pointers:
  mov rax, [rcx]           ; rcx = this pointer, rax = vtable
  call [rax + 0x18]        ; call vfunc at index 3 (0x18 / 8)

To hook:
1. Find object instance in memory
2. Read vtable pointer: vtable = *(uintptr_t*)object
3. Read target vfunc: original = *(uintptr_t*)(vtable + index*8)
4. VirtualProtect the vtable page to RWX
5. Write your hook address: *(uintptr_t*)(vtable + index*8) = hook
6. In hook: do your thing, then call original

Use supertool's vtable_dump to find vtable layouts with class names.
```

---

## 10. SHELLCODE ANALYSIS PATTERNS

### 10.1 Common Shellcode Structures

**Source:** [SRC-02] Ch. 19 "Shellcode Analysis", [SRC-04] Ch. 7

```
Typical shellcode flow:
1. Find kernel32.dll base (PEB → Ldr → InMemoryOrderModuleList)
2. Walk export table to find GetProcAddress
3. Resolve additional APIs: LoadLibraryA, VirtualAlloc, etc.
4. Download payload or execute embedded commands

PEB walking pattern (x86):
  mov eax, fs:[0x30]       ; PEB
  mov eax, [eax+0x0C]      ; PEB_LDR_DATA
  mov eax, [eax+0x14]      ; InMemoryOrderModuleList (first = exe)
  mov eax, [eax]            ; second entry = ntdll.dll
  mov eax, [eax]            ; third entry = kernel32.dll
  mov eax, [eax+0x10]       ; DllBase of kernel32

API hash resolution:
  Shellcode resolves APIs by hash instead of name
  Common: ROR13+ADD hash of API name
  Use supertool's shellcode_lab --simulate to auto-resolve
```

### 10.2 Encoded Shellcode Detection

**Source:** [SRC-02] Ch. 19, [SRC-11] OALabs research

```
XOR-encoded shellcode pattern:
  pop esi                   ; or CALL+POP to get shellcode address
  xor ecx, ecx
  mov cl, length
decode:
  xor byte [esi], key
  inc esi
  loop decode
  ; decoded shellcode follows

Detection: look for tight loops with XOR + single-byte key
Use: supertool string_decrypt on the binary to find the key
     supertool shellcode_lab --emulate to trace through decoder
```

---

## FULL BIBLIOGRAPHY

1. Eilam, E. (2005). *Reversing: Secrets of Reverse Engineering*. Wiley. ISBN 978-0764574818.
2. Sikorski, M. & Honig, A. (2012). *Practical Malware Analysis: The Hands-On Guide to Dissecting Malicious Software*. No Starch Press. ISBN 978-1593272906.
3. Eagle, C. (2011). *The IDA Pro Book: The Unofficial Guide to the World's Most Popular Disassembler*, 2nd Edition. No Starch Press. ISBN 978-1593272890.
4. Andriesse, D. (2018). *Practical Binary Analysis: Build Your Own Linux Tools for Binary Instrumentation, Analysis, and Disassembly*. No Starch Press. ISBN 978-1593279127.
5. Cano, N. (2016). *Game Hacking: Developing Autonomous Bots for Online Games*. No Starch Press. ISBN 978-1593276690.
6. Microsoft. *PE Format Specification*. https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
7. Intel. *Intel 64 and IA-32 Architectures Software Developer Manuals*. https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
8. Microsoft. *PEB Structure (Undocumented / NTInternals)*. Referenced via MSDN and ntinternals.net.
9. x64dbg. *Official Documentation*. https://help.x64dbg.com
10. Frida. *Official Documentation*. https://frida.re/docs/
11. OALabs. *Open Analysis Labs — Malware Research*. https://youtube.com/@OALabs / https://oalabs.openanalysis.net
12. OpenSecurityTraining2. *Reverse Engineering Courses*. https://ost2.fyi
13. RPISEC. *Modern Binary Exploitation*. https://github.com/RPISEC/MBE
14. NSA. *Ghidra Software Reverse Engineering Framework*. https://github.com/NationalSecurityAgency/ghidra
15. Ferrie, P. (2008). *Anti-Unpacker Tricks*. Virus Bulletin Conference 2008.
16. Branco, R., Barbosa, G., Neto, P. (2012). *Scientific but not Academical Overview of Malware Anti-Debugging, Anti-Disassembly and Anti-VM Technologies*. BlackHat USA 2012.
17. Yason, M. (2007). *The Art of Unpacking*. BlackHat USA 2007.
18. Shields, T. *Anti-Debugging: A Developers View*. Veracode Whitepaper.
19. Plohmann, D. et al. *Malpedia: A Collaborative Effort to Inventorize the Malware Landscape*. https://malpedia.caad.fkie.fraunhofer.de
20. MITRE. *ATT&CK Framework*. https://attack.mitre.org

---

Built by Olivia — https://discord.gg/ojailbreaks
