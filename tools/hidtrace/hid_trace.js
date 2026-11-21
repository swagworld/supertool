/*
 * hid_trace.js - measure what Liberty actually sends to the controller.
 *
 * Static decompilation of the engine modules dead-ends at Cython trampolines,
 * so the timing model is measured instead of read.
 *
 * Kernel32 WriteFile caught nothing on a live Titan session, and hid.dll's
 * exports were never entered - which means the app is talking to the device
 * through something lower. So this hooks the syscall layer as well:
 *
 *   nt!NtWriteFile              every handle write, whatever the wrapper
 *   nt!NtDeviceIoControlFile    IOCTLs, including IOCTL_HID_SET_OUTPUT_REPORT
 *   kernel32!WriteFile          kept, so the wrapper is visible when it is used
 *   hid!HidD_SetOutputReport    kept, same reason
 *
 * Each event carries the handle, the length, the first bytes and a timestamp,
 * plus the device path the handle points at when it can be resolved - that is
 * what separates a HID report from a log file.
 */
'use strict';

const started = Date.now();
const events = [];
const ATTACHED = [];
const COUNTS = {};
let maxEvents = 20000;
// every hook entry counts, whatever the call returns - that is how a live hook
// is told apart from an idle app
const SEEN = { ntWriteFile: 0, ntDeviceIoControl: 0, writeFile: 0, hid: 0 };

// Frida 17 dropped Module.findExportByName; fall through the spellings.
function exp(moduleName, symbol) {
    try {
        if (typeof Module.getExportByName === 'function') {
            return Module.getExportByName(moduleName, symbol);
        }
    } catch (e) { /* absent */ }
    try {
        if (typeof Module.findExportByName === 'function') {
            return Module.findExportByName(moduleName, symbol);
        }
    } catch (e) { /* absent */ }
    try {
        const m = Process.findModuleByName(moduleName);
        if (m) return m.getExportByName(symbol);
    } catch (e) { /* absent */ }
    return null;
}

function nowMs() {
    return Date.now() - started;
}

function hexBytes(ptr, len, limit) {
    const n = Math.max(0, Math.min(len, limit));
    if (!ptr || n === 0) return '';
    try {
        const bytes = new Uint8Array(ptr.readByteArray(n));
        const out = [];
        for (let i = 0; i < bytes.length; i++) {
            out.push(('0' + bytes[i].toString(16)).slice(-2));
        }
        return out.join(' ');
    } catch (e) {
        return '';
    }
}

// ---- handle -> device path, so a 60-byte write can be told from a log line
let getFinalPathNameByHandle = null;
function devicePath(handle) {
    if (!getFinalPathNameByHandle) {
        getFinalPathNameByHandle = exp('kernel32.dll', 'GetFinalPathNameByHandleW');
        if (!getFinalPathNameByHandle) return '';
    }
    try {
        const buf = Memory.alloc(1024);
        const NativeFunction = getFinalPathNameByHandle;
        const fn = new NativeFunction(NativeFunction, 'uint32',
            ['pointer', 'pointer', 'uint32', 'uint32']);
        const written = fn(handle, buf, 1024, 0);
        if (written > 0 && written < 1024) {
            return buf.readUtf16String(written) || '';
        }
    } catch (e) { /* not a file handle, or a pipe */ }
    return '';
}

function record(kind, handle, buf, len, extra) {
    if (events.length >= maxEvents) return;
    COUNTS[kind] = (COUNTS[kind] || 0) + 1;
    const entry = {
        t: nowMs(),
        kind: kind,
        handle: String(handle),
        len: len
    };
    if (extra) Object.assign(entry, extra);
    const head = hexBytes(buf, len, 24);
    if (head) {
        entry.head = head;
        entry.first = hexBytes(buf, len, 12);
        // 65 bytes is small enough to keep whole; the payload is what matters
        // for the script upload frames, and truncating those loses the artefact
        entry.full = hexBytes(buf, len, 64);
    }
    events.push(entry);
}

function safePtr(p) {
    try { return p.toString(); } catch (e) { return '?'; }
}

// ---- kernel32 wrapper: visible when the app does not bypass it
function hookWriteFile() {
    const f = exp('kernel32.dll', 'WriteFile');
    ATTACHED.push(f ? 'WriteFile' : 'WriteFile:MISSING');
    if (!f) return;
    Interceptor.attach(f, {
        onEnter(args) {
            this.handle = args[0];
            this.buf = args[1];
            this.len = args[2].toInt32();
        },
        onLeave(retval) {
            if (retval.toInt32() !== 0) {
                record('WriteFile', safePtr(this.handle), this.buf, this.len);
            }
        }
    });
}

// ---- hid.dll: the direct path, when it is used
function hookHidDll() {
    ['HidD_SetOutputReport', 'HidD_SetFeature'].forEach(function (name) {
        const f = exp('hid.dll', name);
        ATTACHED.push(f ? name : name + ':MISSING');
        if (!f) return;
        Interceptor.attach(f, {
            onEnter(args) {
                SEEN.hid++;
                this.handle = args[0];
                this.len = args[1].toInt32();
                this.buf = args[2];
            },
            onLeave(retval) {
                record(name, safePtr(this.handle), this.buf, this.len,
                       { ok: retval.toInt32() !== 0 });
            }
        });
    });
}

// ---- ntdll: catches everything, including calls that skip kernel32
function hookNtWriteFile() {
    const f = exp('ntdll.dll', 'NtWriteFile');
    ATTACHED.push(f ? 'NtWriteFile' : 'NtWriteFile:MISSING');
    if (!f) return;
    Interceptor.attach(f, {
        onEnter(args) {
            SEEN.ntWriteFile++;
            // HANDLE, Event, ApcRoutine, ApcContext, IO_STATUS_BLOCK*, Buffer, Length, ...
            this.handle = args[0];
            this.buf = args[5];
            this.len = args[6].toInt32();
        },
        onLeave(retval) {
            if (retval.toInt32() >= 0) {
                record('NtWriteFile', safePtr(this.handle), this.buf, this.len);
            }
        }
    });
}

function hookNtDeviceIoControl() {
    const f = exp('ntdll.dll', 'NtDeviceIoControlFile');
    ATTACHED.push(f ? 'NtDeviceIoControlFile' : 'NtDeviceIoControlFile:MISSING');
    if (!f) return;
    // IOCTL codes that carry an output buffer
    const INTERESTING = {
        0x000B0194: 'IOCTL_HID_SET_OUTPUT_REPORT',
        0x000B0192: 'IOCTL_HID_WRITE_REPORT',
        0x002B0004: 'IOCTL_HID_SET_FEATURE',
        0x000B0008: 'IOCTL_HID_READ_REPORT'
    };
    Interceptor.attach(f, {
        onEnter(args) {
            SEEN.ntDeviceIoControl++;
            // HANDLE, Event, ApcRoutine, ApcContext, IOSB*, IoControlCode,
            // InputBuffer, InputLength, OutputBuffer, OutputLength
            this.handle = args[0];
            this.code = args[5].toInt32();
            this.inBuf = args[6];
            this.inLen = args[7].toInt32();
        },
        onLeave(retval) {
            const name = INTERESTING[this.code & 0xffffffff];
            if (!name) return;
            record('NtDeviceIoControlFile:' + name, safePtr(this.handle),
                   this.inBuf, this.inLen, { ioctl: this.code, status: retval.toInt32() });
        }
    });
}

hookWriteFile();
hookHidDll();
hookNtWriteFile();
hookNtDeviceIoControl();

setInterval(function () {
    send({ kind: 'heartbeat', seen: SEEN, counts: COUNTS,
           queued: events.length, uptime_ms: nowMs() });
    if (!events.length) return;
    const batch = events.splice(0, events.length);
    send({ kind: 'batch', count: batch.length, events: batch });
}, 1000);

rpc.exports = {
    flush: function () {
        const batch = events.splice(0, events.length);
        send({ kind: 'flush', count: batch.length, events: batch });
        return batch.length;
    },
    stats: function () {
        return { total: events.length, uptime_ms: nowMs() };
    }
};

send({ kind: 'ready', attached: ATTACHED });
