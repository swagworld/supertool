#!/usr/bin/env python3
"""
frida_kit.py — frida hook template generator for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Generate ready-to-use frida scripts for common RE tasks.

Usage:
    python frida_kit.py ssl-bypass android
    python frida_kit.py ssl-bypass ios
    python frida_kit.py root-bypass
    python frida_kit.py trace-func libgame.so!UpdatePosition
    python frida_kit.py hook-func libgame.so!GetHealth --return 999
    python frida_kit.py enum-exports libgame.so
    python frida_kit.py dump-class com.game.Player
    python frida_kit.py anti-debug windows
    python frida_kit.py list
"""

import sys, os, argparse

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TEMPLATES = {}

TEMPLATES['ssl_bypass_android'] = '''// SSL Pinning Bypass — Android
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l ssl_bypass.js -f <package>

Java.perform(function() {
    // TrustManager bypass
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
        console.log('[+] bypassed verifyChain for: ' + host);
        return untrustedChain;
    };

    // OkHttp CertificatePinner
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function(hostname, peerCertificates) {
            console.log('[+] bypassed OkHttp CertificatePinner for: ' + hostname);
        };
    } catch(e) {}

    // WebViewClient
    try {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
            console.log('[+] bypassed WebView SSL error');
            handler.proceed();
        };
    } catch(e) {}

    // TrustManager
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');

    var TrustManager = Java.registerClass({
        name: 'dev.supertool.TrustManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; },
        }
    });

    var tm = TrustManager.$new();
    var ctx = SSLContext.getInstance('TLS');
    ctx.init(null, [tm], null);
    SSLContext.setDefault(ctx);
    console.log('[+] global TrustManager replaced');
});
'''

TEMPLATES['ssl_bypass_ios'] = '''// SSL Pinning Bypass — iOS
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l ssl_bypass.js -f <bundle_id>

if (ObjC.available) {
    // NSURLSession
    var resolver = new ApiResolver('objc');
    resolver.enumerateMatches('-[* URLSession:didReceiveChallenge:completionHandler:]', {
        onMatch: function(match) {
            Interceptor.attach(match.address, {
                onEnter: function(args) {
                    var dominated = new ObjC.Object(args[4]);
                    var dominated_str = dominated.toString();
                    if (dominated_str.indexOf('ServerTrust') !== -1) {
                        console.log('[+] bypassed URLSession SSL challenge');
                    }
                }
            });
        },
        onComplete: function() {}
    });

    // SecTrustEvaluate
    try {
        Interceptor.replace(Module.findExportByName('Security', 'SecTrustEvaluate'), new NativeCallback(function(trust, result) {
            console.log('[+] bypassed SecTrustEvaluate');
            Memory.writeU32(result, 1); // kSecTrustResultProceed
            return 0;
        }, 'int', ['pointer', 'pointer']));
    } catch(e) {}

    // SecTrustEvaluateWithError
    try {
        Interceptor.replace(Module.findExportByName('Security', 'SecTrustEvaluateWithError'), new NativeCallback(function(trust, error) {
            console.log('[+] bypassed SecTrustEvaluateWithError');
            return 1; // true
        }, 'bool', ['pointer', 'pointer']));
    } catch(e) {}

    // AFNetworking
    try {
        var AFSecurityPolicy = ObjC.classes.AFSecurityPolicy;
        AFSecurityPolicy['- setSSLPinningMode:'].implementation = ObjC.implement(AFSecurityPolicy['- setSSLPinningMode:'], function(self, sel, mode) {
            console.log('[+] AFNetworking pinning mode set to none');
        });
    } catch(e) {}

    console.log('[+] iOS SSL bypass loaded');
}
'''

TEMPLATES['root_bypass'] = '''// Root/Jailbreak Detection Bypass — Android
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l root_bypass.js -f <package>

Java.perform(function() {
    // File.exists bypass for common root paths
    var File = Java.use('java.io.File');
    var rootPaths = ['/system/app/Superuser.apk', '/system/xbin/su', '/system/bin/su',
                     '/sbin/su', '/data/local/xbin/su', '/data/local/bin/su',
                     '/data/local/su', '/su/bin/su', '/system/sd/xbin/su'];
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        for (var i = 0; i < rootPaths.length; i++) {
            if (path === rootPaths[i]) {
                console.log('[+] blocked root check: ' + path);
                return false;
            }
        }
        if (path.indexOf('magisk') !== -1 || path.indexOf('supersu') !== -1) {
            console.log('[+] blocked root path: ' + path);
            return false;
        }
        return this.exists();
    };

    // Runtime.exec bypass
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        if (cmd.indexOf('su') !== -1 || cmd === 'which su') {
            console.log('[+] blocked exec: ' + cmd);
            throw Java.use('java.io.IOException').$new('Permission denied');
        }
        return this.exec(cmd);
    };

    // Build.TAGS
    var Build = Java.use('android.os.Build');
    Build.TAGS.value = 'release-keys';

    // PackageManager — hide root apps
    var PackageManager = Java.use('android.app.ApplicationPackageManager');
    PackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function(pkg, flags) {
        var rootPkgs = ['com.topjohnwu.magisk', 'eu.chainfire.supersu', 'com.koushikdutta.superuser',
                        'com.noshufou.android.su', 'com.thirdparty.superuser'];
        for (var i = 0; i < rootPkgs.length; i++) {
            if (pkg === rootPkgs[i]) {
                console.log('[+] hid root package: ' + pkg);
                throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new();
            }
        }
        return this.getPackageInfo(pkg, flags);
    };

    console.log('[+] root detection bypass loaded');
});
'''

TEMPLATES['trace_func'] = '''// Function Tracer Template
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l trace.js -f <package>

var moduleName = "{module}";
var funcName = "{function}";

Interceptor.attach(Module.findExportByName(moduleName, funcName), {{
    onEnter: function(args) {{
        console.log('[+] ' + funcName + ' called');
        console.log('    arg0: ' + args[0]);
        console.log('    arg1: ' + args[1]);
        console.log('    arg2: ' + args[2]);
        console.log('    arg3: ' + args[3]);
        console.log('    backtrace:\\n' + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\\n    '));
    }},
    onLeave: function(retval) {{
        console.log('    retval: ' + retval);
    }}
}});
'''

TEMPLATES['hook_func'] = '''// Function Hook — Return Override
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l hook.js -f <package>

var moduleName = "{module}";
var funcName = "{function}";
var returnValue = {return_val};

Interceptor.attach(Module.findExportByName(moduleName, funcName), {{
    onEnter: function(args) {{
        console.log('[+] ' + funcName + ' called — overriding return to ' + returnValue);
    }},
    onLeave: function(retval) {{
        retval.replace(ptr(returnValue));
    }}
}});
'''

TEMPLATES['enum_exports'] = '''// Enumerate Module Exports
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l enum.js -f <package>

var moduleName = "{module}";

var exports = Module.enumerateExports(moduleName);
console.log('[+] ' + moduleName + ' exports: ' + exports.length);
exports.forEach(function(exp) {{
    console.log('    ' + exp.type + ' ' + exp.name + ' @ ' + exp.address);
}});
'''

TEMPLATES['dump_class'] = '''// Java Class Dumper
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l dump.js -f <package>

Java.perform(function() {{
    var className = "{classname}";
    var cls = Java.use(className);

    console.log('[+] dumping: ' + className);

    var methods = cls.class.getDeclaredMethods();
    console.log('\\n  methods (' + methods.length + '):');
    methods.forEach(function(m) {{
        console.log('    ' + m.toString());
    }});

    var fields = cls.class.getDeclaredFields();
    console.log('\\n  fields (' + fields.length + '):');
    fields.forEach(function(f) {{
        f.setAccessible(true);
        console.log('    ' + f.toString());
    }});
}});
'''

TEMPLATES['anti_debug_windows'] = '''// Anti-Debug Bypass — Windows (Frida)
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -l antidebug.js target.exe

// IsDebuggerPresent
Interceptor.attach(Module.findExportByName('kernel32.dll', 'IsDebuggerPresent'), {
    onLeave: function(retval) {
        retval.replace(ptr(0));
        console.log('[+] IsDebuggerPresent → 0');
    }
});

// CheckRemoteDebuggerPresent
Interceptor.attach(Module.findExportByName('kernel32.dll', 'CheckRemoteDebuggerPresent'), {
    onEnter: function(args) {
        this.pDebuggerPresent = args[1];
    },
    onLeave: function(retval) {
        Memory.writeU32(this.pDebuggerPresent, 0);
        console.log('[+] CheckRemoteDebuggerPresent → 0');
    }
});

// NtQueryInformationProcess
var ntdll = Module.findExportByName('ntdll.dll', 'NtQueryInformationProcess');
if (ntdll) {
    Interceptor.attach(ntdll, {
        onEnter: function(args) {
            this.infoClass = args[1].toInt32();
            this.buffer = args[2];
        },
        onLeave: function(retval) {
            if (this.infoClass === 7) { // ProcessDebugPort
                Memory.writePointer(this.buffer, ptr(0));
                console.log('[+] NtQueryInformationProcess(DebugPort) → 0');
            } else if (this.infoClass === 0x1f) { // ProcessDebugFlags
                Memory.writeU32(this.buffer, 1);
                console.log('[+] NtQueryInformationProcess(DebugFlags) → 1');
            } else if (this.infoClass === 0x1e) { // ProcessDebugObjectHandle
                retval.replace(ptr(0xC0000353)); // STATUS_PORT_NOT_SET
                console.log('[+] NtQueryInformationProcess(DebugObject) → STATUS_PORT_NOT_SET');
            }
        }
    });
}

// NtSetInformationThread (ThreadHideFromDebugger)
var ntSetInfo = Module.findExportByName('ntdll.dll', 'NtSetInformationThread');
if (ntSetInfo) {
    Interceptor.attach(ntSetInfo, {
        onEnter: function(args) {
            if (args[1].toInt32() === 0x11) { // ThreadHideFromDebugger
                console.log('[+] blocked NtSetInformationThread(HideFromDebugger)');
                args[1] = ptr(0); // harmless info class
            }
        }
    });
}

console.log('[+] Windows anti-debug bypass loaded');
'''


TEMPLATES['memory_dump'] = '''// Memory Region Dump
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l memdump.js -f <package>

var moduleName = "{module}";
var mod = Process.findModuleByName(moduleName);
if (mod) {{
    console.log('[+] module: ' + mod.name);
    console.log('    base: ' + mod.base);
    console.log('    size: ' + mod.size);
    console.log('[+] dumping to /data/local/tmp/' + mod.name + '.dump');
    var buf = mod.base.readByteArray(mod.size);
    var f = new File('/data/local/tmp/' + mod.name + '.dump', 'wb');
    f.write(buf);
    f.flush();
    f.close();
    console.log('[+] done — pull with: adb pull /data/local/tmp/' + mod.name + '.dump');
}} else {{
    console.log('[!] module not found: ' + moduleName);
    console.log('[*] loaded modules:');
    Process.enumerateModules().forEach(function(m) {{
        console.log('    ' + m.name + ' @ ' + m.base + ' (' + m.size + ')');
    }});
}}
'''

TEMPLATES['jni_hooks'] = '''// JNI Function Hooks — Android
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l jni_hooks.js -f <package>

Java.perform(function() {
    var methods = [
        'RegisterNatives', 'FindClass', 'GetMethodID', 'GetStaticMethodID',
        'GetFieldID', 'GetStaticFieldID', 'NewStringUTF', 'GetStringUTFChars',
        'CallObjectMethod', 'CallBooleanMethod', 'CallIntMethod', 'CallVoidMethod',
        'CallStaticObjectMethod', 'CallStaticBooleanMethod', 'CallStaticVoidMethod',
    ];

    var jniEnv = Java.vm.tryGetEnv();
    if (!jniEnv) {
        console.log('[!] no JNI environment');
        return;
    }

    var envPtr = ptr(jniEnv.handle);
    var vtable = envPtr.readPointer();

    // FindClass (offset 6 in JNI vtable)
    var findClassAddr = vtable.add(6 * Process.pointerSize).readPointer();
    Interceptor.attach(findClassAddr, {
        onEnter: function(args) {
            var name = args[1].readUtf8String();
            console.log('[JNI] FindClass("' + name + '")');
        }
    });

    // RegisterNatives (offset 215)
    var regNativesAddr = vtable.add(215 * Process.pointerSize).readPointer();
    Interceptor.attach(regNativesAddr, {
        onEnter: function(args) {
            var count = args[3].toInt32();
            console.log('[JNI] RegisterNatives: ' + count + ' methods');
            for (var i = 0; i < count; i++) {
                var methodsPtr = args[2].add(i * (Process.pointerSize * 3));
                var name = methodsPtr.readPointer().readUtf8String();
                var sig = methodsPtr.add(Process.pointerSize).readPointer().readUtf8String();
                var fnPtr = methodsPtr.add(Process.pointerSize * 2).readPointer();
                console.log('    [' + i + '] ' + name + sig + ' @ ' + fnPtr);
            }
        }
    });

    // GetStringUTFChars (offset 169)
    var getStrAddr = vtable.add(169 * Process.pointerSize).readPointer();
    Interceptor.attach(getStrAddr, {
        onLeave: function(retval) {
            if (!retval.isNull()) {
                try {
                    console.log('[JNI] GetStringUTFChars → "' + retval.readUtf8String() + '"');
                } catch(e) {}
            }
        }
    });

    // NewStringUTF (offset 167)
    var newStrAddr = vtable.add(167 * Process.pointerSize).readPointer();
    Interceptor.attach(newStrAddr, {
        onEnter: function(args) {
            try {
                console.log('[JNI] NewStringUTF("' + args[1].readUtf8String() + '")');
            } catch(e) {}
        }
    });

    console.log('[+] JNI hooks loaded');
});
'''

TEMPLATES['crypto_hooks'] = '''// Crypto API Hooks — intercept keys and plaintext
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l crypto_hooks.js -f <package>

Java.perform(function() {
    // javax.crypto.Cipher
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.init.overload('int', 'java.security.Key').implementation = function(mode, key) {
        var algo = this.getAlgorithm();
        var keyBytes = key.getEncoded();
        console.log('[Crypto] Cipher.init mode=' + mode + ' algo=' + algo);
        console.log('         key=' + bytesToHex(keyBytes));
        return this.init(mode, key);
    };

    Cipher.doFinal.overload('[B').implementation = function(input) {
        console.log('[Crypto] Cipher.doFinal input(' + input.length + ')=' + bytesToHex(input).substring(0, 128));
        var result = this.doFinal(input);
        console.log('         output(' + result.length + ')=' + bytesToHex(result).substring(0, 128));
        return result;
    };

    // javax.crypto.spec.SecretKeySpec
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, algo) {
        console.log('[Crypto] SecretKeySpec algo=' + algo + ' key=' + bytesToHex(key));
        return this.$init(key, algo);
    };

    // javax.crypto.spec.IvParameterSpec
    var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
    IvParameterSpec.$init.overload('[B').implementation = function(iv) {
        console.log('[Crypto] IvParameterSpec IV=' + bytesToHex(iv));
        return this.$init(iv);
    };

    // java.security.MessageDigest
    var MessageDigest = Java.use('java.security.MessageDigest');
    MessageDigest.digest.overload('[B').implementation = function(input) {
        console.log('[Crypto] MessageDigest(' + this.getAlgorithm() + ') input=' + bytesToHex(input).substring(0, 64));
        var result = this.digest(input);
        console.log('         hash=' + bytesToHex(result));
        return result;
    };
});

function bytesToHex(arr) {
    var hex = '';
    for (var i = 0; i < arr.length; i++) {
        hex += ('0' + (arr[i] & 0xFF).toString(16)).slice(-2);
    }
    return hex;
}

console.log('[+] crypto hooks loaded');
'''

TEMPLATES['native_scan'] = '''// Scan Native Modules for Interesting Functions
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l native_scan.js -f <package>

var interestingPatterns = [
    'encrypt', 'decrypt', 'crypt', 'aes', 'des', 'rsa', 'sha', 'md5', 'hmac',
    'key', 'secret', 'password', 'token', 'auth', 'license', 'check', 'verify',
    'sign', 'hash', 'ssl', 'tls', 'cert', 'http', 'socket', 'connect',
    'send', 'recv', 'open', 'read', 'write', 'exec', 'system', 'popen',
    'debug', 'ptrace', 'root', 'jailbreak', 'tamper', 'integrity',
];

Process.enumerateModules().forEach(function(mod) {
    if (mod.path.indexOf('/data/') === -1 && mod.path.indexOf('app') === -1) return;

    var exports = mod.enumerateExports();
    var hits = [];
    exports.forEach(function(exp) {
        var name = exp.name.toLowerCase();
        for (var i = 0; i < interestingPatterns.length; i++) {
            if (name.indexOf(interestingPatterns[i]) !== -1) {
                hits.push(exp);
                break;
            }
        }
    });

    if (hits.length > 0) {
        console.log('\\n[+] ' + mod.name + ' (' + hits.length + ' interesting exports)');
        hits.forEach(function(h) {
            console.log('    ' + h.type + ' ' + h.name + ' @ ' + h.address);
        });
    }
});
console.log('\\n[+] native scan complete');
'''

TEMPLATES['keylogger'] = '''// Keylogger Hook — Android
// Built by Olivia — https://discord.gg/ojailbreaks
// Usage: frida -U -l keylog.js -f <package>

Java.perform(function() {
    var EditText = Java.use('android.widget.EditText');
    EditText.setText.overload('java.lang.CharSequence').implementation = function(text) {
        console.log('[KeyLog] setText: ' + text);
        return this.setText(text);
    };

    var TextView = Java.use('android.widget.TextView');
    TextView.getText.implementation = function() {
        var result = this.getText();
        var str = result ? result.toString() : '';
        if (str.length > 0) {
            console.log('[KeyLog] getText: ' + str);
        }
        return result;
    };

    // SharedPreferences monitoring
    var SharedPreferencesImpl = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    SharedPreferencesImpl.putString.implementation = function(key, value) {
        console.log('[SharedPrefs] putString(' + key + ') = ' + value);
        return this.putString(key, value);
    };

    console.log('[+] keylogger hooks loaded');
});
'''


def generate(template_key, **kwargs):
    tmpl = TEMPLATES.get(template_key, '')
    if kwargs:
        try:
            return tmpl.format(**kwargs)
        except KeyError:
            return tmpl
    return tmpl


def save_script(content, filename):
    with open(filename, 'w') as f:
        f.write(content)
    print(f"  [+] saved: {filename}")


def main():
    ap = argparse.ArgumentParser(description='frida_kit — hook template generator. Built by Olivia.')
    ap.add_argument('template', nargs='?', help='template name')
    ap.add_argument('arg', nargs='?', help='platform or target')
    ap.add_argument('--return', dest='return_val', help='return value override')
    ap.add_argument('--output', '-o', help='output file')
    ap.add_argument('--list', '-l', action='store_true', help='list templates')
    args = ap.parse_args()

    if args.list or not args.template or args.template == 'list':
        print("\n  === FRIDA KIT TEMPLATES ===\n")
        print("  ssl-bypass <android|ios>     SSL pinning bypass")
        print("  root-bypass                  root/jailbreak detection bypass")
        print("  trace-func <lib!func>        function tracer with backtrace")
        print("  hook-func <lib!func>         hook + return override (--return N)")
        print("  enum-exports <module>        enumerate module exports")
        print("  dump-class <classname>       dump Java class methods/fields")
        print("  anti-debug <windows>         anti-debug bypass")
        print("  memory-dump <module>         dump module memory to file")
        print("  jni-hooks                    JNI function hooks (Android)")
        print("  crypto-hooks                 intercept crypto keys + plaintext")
        print("  native-scan                  scan modules for interesting exports")
        print("  keylogger                    input + SharedPrefs monitoring")
        print()
        return

    template = args.template.lower().replace('-', '_').replace(' ', '_')
    target = args.arg or ''

    if template == 'ssl_bypass':
        platform = target.lower() if target else 'android'
        key = f'ssl_bypass_{platform}'
        content = TEMPLATES.get(key, TEMPLATES.get('ssl_bypass_android'))
        outfile = args.output or f'ssl_bypass_{platform}.js'
    elif template == 'root_bypass':
        content = TEMPLATES['root_bypass']
        outfile = args.output or 'root_bypass.js'
    elif template == 'trace_func':
        if '!' in target:
            module, func = target.split('!', 1)
        else:
            module, func = target, 'main'
        content = generate('trace_func', module=module, function=func)
        outfile = args.output or f'trace_{func}.js'
    elif template == 'hook_func':
        if '!' in target:
            module, func = target.split('!', 1)
        else:
            module, func = target, 'main'
        ret = args.return_val or '1'
        content = generate('hook_func', module=module, function=func, return_val=ret)
        outfile = args.output or f'hook_{func}.js'
    elif template == 'enum_exports':
        content = generate('enum_exports', module=target or 'libc.so')
        outfile = args.output or f'enum_{target or "libc"}.js'
    elif template == 'dump_class':
        content = generate('dump_class', classname=target or 'com.example.Class')
        outfile = args.output or 'dump_class.js'
    elif template == 'anti_debug':
        platform = target.lower() if target else 'windows'
        content = TEMPLATES.get(f'anti_debug_{platform}', TEMPLATES['anti_debug_windows'])
        outfile = args.output or f'antidebug_{platform}.js'
    elif template == 'memory_dump':
        content = generate('memory_dump', module=target or 'libgame.so')
        outfile = args.output or 'memdump.js'
    elif template == 'jni_hooks':
        content = TEMPLATES['jni_hooks']
        outfile = args.output or 'jni_hooks.js'
    elif template == 'crypto_hooks':
        content = TEMPLATES['crypto_hooks']
        outfile = args.output or 'crypto_hooks.js'
    elif template == 'native_scan':
        content = TEMPLATES['native_scan']
        outfile = args.output or 'native_scan.js'
    elif template == 'keylogger':
        content = TEMPLATES['keylogger']
        outfile = args.output or 'keylogger.js'
    else:
        print(f"  [!] unknown template: {template}")
        print(f"  run with --list to see available templates")
        return

    save_script(content, outfile)
    print(f"  usage: frida -U -l {outfile} -f <target>")


if __name__ == '__main__':
    main()
