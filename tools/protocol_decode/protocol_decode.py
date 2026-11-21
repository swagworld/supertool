#!/usr/bin/env python3
"""
protocol_decode.py — Network protocol decoder for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Decodes raw packet captures and hex dumps into structured protocol fields.
Supports: Ethernet, IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS ClientHello.

Usage:
    python protocol_decode.py capture.bin
    python protocol_decode.py capture.bin --offset 0x42
    python protocol_decode.py --hex "4500003c..."
    python protocol_decode.py capture.pcap
    python protocol_decode.py capture.bin --json
"""

import sys, os, struct, json, argparse, re, hashlib, socket

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def fmt_mac(data):
    return ':'.join(f'{b:02x}' for b in data)


def fmt_ip4(data):
    return '.'.join(str(b) for b in data)


def fmt_ip6(data):
    parts = struct.unpack('!8H', data)
    return ':'.join(f'{p:04x}' for p in parts)


def decode_ethernet(data, offset=0):
    if len(data) - offset < 14:
        return None, offset
    dst = fmt_mac(data[offset:offset+6])
    src = fmt_mac(data[offset+6:offset+12])
    ethertype = struct.unpack('!H', data[offset+12:offset+14])[0]

    etype_names = {
        0x0800: 'IPv4', 0x86DD: 'IPv6', 0x0806: 'ARP',
        0x8100: 'VLAN', 0x88CC: 'LLDP',
    }

    r = {
        'layer': 'Ethernet',
        'dst_mac': dst,
        'src_mac': src,
        'ethertype': f'0x{ethertype:04X}',
        'ethertype_name': etype_names.get(ethertype, 'unknown'),
    }
    return r, offset + 14


def decode_ipv4(data, offset=0):
    if len(data) - offset < 20:
        return None, offset
    b = data[offset:]
    version = (b[0] >> 4) & 0xF
    ihl = (b[0] & 0xF) * 4
    if version != 4:
        return None, offset

    total_len = struct.unpack('!H', b[2:4])[0]
    ident = struct.unpack('!H', b[4:6])[0]
    flags_frag = struct.unpack('!H', b[6:8])[0]
    flags = (flags_frag >> 13) & 0x7
    frag_off = flags_frag & 0x1FFF
    ttl = b[8]
    proto = b[9]
    checksum = struct.unpack('!H', b[10:12])[0]
    src = fmt_ip4(b[12:16])
    dst = fmt_ip4(b[16:20])

    proto_names = {
        1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 51: 'AH',
    }

    flag_strs = []
    if flags & 0x4:
        flag_strs.append('Evil')
    if flags & 0x2:
        flag_strs.append('DF')
    if flags & 0x1:
        flag_strs.append('MF')

    r = {
        'layer': 'IPv4',
        'version': 4,
        'ihl': ihl,
        'total_length': total_len,
        'identification': f'0x{ident:04X}',
        'flags': '|'.join(flag_strs) if flag_strs else 'none',
        'fragment_offset': frag_off,
        'ttl': ttl,
        'protocol': proto,
        'protocol_name': proto_names.get(proto, f'0x{proto:02X}'),
        'header_checksum': f'0x{checksum:04X}',
        'src_ip': src,
        'dst_ip': dst,
    }
    return r, offset + ihl


def decode_ipv6(data, offset=0):
    if len(data) - offset < 40:
        return None, offset
    b = data[offset:]
    ver_tc_fl = struct.unpack('!I', b[0:4])[0]
    version = (ver_tc_fl >> 28) & 0xF
    if version != 6:
        return None, offset

    traffic_class = (ver_tc_fl >> 20) & 0xFF
    flow_label = ver_tc_fl & 0xFFFFF
    payload_len = struct.unpack('!H', b[4:6])[0]
    next_header = b[6]
    hop_limit = b[7]
    src = fmt_ip6(b[8:24])
    dst = fmt_ip6(b[24:40])

    r = {
        'layer': 'IPv6',
        'version': 6,
        'traffic_class': traffic_class,
        'flow_label': f'0x{flow_label:05X}',
        'payload_length': payload_len,
        'next_header': next_header,
        'hop_limit': hop_limit,
        'src_ip': src,
        'dst_ip': dst,
    }
    return r, offset + 40


def decode_tcp(data, offset=0):
    if len(data) - offset < 20:
        return None, offset
    b = data[offset:]
    src_port = struct.unpack('!H', b[0:2])[0]
    dst_port = struct.unpack('!H', b[2:4])[0]
    seq = struct.unpack('!I', b[4:8])[0]
    ack = struct.unpack('!I', b[8:12])[0]
    data_off = ((b[12] >> 4) & 0xF) * 4
    flags_byte = struct.unpack('!H', b[12:14])[0] & 0x1FF
    window = struct.unpack('!H', b[14:16])[0]
    checksum = struct.unpack('!H', b[16:18])[0]
    urgent = struct.unpack('!H', b[18:20])[0]

    flag_names = []
    flag_bits = [
        (0x100, 'NS'), (0x80, 'CWR'), (0x40, 'ECE'), (0x20, 'URG'),
        (0x10, 'ACK'), (0x08, 'PSH'), (0x04, 'RST'), (0x02, 'SYN'),
        (0x01, 'FIN'),
    ]
    for bit, name in flag_bits:
        if flags_byte & bit:
            flag_names.append(name)

    r = {
        'layer': 'TCP',
        'src_port': src_port,
        'dst_port': dst_port,
        'seq': seq,
        'ack': ack,
        'data_offset': data_off,
        'flags': '|'.join(flag_names) if flag_names else 'none',
        'window': window,
        'checksum': f'0x{checksum:04X}',
        'urgent_pointer': urgent,
        'payload_size': max(0, len(data) - offset - data_off),
    }
    return r, offset + data_off


def decode_udp(data, offset=0):
    if len(data) - offset < 8:
        return None, offset
    b = data[offset:]
    src_port = struct.unpack('!H', b[0:2])[0]
    dst_port = struct.unpack('!H', b[2:4])[0]
    length = struct.unpack('!H', b[4:6])[0]
    checksum = struct.unpack('!H', b[6:8])[0]

    r = {
        'layer': 'UDP',
        'src_port': src_port,
        'dst_port': dst_port,
        'length': length,
        'checksum': f'0x{checksum:04X}',
        'payload_size': max(0, length - 8),
    }
    return r, offset + 8


def decode_icmp(data, offset=0):
    if len(data) - offset < 8:
        return None, offset
    b = data[offset:]
    icmp_type = b[0]
    code = b[1]
    checksum = struct.unpack('!H', b[2:4])[0]
    rest = struct.unpack('!I', b[4:8])[0]

    type_names = {
        0: 'Echo Reply', 3: 'Dest Unreachable', 4: 'Source Quench',
        5: 'Redirect', 8: 'Echo Request', 11: 'Time Exceeded',
        12: 'Parameter Problem', 13: 'Timestamp', 14: 'Timestamp Reply',
    }

    r = {
        'layer': 'ICMP',
        'type': icmp_type,
        'type_name': type_names.get(icmp_type, f'type_{icmp_type}'),
        'code': code,
        'checksum': f'0x{checksum:04X}',
    }

    if icmp_type in (0, 8):
        r['identifier'] = (rest >> 16) & 0xFFFF
        r['sequence'] = rest & 0xFFFF

    return r, offset + 8


def decode_dns(data, offset=0):
    if len(data) - offset < 12:
        return None, offset
    b = data[offset:]
    txid = struct.unpack('!H', b[0:2])[0]
    flags = struct.unpack('!H', b[2:4])[0]
    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    rcode = flags & 0xF
    qdcount = struct.unpack('!H', b[4:6])[0]
    ancount = struct.unpack('!H', b[6:8])[0]
    nscount = struct.unpack('!H', b[8:10])[0]
    arcount = struct.unpack('!H', b[10:12])[0]

    r = {
        'layer': 'DNS',
        'txid': f'0x{txid:04X}',
        'qr': 'response' if qr else 'query',
        'opcode': opcode,
        'rcode': rcode,
        'questions': qdcount,
        'answers': ancount,
        'authority': nscount,
        'additional': arcount,
    }

    # parse question section
    pos = offset + 12
    questions = []
    for _ in range(min(qdcount, 16)):
        name, pos = decode_dns_name(data, pos)
        if pos + 4 > len(data):
            break
        qtype = struct.unpack('!H', data[pos:pos+2])[0]
        qclass = struct.unpack('!H', data[pos+2:pos+4])[0]
        pos += 4

        type_names = {
            1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR',
            15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 255: 'ANY',
        }
        questions.append({
            'name': name,
            'type': type_names.get(qtype, f'TYPE{qtype}'),
            'class': 'IN' if qclass == 1 else f'CLASS{qclass}',
        })
    r['question_records'] = questions

    return r, pos


def decode_dns_name(data, offset):
    parts = []
    pos = offset
    jumped = False
    jump_pos = 0

    for _ in range(64):
        if pos >= len(data):
            break
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                break
            ptr = struct.unpack('!H', data[pos:pos+2])[0] & 0x3FFF
            if not jumped:
                jump_pos = pos + 2
            jumped = True
            pos = ptr
            continue
        pos += 1
        if pos + length > len(data):
            break
        parts.append(data[pos:pos+length].decode('ascii', errors='replace'))
        pos += length

    name = '.'.join(parts) if parts else '<empty>'
    return name, (jump_pos if jumped else pos)


def decode_tls_client_hello(data, offset=0):
    if len(data) - offset < 6:
        return None, offset
    b = data[offset:]

    # TLS record header
    content_type = b[0]
    if content_type != 0x16:
        return None, offset
    tls_ver = struct.unpack('!H', b[1:3])[0]
    record_len = struct.unpack('!H', b[3:5])[0]

    if len(b) < 5 + record_len or record_len < 38:
        return None, offset

    # handshake header
    hs_type = b[5]
    if hs_type != 1:
        return None, offset

    hs_len = (b[6] << 16) | (b[7] << 8) | b[8]
    client_ver = struct.unpack('!H', b[9:11])[0]
    client_random = b[11:43].hex()

    pos = 43
    # session id
    sid_len = b[offset + pos] if offset + pos < len(data) else 0
    pos += 1 + sid_len

    # cipher suites
    if offset + pos + 2 > len(data):
        return {'layer': 'TLS ClientHello', 'partial': True}, offset
    cs_len = struct.unpack('!H', b[pos:pos+2])[0]
    pos += 2
    cipher_suites = []
    for i in range(0, min(cs_len, 200), 2):
        if pos + i + 2 > len(b):
            break
        cs = struct.unpack('!H', b[pos+i:pos+i+2])[0]
        cipher_suites.append(f'0x{cs:04X}')
    pos += cs_len

    # compression
    if pos < len(b):
        comp_len = b[pos]
        pos += 1 + comp_len

    # SNI from extensions
    sni = None
    if pos + 2 < len(b):
        ext_len = struct.unpack('!H', b[pos:pos+2])[0]
        pos += 2
        ext_end = pos + ext_len
        while pos + 4 <= ext_end and pos + 4 <= len(b):
            ext_type = struct.unpack('!H', b[pos:pos+2])[0]
            ext_data_len = struct.unpack('!H', b[pos+2:pos+4])[0]
            pos += 4
            if ext_type == 0x0000 and ext_data_len > 5:
                name_list_len = struct.unpack('!H', b[pos:pos+2])[0]
                name_type = b[pos+2]
                name_len = struct.unpack('!H', b[pos+3:pos+5])[0]
                if name_type == 0 and pos + 5 + name_len <= len(b):
                    sni = b[pos+5:pos+5+name_len].decode('ascii', errors='replace')
            pos += ext_data_len

    ver_names = {
        0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1',
        0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3',
    }

    r = {
        'layer': 'TLS ClientHello',
        'record_version': ver_names.get(tls_ver, f'0x{tls_ver:04X}'),
        'client_version': ver_names.get(client_ver, f'0x{client_ver:04X}'),
        'client_random': client_random[:32] + '...',
        'cipher_suites': cipher_suites[:20],
        'cipher_suite_count': len(cipher_suites),
    }
    if sni:
        r['sni'] = sni

    return r, offset + 5 + record_len


def decode_http(data, offset=0):
    try:
        text = data[offset:offset+4096].decode('ascii', errors='replace')
    except Exception:
        return None, offset

    if not (text.startswith('GET ') or text.startswith('POST ') or
            text.startswith('PUT ') or text.startswith('DELETE ') or
            text.startswith('HEAD ') or text.startswith('HTTP/')):
        return None, offset

    lines = text.split('\r\n')
    r = {'layer': 'HTTP', 'first_line': lines[0]}

    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if ':' in line:
            key, val = line.split(':', 1)
            headers[key.strip()] = val.strip()
    r['headers'] = headers

    if lines[0].startswith('HTTP/'):
        parts = lines[0].split(' ', 2)
        r['type'] = 'response'
        r['version'] = parts[0]
        r['status_code'] = int(parts[1]) if len(parts) > 1 else 0
        r['status_text'] = parts[2] if len(parts) > 2 else ''
    else:
        parts = lines[0].split(' ', 2)
        r['type'] = 'request'
        r['method'] = parts[0]
        r['uri'] = parts[1] if len(parts) > 1 else ''
        r['version'] = parts[2] if len(parts) > 2 else ''

    return r, offset + len(data)


def is_pcap(data):
    if len(data) < 24:
        return False
    magic = struct.unpack('<I', data[0:4])[0]
    return magic in (0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1)


def parse_pcap_packets(data):
    magic = struct.unpack('<I', data[0:4])[0]
    big = magic in (0xD4C3B2A1, 0x4D3CB2A1)
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    fmt = '>IIII' if big else '<IIII'

    link_type = struct.unpack('>I' if big else '<I', data[20:24])[0]
    pos = 24
    packets = []

    while pos + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(fmt, data[pos:pos+16])
        pos += 16
        if pos + incl_len > len(data):
            break
        pkt_data = data[pos:pos+incl_len]
        packets.append({
            'timestamp': ts_sec + ts_frac / (1e9 if nano else 1e6),
            'length': orig_len,
            'captured': incl_len,
            'data': pkt_data,
            'link_type': link_type,
        })
        pos += incl_len
    return packets


def auto_decode(data, offset=0, layers=None):
    if layers is None:
        layers = []

    remaining = len(data) - offset

    # try ethernet
    if remaining >= 14 and offset == 0:
        first_byte = data[offset]
        ethertype = struct.unpack('!H', data[offset+12:offset+14])[0]
        if ethertype in (0x0800, 0x86DD, 0x0806, 0x8100):
            result, new_off = decode_ethernet(data, offset)
            if result:
                layers.append(result)
                if ethertype == 0x0800:
                    return auto_decode(data, new_off, layers)
                elif ethertype == 0x86DD:
                    r6, off6 = decode_ipv6(data, new_off)
                    if r6:
                        layers.append(r6)
                    return layers
                return layers

    # try IPv4
    if remaining >= 20:
        ver = (data[offset] >> 4) & 0xF
        if ver == 4:
            result, new_off = decode_ipv4(data, offset)
            if result:
                layers.append(result)
                proto = result['protocol']
                if proto == 6:
                    return auto_decode_transport(data, new_off, layers, 'tcp')
                elif proto == 17:
                    return auto_decode_transport(data, new_off, layers, 'udp')
                elif proto == 1:
                    r, _ = decode_icmp(data, new_off)
                    if r:
                        layers.append(r)
                return layers

    # try IPv6
    if remaining >= 40:
        ver = (data[offset] >> 4) & 0xF
        if ver == 6:
            result, new_off = decode_ipv6(data, offset)
            if result:
                layers.append(result)
                return layers

    # try TLS
    if remaining >= 6 and data[offset] == 0x16:
        result, new_off = decode_tls_client_hello(data, offset)
        if result:
            layers.append(result)
            return layers

    # try HTTP
    result, _ = decode_http(data, offset)
    if result:
        layers.append(result)
        return layers

    # try DNS
    if remaining >= 12 and remaining < 512:
        result, _ = decode_dns(data, offset)
        if result and result.get('questions', 0) > 0 and result.get('questions', 0) < 20:
            layers.append(result)
            return layers

    return layers


def auto_decode_transport(data, offset, layers, proto):
    if proto == 'tcp':
        result, new_off = decode_tcp(data, offset)
        if result:
            layers.append(result)
            payload_off = new_off

            sport = result['src_port']
            dport = result['dst_port']

            # try application layer
            if dport == 53 or sport == 53:
                r, _ = decode_dns(data, payload_off)
                if r:
                    layers.append(r)
            elif dport == 443 or sport == 443:
                r, _ = decode_tls_client_hello(data, payload_off)
                if r:
                    layers.append(r)
            elif dport in (80, 8080, 8443) or sport in (80, 8080):
                r, _ = decode_http(data, payload_off)
                if r:
                    layers.append(r)
    elif proto == 'udp':
        result, new_off = decode_udp(data, offset)
        if result:
            layers.append(result)
            sport = result['src_port']
            dport = result['dst_port']
            if dport == 53 or sport == 53:
                r, _ = decode_dns(data, new_off)
                if r:
                    layers.append(r)
    return layers


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    if args.offset:
        offset = int(args.offset, 16) if args.offset.startswith('0x') else int(args.offset)
    else:
        offset = 0

    r = {
        'filepath': filepath,
        'size': len(data),
    }

    if is_pcap(data):
        packets = parse_pcap_packets(data)
        r['format'] = 'pcap'
        r['packet_count'] = len(packets)
        r['packets'] = []
        for i, pkt in enumerate(packets[:args.max_packets]):
            pkt_layers = auto_decode(pkt['data'])
            r['packets'].append({
                'index': i,
                'timestamp': pkt['timestamp'],
                'length': pkt['length'],
                'layers': pkt_layers,
            })
    else:
        r['format'] = 'raw'
        layers = auto_decode(data, offset)
        r['layers'] = layers

    return r


def analyze_hex(hex_str, args):
    cleaned = re.sub(r'[\s\-:,]', '', hex_str)
    cleaned = re.sub(r'0x', '', cleaned)
    data = bytes.fromhex(cleaned)

    r = {
        'input': 'hex',
        'size': len(data),
        'format': 'raw',
        'layers': auto_decode(data),
    }
    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2, default=str))
        return

    print(f"\n  {'='*60}")
    print(f"  PROTOCOL DECODE")
    print(f"  {'='*60}\n")

    if 'filepath' in r:
        print(f"  file:    {r['filepath']}")
    print(f"  size:    {r['size']:,} bytes")
    print(f"  format:  {r['format']}")

    if r['format'] == 'pcap':
        print(f"  packets: {r['packet_count']}")
        for pkt in r.get('packets', []):
            print(f"\n  --- Packet #{pkt['index']} (t={pkt['timestamp']:.6f}, {pkt['length']}B) ---")
            for layer in pkt['layers']:
                print_layer(layer)
    else:
        if not r.get('layers'):
            print(f"\n  [!] no recognized protocol layers")
        else:
            for layer in r['layers']:
                print_layer(layer)
    print()


def print_layer(layer):
    name = layer.get('layer', '?')
    print(f"\n    [{name}]")
    for key, val in layer.items():
        if key == 'layer':
            continue
        if isinstance(val, list):
            if key == 'cipher_suites':
                print(f"      {key}: {', '.join(val[:10])}" +
                      (f' (+{len(val)-10} more)' if len(val) > 10 else ''))
            elif key == 'question_records':
                for q in val:
                    print(f"      Q: {q['name']} {q['type']} {q['class']}")
            else:
                print(f"      {key}: {val}")
        elif isinstance(val, dict):
            for hk, hv in list(val.items())[:15]:
                print(f"      {hk}: {hv}")
            if len(val) > 15:
                print(f"      ... ({len(val) - 15} more headers)")
        else:
            print(f"      {key}: {val}")


def _packet_summary(layers, data):
    parts = []
    for l in layers:
        ln = l.get('layer', '')
        if ln == 'IPv4':
            parts.append(f"{l.get('src_ip', '')} → {l.get('dst_ip', '')}")
        elif ln == 'TCP':
            parts.append(f"TCP {l.get('src_port', '')}→{l.get('dst_port', '')} [{l.get('flags', '')}]")
        elif ln == 'UDP':
            parts.append(f"UDP {l.get('src_port', '')}→{l.get('dst_port', '')}")
        elif ln == 'DNS':
            parts.append(f"DNS {l.get('qr', '')}")
            for q in l.get('question_records', []):
                parts.append(q.get('name', ''))
        elif ln == 'HTTP':
            parts.append(f"HTTP {l.get('method', l.get('status_code', ''))}")
        elif ln == 'TLS ClientHello':
            sni = l.get('sni', '')
            parts.append(f"TLS→{sni}" if sni else 'TLS ClientHello')
    return '  '.join(parts) if parts else f"({len(data)} bytes raw)"


def live_capture(args):
    """Capture live packets using raw sockets (requires admin on Windows)."""
    import socket as sock

    iface = args.iface or sock.gethostbyname(sock.gethostname())
    count = args.count or 50
    filt_ip = getattr(args, 'filter_ip', None)
    filt_port = getattr(args, 'filter_port', None)

    try:
        s = sock.socket(sock.AF_INET, sock.SOCK_RAW, sock.IPPROTO_IP)
        s.bind((iface, 0))
        s.setsockopt(sock.IPPROTO_IP, sock.IP_HDRINCL, 1)
        s.ioctl(sock.SIO_RCVALL, sock.RCVALL_ON)
    except (OSError, PermissionError, AttributeError) as e:
        print(f"  [!] raw socket failed: {e}")
        print(f"  [!] run as administrator for live capture")
        print(f"  [!] on linux: sudo python protocol_decode.py --live")
        return

    print(f"\n  {'='*60}")
    print(f"  LIVE CAPTURE — {iface}")
    print(f"  {'='*60}\n")
    print(f"  capturing up to {count} packets (Ctrl+C to stop)...\n")

    packets = []
    try:
        captured = 0
        while captured < count:
            pkt_data, addr = s.recvfrom(65535)
            layers = auto_decode(pkt_data)

            if filt_ip:
                ips = set()
                for l in layers:
                    ips.update(filter(None, [l.get('src_ip'), l.get('dst_ip')]))
                if filt_ip not in ips:
                    continue

            if filt_port:
                ports = set()
                for l in layers:
                    ports.update(filter(None, [
                        str(l.get('src_port', '')), str(l.get('dst_port', ''))
                    ]))
                if str(filt_port) not in ports:
                    continue

            pkt = {
                'index': captured,
                'length': len(pkt_data),
                'from': addr[0] if addr else '?',
                'layers': layers,
            }
            packets.append(pkt)
            summary = _packet_summary(layers, pkt_data)
            print(f"  #{captured:<4d}  {len(pkt_data):>5d}B  {summary}")
            captured += 1
    except KeyboardInterrupt:
        print(f"\n  [*] stopped after {len(packets)} packets")
    finally:
        try:
            s.ioctl(sock.SIO_RCVALL, sock.RCVALL_OFF)
        except Exception:
            pass
        s.close()

    if args.json:
        r = {'capture': 'live', 'interface': iface, 'packet_count': len(packets), 'packets': packets}
        print(json.dumps(r, indent=2, default=str))

    if packets:
        protos = {}
        ips = {}
        for p in packets:
            for l in p['layers']:
                ln = l.get('layer', '?')
                protos[ln] = protos.get(ln, 0) + 1
                if ln == 'IPv4':
                    for k in ('src_ip', 'dst_ip'):
                        ip = l.get(k, '')
                        if ip:
                            ips[ip] = ips.get(ip, 0) + 1
        print(f"\n  --- stats ---")
        print(f"  protocols: {', '.join(f'{k}:{v}' for k, v in sorted(protos.items(), key=lambda x: -x[1]))}")
        if ips:
            top = sorted(ips.items(), key=lambda x: -x[1])[:10]
            print(f"  top IPs:   {', '.join(f'{ip}({c})' for ip, c in top)}")
    print()


def main():
    ap = argparse.ArgumentParser(description='protocol_decode — packet decoder + live capture. Built by Olivia.')
    ap.add_argument('target', nargs='?', help='capture file (raw binary or pcap)')
    ap.add_argument('--hex', '-x', help='decode hex string directly')
    ap.add_argument('--offset', help='start offset in file (hex with 0x prefix)')
    ap.add_argument('--max-packets', type=int, default=50, help='max pcap packets to decode')
    ap.add_argument('--live', '-l', action='store_true', help='live capture from network interface')
    ap.add_argument('--iface', '-i', help='interface IP for live capture (default: auto)')
    ap.add_argument('--count', '-c', type=int, default=50, help='packets to capture in live mode')
    ap.add_argument('--filter-ip', help='filter live capture by IP address')
    ap.add_argument('--filter-port', type=int, help='filter live capture by port number')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if args.live:
        live_capture(args)
        return

    if args.hex:
        result = analyze_hex(args.hex, args)
    elif args.target:
        if not os.path.isfile(args.target):
            print(f"  [!] file not found: {args.target}")
            sys.exit(1)
        result = analyze(args.target, args)
    else:
        ap.print_help()
        sys.exit(1)

    print_result(result, args)


if __name__ == '__main__':
    main()
