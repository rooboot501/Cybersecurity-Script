#!/usr/bin/env python3
"""
Network Packet Sniffer - 网络数据包嗅探器
捕获并分析经过网卡的网络数据包（需管理员/root 权限）

功能 Features:
  - 实时抓包与分析 (Real-time packet capture & analysis)
  - PCAP 文件保存 (PCAP file export)
  - HTTP 请求/响应解析 (HTTP request/response parsing)
  - DNS 查询解析 (DNS query parsing)
  - 流量异常检测 (Traffic anomaly detection)
  - 协议层级统计 (Protocol hierarchy breakdown)
  - JSON/Text 统计导出 (Stats export)

依赖: pip install scapy
"""

import argparse
import json
import os
import re
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw, Ether
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.utils import wrpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] scapy 未安装，请运行: pip install scapy")

# ============================================================
# 颜色常量 Color Constants
# ============================================================
COLOR = {
    'RED': '\033[91m',
    'GREEN': '\033[92m',
    'YELLOW': '\033[93m',
    'BLUE': '\033[94m',
    'CYAN': '\033[96m',
    'MAGENTA': '\033[95m',
    'BOLD': '\033[1m',
    'DIM': '\033[2m',
    'RESET': '\033[0m',
}
NO_COLOR = {k: '' for k in COLOR}

# 协议号映射 Protocol number mapping
PROTO_MAP = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}

# DNS 记录类型映射 DNS record type mapping
DNS_TYPE_MAP = {
    1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 15: 'MX',
    16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 99: 'SPF',
    257: 'CAA',
}

# HTTP 方法集合 HTTP method set
HTTP_METHODS = {'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE'}

# ============================================================
# 全局状态 Global State
# ============================================================
_color = COLOR  # 引用，可在运行时切换

# 统计信息 Statistics
stats = {
    'packet_count': 0,
    'total_bytes': 0,
    'protocols': defaultdict(int),          # L4 协议计数 e.g. TCP/UDP/ICMP
    'l2_protocols': defaultdict(int),        # L2 协议计数 e.g. Ethernet/Other
    'l3_protocols': defaultdict(int),        # L3 协议计数 e.g. IP/ARP/IPv6
    'l7_protocols': defaultdict(int),        # L7 协议计数 e.g. HTTP/DNS/SSL
    'src_ips': defaultdict(int),
    'dst_ips': defaultdict(int),
    'src_ports': defaultdict(int),
    'dst_ports': defaultdict(int),
    'connections': defaultdict(int),
    'http_hosts': defaultdict(int),          # HTTP Host 统计
    'http_uris': defaultdict(int),           # HTTP URI 统计
    'http_methods': defaultdict(int),        # HTTP 方法统计
    'http_statuses': defaultdict(int),       # HTTP 状态码统计
    'dns_queries': defaultdict(int),         # DNS 查询域名统计
    'dns_qtypes': defaultdict(int),          # DNS 查询类型统计
    'large_packets': 0,
    'beacon_alerts': 0,
    'dns_anomaly_alerts': 0,
    'portscan_alerts': 0,
}

# PCAP 写入相关 PCAP write state
_pcap_lock = threading.Lock()
_pcap_buffer = []
_pcap_path = None
_pcap_flush_interval = 100  # 每 100 个包刷一次

# 异常检测状态 Anomaly detection state
_conn_timestamps = defaultdict(list)   # key: (src_ip, dst_ip) -> [timestamps]
_portscan_tracker = defaultdict(set)   # key: src_ip -> set(dst_ports)
_portscan_time = {}                    # key: src_ip -> first_seen time
_portscan_threshold = 20               # 同一源 IP 在窗口期内触碰的端口阈值
_portscan_window = 2.0                 # 窗口期（秒）
_beacon_threshold = 5                  # 连续相同间隔次数视为 beacon
_beacon_tolerance = 0.15               # 间隔容忍比例

# 协议层级计数 Protocol hierarchy counts
_hierarchy = {
    'l2_total': 0,    'l2_ether': 0,    'l2_other': 0,
    'l3_total': 0,    'l3_ip': 0,       'l3_arp': 0,   'l3_ipv6': 0,  'l3_other': 0,
    'l4_total': 0,    'l4_tcp': 0,      'l4_udp': 0,   'l4_icmp': 0,  'l4_other': 0,
    'l7_total': 0,    'l7_http': 0,     'l7_dns': 0,   'l7_other': 0,
}


# ============================================================
# HTTP 解析 HTTP Parsing
# ============================================================
def _parse_http(payload_bytes: bytes) -> dict:
    """
    解析 HTTP 请求/响应
    Parse HTTP request or response from raw payload bytes.

    返回 dict，包含 type (request/response) 及解析出的字段。
    非 HTTP 数据返回 None。
    """
    if not payload_bytes:
        return None

    try:
        text = payload_bytes.decode('utf-8', errors='replace')
    except Exception:
        return None

    # 判断是否为 HTTP 请求或响应
    lines = text.split('\r\n')
    if not lines:
        return None

    first_line = lines[0].strip()

    # 尝试匹配 HTTP 请求: "GET /path HTTP/1.1"
    parts = first_line.split()
    result = None

    if len(parts) >= 3 and parts[0] in HTTP_METHODS and parts[2].startswith('HTTP/'):
        # HTTP 请求
        result = {'type': 'request', 'method': parts[0], 'uri': parts[1], 'version': parts[2]}
    elif len(parts) >= 2 and parts[0].startswith('HTTP/'):
        # HTTP 响应
        result = {'type': 'response', 'version': parts[0]}
        if len(parts) >= 2:
            try:
                result['status_code'] = int(parts[1])
            except ValueError:
                result['status_code_str'] = parts[1]
            result['status_msg'] = ' '.join(parts[2:]) if len(parts) > 2 else ''

    if result is None:
        return None

    # 解析请求头 Parse headers
    headers = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ':' in line:
            key, _, val = line.partition(':')
            headers[key.strip().lower()] = val.strip()

    result['headers'] = headers

    # 提取常用字段 Extract common fields
    if 'host' in headers:
        result['host'] = headers['host']
        # 去掉端口
        host_val = headers['host']
        if ':' in host_val:
            result['hostname'] = host_val.split(':')[0]
        else:
            result['hostname'] = host_val

    if 'user-agent' in headers:
        result['user_agent'] = headers['user-agent']

    if 'content-type' in headers:
        result['content_type'] = headers['content-type']

    if 'server' in headers:
        result['server'] = headers['server']

    if 'referer' in headers:
        result['referer'] = headers['referer']

    # 尝试读取 body 预览（取前 200 字节）
    body_start = text.find('\r\n\r\n')
    if body_start != -1:
        body = text[body_start + 4:]
        result['body_preview'] = body[:200].replace('\n', ' ').replace('\r', '')

    return result


# ============================================================
# DNS 解析 DNS Parsing
# ============================================================
def _parse_dns(packet) -> dict:
    """
    使用 scapy DNS 层解析 DNS 查询
    Parse DNS queries using scapy's DNS layer.

    返回 dict，包含查询的域名和记录类型。非 DNS 包返回 None。
    """
    if DNS not in packet:
        return None

    dns_layer = packet[DNS]
    result = {'queries': [], 'answers': []}

    # 解析 DNS 问题部分 (查询)
    if dns_layer.qdcount > 0 and dns_layer.qd:
        for q in dns_layer.qd:
            if isinstance(q, DNSQR):
                qname = q.qname.decode('utf-8', errors='replace').rstrip('.')
                qtype_num = q.qtype
                qtype_str = DNS_TYPE_MAP.get(qtype_num, f'TYPE{qtype_num}')
                result['queries'].append({
                    'name': qname,
                    'type': qtype_str,
                    'type_num': qtype_num,
                })

    # 解析 DNS 回答部分 (响应)
    if dns_layer.ancount > 0 and dns_layer.an:
        for rr in dns_layer.an:
            if isinstance(rr, DNSRR):
                rname = rr.rrname.decode('utf-8', errors='replace').rstrip('.')
                rtype_num = rr.type
                rtype_str = DNS_TYPE_MAP.get(rtype_num, f'TYPE{rtype_num}')
                rdata = None
                if rtype_num == 1:  # A
                    rdata = rr.rdata
                elif rtype_num == 28:  # AAAA
                    rdata = str(rr.rdata)
                elif rtype_num == 5:  # CNAME
                    rdata = rr.rdata.decode('utf-8', errors='replace').rstrip('.')
                elif rtype_num == 15:  # MX
                    rdata = str(rr.rdata)
                else:
                    try:
                        rdata = str(rr.rdata)
                    except Exception:
                        rdata = repr(rr.rdata)
                result['answers'].append({
                    'name': rname,
                    'type': rtype_str,
                    'type_num': rtype_num,
                    'rdata': rdata,
                })

    return result if result['queries'] or result['answers'] else None


# ============================================================
# 异常检测 Anomaly Detection
# ============================================================
def _detect_beacon(src_ip: str, dst_ip: str, current_time: float) -> bool:
    """
    检测信标行为 (固定间隔与同一目标通信)
    Detect beaconing: periodic connections to same destination at fixed intervals.
    返回 True 如果检测到可疑信标。
    """
    key = (src_ip, dst_ip)
    ts_list = _conn_timestamps[key]
    ts_list.append(current_time)

    # 至少需要 beacon_threshold + 1 个时间戳才能判定
    if len(ts_list) < _beacon_threshold + 1:
        return False

    # 只保留最近的 N+1 个时间戳
    while len(ts_list) > _beacon_threshold + 1:
        ts_list.pop(0)

    # 计算间隔
    intervals = [ts_list[i+1] - ts_list[i] for i in range(len(ts_list)-1)]
    if not intervals:
        return False

    avg_interval = sum(intervals) / len(intervals)
    if avg_interval < 0.1:
        return False  # 太密集不认为是信标

    # 检查所有间隔是否在 avg ± tolerance 范围内
    for iv in intervals:
        if abs(iv - avg_interval) > _beacon_tolerance * avg_interval:
            return False

    return True


def _detect_portscan(src_ip: str, dst_port: int, current_time: float) -> bool:
    """
    检测端口扫描行为 (同一源 IP 短时间内触碰大量不同端口)
    Detect port scanning behavior.
    返回 True 如果检测到扫描。
    """
    # 清理过期记录 Clean up expired records
    for ip in list(_portscan_time.keys()):
        if current_time - _portscan_time[ip] > _portscan_window:
            del _portscan_tracker[ip]
            del _portscan_time[ip]

    if src_ip not in _portscan_time:
        _portscan_time[src_ip] = current_time

    _portscan_tracker[src_ip].add(dst_port)

    if len(_portscan_tracker[src_ip]) >= _portscan_threshold:
        return True

    return False


def _dns_anomaly_score(domain: str) -> list:
    """
    检查 DNS 域名异常特征
    Check DNS domain for anomalous features.
    返回异常标签列表。
    """
    flags = []
    # 域名过长
    if len(domain) > 40:
        flags.append('LONG_DOMAIN')
    # 子域名层级过深
    sub_count = domain.count('.')
    if sub_count > 5:
        flags.append('DEEP_SUBDOMAIN')
    # 高熵子域名 (随机字符串特征)
    labels = domain.split('.')
    if labels:
        main_label = labels[0]
        # 检查是否为大量数字或随机字符
        digit_ratio = sum(c.isdigit() for c in main_label) / max(len(main_label), 1)
        if len(main_label) > 8 and digit_ratio > 0.4:
            flags.append('HIGH_ENTROPY')
        # 检查是否有多个连续辅音、无意义的随机串
        alpha_chars = sum(c.isalpha() for c in main_label)
        if len(main_label) > 12 and alpha_chars / max(len(main_label), 1) > 0.85:
            # 长字母串没有明显元音规律
            vowels = sum(c in 'aeiouAEIOU' for c in main_label)
            vowel_ratio = vowels / max(alpha_chars, 1)
            if vowel_ratio < 0.2:
                flags.append('NO_VOWELS')
    return flags


# ============================================================
# 核心分析函数 Core Analysis Function
# ============================================================
def analyze_packet(packet) -> None:
    """分析单个数据包 - 综合解析、异常检测、统计"""
    stats['packet_count'] += 1
    stats['total_bytes'] += len(packet)

    timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-4]
    current_time = time.time()
    info_parts = []
    anomaly_flags = []  # 异常标记列表
    color = _color

    pkt_len = len(packet)

    # --- 大型包检测 Large packet detection ---
    if pkt_len > 1000:
        anomaly_flags.append('[!]LARGE')
        stats['large_packets'] += 1

    # --- 层级计数 Hierarchy counting ---
    # L2
    _hierarchy['l2_total'] += 1
    if Ether in packet:
        _hierarchy['l2_ether'] += 1
    else:
        _hierarchy['l2_other'] += 1

    # --- 解析 IP 层 ---
    if IP in packet:
        _hierarchy['l3_total'] += 1
        _hierarchy['l3_ip'] += 1
        ip_layer = packet[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        proto = PROTO_MAP.get(ip_layer.proto, f"P{ip_layer.proto}")

        stats['src_ips'][src_ip] += 1
        stats['dst_ips'][dst_ip] += 1
        stats['protocols'][proto] += 1
        stats['connections'][(src_ip, dst_ip)] += 1

        # --- 信标检测 Beacon detection ---
        if _detect_beacon(src_ip, dst_ip, current_time):
            anomaly_flags.append('[!]BEACON')
            stats['beacon_alerts'] += 1

        # --- 端口扫描检测 Port scan detection ---
        dst_port = None

        # 基础信息行
        ip_line = f"{src_ip:15s} -> {dst_ip:15s}"
        if anomaly_flags:
            ip_line = f"{color['RED']}{ip_line}{color['RESET']}"
        info_parts.append(ip_line)

        # --- TCP ---
        if TCP in packet:
            _hierarchy['l4_total'] += 1
            _hierarchy['l4_tcp'] += 1
            tcp = packet[TCP]
            sport, dport = tcp.sport, tcp.dport
            dst_port = dport
            stats['src_ports'][sport] += 1
            stats['dst_ports'][dport] += 1

            flags = []
            if tcp.flags.S: flags.append('SYN')
            if tcp.flags.A: flags.append('ACK')
            if tcp.flags.F: flags.append('FIN')
            if tcp.flags.R: flags.append('RST')
            if tcp.flags.P: flags.append('PSH')
            flag_str = '/'.join(flags) if flags else '-'

            tcp_line = f"TCP {sport:5d} -> {dport:5d} [{flag_str}]"
            info_parts.append(f"  {tcp_line}")

            # 端口扫描检测
            if _detect_portscan(src_ip, dport, current_time):
                if '[!]PORTSCAN' not in anomaly_flags:
                    anomaly_flags.append('[!]PORTSCAN')
                    stats['portscan_alerts'] += 1

        # --- UDP ---
        elif UDP in packet:
            _hierarchy['l4_total'] += 1
            _hierarchy['l4_udp'] += 1
            udp = packet[UDP]
            sport, dport = udp.sport, udp.dport
            dst_port = dport
            stats['src_ports'][sport] += 1
            stats['dst_ports'][dport] += 1

            info_parts.append(f"  UDP {sport:5d} -> {dport:5d}")

        # --- ICMP ---
        elif ICMP in packet:
            _hierarchy['l4_total'] += 1
            _hierarchy['l4_icmp'] += 1
            icmp = packet[ICMP]
            info_parts.append(f"  ICMP type={icmp.type} code={icmp.code}")

        else:
            _hierarchy['l4_total'] += 1
            _hierarchy['l4_other'] += 1

    # --- ARP ---
    elif ARP in packet:
        _hierarchy['l3_total'] += 1
        _hierarchy['l3_arp'] += 1
        arp = packet[ARP]
        arp_line = f"ARP  {arp.psrc} -> {arp.pdst}  op={arp.op}"
        info_parts.append(f"{color['CYAN']}{arp_line}{color['RESET']}")

    else:
        _hierarchy['l3_total'] += 1
        _hierarchy['l3_other'] += 1
        info_parts.append(f"[{packet.summary()[:80]}]")

    # ========== 负载解析 Payload Parsing (L7) ==========
    l7_tag = None

    if Raw in packet:
        payload = packet[Raw].load

        # --- HTTP 解析 HTTP Parsing ---
        http_info = _parse_http(payload)
        if http_info:
            _hierarchy['l7_total'] += 1
            _hierarchy['l7_http'] += 1
            l7_tag = 'HTTP'

            if http_info['type'] == 'request':
                method = http_info.get('method', '?')
                uri = http_info.get('uri', '/')
                host = http_info.get('host', '')
                ua = http_info.get('user_agent', '')

                stats['http_methods'][method] += 1
                if host:
                    stats['http_hosts'][host] += 1
                stats['http_uris'][uri] += 1

                http_line = f"HTTP {color['GREEN']}{method} {uri}{color['RESET']}"
                if host:
                    http_line += f"  Host: {color['BOLD']}{host}{color['RESET']}"
                info_parts.append(f"  {http_line}")
                if ua and len(ua) < 60:
                    info_parts.append(f"    UA: {ua[:60]}")

            elif http_info['type'] == 'response':
                status = http_info.get('status_code', '???')
                content_type = http_info.get('content_type', '')
                server = http_info.get('server', '')

                stats['http_statuses'][status] += 1

                status_color = color['GREEN'] if isinstance(status, int) and status < 400 else color['RED']
                http_line = f"HTTP {status_color}{status}{color['RESET']}"
                if content_type:
                    http_line += f"  [{content_type.split(';')[0]}]"
                info_parts.append(f"  {http_line}")
                if server:
                    info_parts.append(f"    Server: {server}")

        # --- DNS 解析 DNS Parsing ---
        dns_info = _parse_dns(packet)
        if dns_info:
            _hierarchy['l7_total'] += 1
            _hierarchy['l7_dns'] += 1
            l7_tag = 'DNS'

            for q in dns_info.get('queries', []):
                domain = q['name']
                qtype = q['type']
                stats['dns_queries'][domain] += 1
                stats['dns_qtypes'][qtype] += 1

                # DNS 异常检测
                dns_flags = _dns_anomaly_score(domain)
                flag_str = ''
                if dns_flags:
                    flag_str = f" {color['RED']}{'|'.join(dns_flags)}{color['RESET']}"
                    for f in dns_flags:
                        anom_tag = f'[!]DNS_{f}'
                        if anom_tag not in anomaly_flags:
                            anomaly_flags.append(anom_tag)
                            stats['dns_anomaly_alerts'] += 1

                dns_line = f"DNS  {color['YELLOW']}{qtype:5s}{color['RESET']} {domain}{flag_str}"
                info_parts.append(f"  {dns_line}")

            for ans in dns_info.get('answers', []):
                rdata = ans.get('rdata', '')
                ans_line = f"  DNS  → {ans['name']} {color['DIM']}{ans['type']} {rdata}{color['RESET']}"
                info_parts.append(ans_line)

        # --- 如果没有 L7 解析，显示负载预览 ---
        if l7_tag is None:
            if len(payload) > 0:
                preview = bytes(payload[:60]).decode(errors='ignore').replace('\n', ' ').replace('\r', '')
                # 避免打印大量二进制垃圾
                printable = sum(c.isprintable() or c == ' ' for c in preview)
                if printable > len(preview) * 0.6:
                    info_parts.append(f'  Payload: "{preview}"')
                else:
                    info_parts.append(f'  Payload: {color["DIM"]}{len(payload)} bytes binary{color["RESET"]}')
    else:
        # 没有 Raw 层
        _hierarchy['l7_total'] += 1
        _hierarchy['l7_other'] += 1

    # ========== 组装输出行 Assemble output line ==========
    # 异常标记汇总
    anomaly_str = ''
    if anomaly_flags:
        anomaly_str = f" {color['RED']}{' '.join(anomaly_flags)}{color['RESET']}"

    line = f"[{timestamp}]{anomaly_str} {' | '.join(info_parts)}"
    print(line)

    # ========== PCAP 写入 ==========
    global _pcap_buffer
    if _pcap_path:
        with _pcap_lock:
            _pcap_buffer.append(packet)
            if len(_pcap_buffer) >= _pcap_flush_interval:
                _flush_pcap()


def _flush_pcap():
    """将缓冲区数据写入 PCAP 文件（线程安全）"""
    global _pcap_buffer
    if not _pcap_buffer:
        return
    try:
        wrpcap(_pcap_path, _pcap_buffer, append=True)
        _pcap_buffer.clear()
    except Exception as e:
        print(f"{_color['RED']}[!] PCAP 写入失败: {e}{_color['RESET']}", file=sys.stderr)


# ============================================================
# 统计输出 Statistics Output
# ============================================================
def _print_protocol_hierarchy(color: dict):
    """打印协议层级分析"""
    h = _hierarchy
    l2_total = h['l2_total'] or 1
    l3_total = h['l3_total'] or 1
    l4_total = h['l4_total'] or 1
    l7_total = h['l7_total'] or 1

    print(f"\n{color['BOLD']}  协议层级分析 Protocol Hierarchy:{color['RESET']}")
    print(f"    L2 数据链路层:")
    print(f"      Ethernet: {h['l2_ether']:6d}  ({h['l2_ether']/l2_total*100:5.1f}%)")
    print(f"      Other:    {h['l2_other']:6d}  ({h['l2_other']/l2_total*100:5.1f}%)")
    print(f"    L3 网络层:")
    print(f"      IP:       {h['l3_ip']:6d}  ({h['l3_ip']/l3_total*100:5.1f}%)")
    print(f"      ARP:      {h['l3_arp']:6d}  ({h['l3_arp']/l3_total*100:5.1f}%)")
    print(f"      Other:    {h['l3_other']:6d}  ({h['l3_other']/l3_total*100:5.1f}%)")
    print(f"    L4 传输层:")
    print(f"      TCP:      {h['l4_tcp']:6d}  ({h['l4_tcp']/l4_total*100:5.1f}%)")
    print(f"      UDP:      {h['l4_udp']:6d}  ({h['l4_udp']/l4_total*100:5.1f}%)")
    print(f"      ICMP:     {h['l4_icmp']:6d}  ({h['l4_icmp']/l4_total*100:5.1f}%)")
    print(f"      Other:    {h['l4_other']:6d}  ({h['l4_other']/l4_total*100:5.1f}%)")
    print(f"    L7 应用层:")
    print(f"      HTTP:     {h['l7_http']:6d}  ({h['l7_http']/l7_total*100:5.1f}%)")
    print(f"      DNS:      {h['l7_dns']:6d}  ({h['l7_dns']/l7_total*100:5.1f}%)")
    print(f"      Other:    {h['l7_other']:6d}  ({h['l7_other']/l7_total*100:5.1f}%)")


def _export_stats_json(output_path: str):
    """以 JSON 格式导出统计信息"""
    data = {
        'summary': {
            'packet_count': stats['packet_count'],
            'total_bytes': stats['total_bytes'],
            'large_packets': stats['large_packets'],
            'beacon_alerts': stats['beacon_alerts'],
            'dns_anomaly_alerts': stats['dns_anomaly_alerts'],
            'portscan_alerts': stats['portscan_alerts'],
        },
        'protocols': dict(stats['protocols']),
        'protocol_hierarchy': dict(_hierarchy),
        'top_src_ips': dict(sorted(stats['src_ips'].items(), key=lambda x: -x[1])[:20]),
        'top_dst_ports': dict(sorted(stats['dst_ports'].items(), key=lambda x: -x[1])[:20]),
        'top_connections': dict(sorted(stats['connections'].items(), key=lambda x: -x[1])[:20]),
        'http': {
            'hosts': dict(sorted(stats['http_hosts'].items(), key=lambda x: -x[1])[:20]),
            'methods': dict(stats['http_methods']),
            'statuses': {str(k): v for k, v in stats['http_statuses'].items()},
        },
        'dns': {
            'queries': dict(sorted(stats['dns_queries'].items(), key=lambda x: -x[1])[:20]),
            'qtypes': dict(stats['dns_qtypes']),
        },
    }
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"[*] 统计已导出: {output_path}")
    except Exception as e:
        print(f"{_color['RED']}[!] 导出失败: {e}{_color['RESET']}", file=sys.stderr)


def _export_stats_text(output_path: str, color: dict):
    """以文本格式导出统计信息"""
    lines = []
    lines.append("=" * 60)
    lines.append(f"网络数据包嗅探器 - 统计报告")
    lines.append(f"导出时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 60)
    lines.append(f"")
    lines.append(f"[统计摘要 Statistics Summary]")
    lines.append(f"  总数据包 Packet Count:    {stats['packet_count']}")
    lines.append(f"  总流量 Total Traffic:     {stats['total_bytes']:,} bytes")
    lines.append(f"  大型包 Large Packets:     {stats['large_packets']}")
    lines.append(f"  Beacon 告警:              {stats['beacon_alerts']}")
    lines.append(f"  DNS 异常告警:              {stats['dns_anomaly_alerts']}")
    lines.append(f"  端口扫描告警:              {stats['portscan_alerts']}")
    lines.append(f"")

    lines.append(f"  协议分布 Protocol Distribution (L4):")
    for proto, cnt in sorted(stats['protocols'].items(), key=lambda x: -x[1])[:10]:
        pct = cnt / max(stats['packet_count'], 1) * 100
        lines.append(f"    {proto:8s}: {cnt:6d}  ({pct:5.1f}%)")

    lines.append(f"")
    lines.append(f"  协议层级 Protocol Hierarchy:")
    h = _hierarchy
    l2_total = h['l2_total'] or 1
    l3_total = h['l3_total'] or 1
    l4_total = h['l4_total'] or 1
    l7_total = h['l7_total'] or 1
    lines.append(f"    L2: Ethernet {h['l2_ether']} ({h['l2_ether']/l2_total*100:.1f}%), Other {h['l2_other']} ({h['l2_other']/l2_total*100:.1f}%)")
    lines.append(f"    L3: IP {h['l3_ip']} ({h['l3_ip']/l3_total*100:.1f}%), ARP {h['l3_arp']} ({h['l3_arp']/l3_total*100:.1f}%), Other {h['l3_other']} ({h['l3_other']/l3_total*100:.1f}%)")
    lines.append(f"    L4: TCP {h['l4_tcp']} ({h['l4_tcp']/l4_total*100:.1f}%), UDP {h['l4_udp']} ({h['l4_udp']/l4_total*100:.1f}%), ICMP {h['l4_icmp']} ({h['l4_icmp']/l4_total*100:.1f}%), Other {h['l4_other']} ({h['l4_other']/l4_total*100:.1f}%)")
    lines.append(f"    L7: HTTP {h['l7_http']} ({h['l7_http']/l7_total*100:.1f}%), DNS {h['l7_dns']} ({h['l7_dns']/l7_total*100:.1f}%), Other {h['l7_other']} ({h['l7_other']/l7_total*100:.1f}%)")

    lines.append(f"")
    lines.append(f"  活跃源 IP Active Source IPs (Top 5):")
    for ip, cnt in sorted(stats['src_ips'].items(), key=lambda x: -x[1])[:5]:
        lines.append(f"    {ip:15s}: {cnt:6d}")

    lines.append(f"")
    lines.append(f"  目标端口 Destination Ports (Top 5):")
    for port, cnt in sorted(stats['dst_ports'].items(), key=lambda x: -x[1])[:5]:
        lines.append(f"    {port:5d}/tcp : {cnt:6d}")

    if stats['http_hosts']:
        lines.append(f"")
        lines.append(f"  HTTP Hosts (Top 5):")
        for host, cnt in sorted(stats['http_hosts'].items(), key=lambda x: -x[1])[:5]:
            lines.append(f"    {host:30s}: {cnt:6d}")

    if stats['dns_queries']:
        lines.append(f"")
        lines.append(f"  DNS 查询 (Top 5):")
        for domain, cnt in sorted(stats['dns_queries'].items(), key=lambda x: -x[1])[:5]:
            lines.append(f"    {domain:40s}: {cnt:6d}")

    lines.append(f"")
    lines.append("=" * 60)

    text = '\n'.join(lines)
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(text)
        print(f"[*] 统计已导出: {output_path}")
    except Exception as e:
        print(f"{color['RED']}[!] 导出失败: {e}{color['RESET']}", file=sys.stderr)


def print_stats(output_path: str = None, output_format: str = 'text'):
    """打印统计摘要并可选导出"""
    global _color
    color = _color

    print(f"\n{color['BOLD']}{'='*60}{color['RESET']}")
    print(f"{color['BOLD']}[统计摘要 Statistics Summary]{color['RESET']}")
    print(f"  总数据包 Packet Count:    {stats['packet_count']}")
    print(f"  总流量 Total Traffic:     {stats['total_bytes']:,} bytes")
    print(f"  大型包 Large Packets:     {color['RED'] if stats['large_packets'] > 0 else ''}{stats['large_packets']}{color['RESET']}")
    print(f"  Beacon 告警:              {color['RED'] if stats['beacon_alerts'] > 0 else ''}{stats['beacon_alerts']}{color['RESET']}")
    print(f"  DNS 异常告警:              {color['RED'] if stats['dns_anomaly_alerts'] > 0 else ''}{stats['dns_anomaly_alerts']}{color['RESET']}")
    print(f"  端口扫描告警:              {color['RED'] if stats['portscan_alerts'] > 0 else ''}{stats['portscan_alerts']}{color['RESET']}")

    print(f"\n  {color['BOLD']}协议分布 Protocol Distribution (L4):{color['RESET']}")
    for proto, cnt in sorted(stats['protocols'].items(), key=lambda x: -x[1])[:10]:
        pct = cnt / max(stats['packet_count'], 1) * 100
        print(f"    {proto:8s}: {cnt:6d}  ({pct:5.1f}%)")

    _print_protocol_hierarchy(color)

    print(f"\n  {color['BOLD']}活跃源 IP Active Source IPs (Top 5):{color['RESET']}")
    for ip, cnt in sorted(stats['src_ips'].items(), key=lambda x: -x[1])[:5]:
        print(f"    {ip:15s}: {cnt:6d}")

    print(f"\n  {color['BOLD']}目标端口 Destination Ports (Top 5):{color['RESET']}")
    for port, cnt in sorted(stats['dst_ports'].items(), key=lambda x: -x[1])[:5]:
        print(f"    {port:5d}/tcp : {cnt:6d}")

    if stats['http_hosts']:
        print(f"\n  {color['BOLD']}HTTP Hosts (Top 5):{color['RESET']}")
        for host, cnt in sorted(stats['http_hosts'].items(), key=lambda x: -x[1])[:5]:
            print(f"    {host:30s}: {cnt:6d}")

    if stats['dns_queries']:
        print(f"\n  {color['BOLD']}DNS 查询域 (Top 5):{color['RESET']}")
        for domain, cnt in sorted(stats['dns_queries'].items(), key=lambda x: -x[1])[:5]:
            print(f"    {domain:40s}: {cnt:6d}")

    print(f"{color['BOLD']}{'='*60}{color['RESET']}")

    # 导出统计到文件
    if output_path:
        if output_format == 'json':
            _export_stats_json(output_path)
        else:
            _export_stats_text(output_path, color)


# ============================================================
# 主入口 Main Entry Point
# ============================================================
def main():
    if not SCAPY_AVAILABLE:
        sys.exit(1)

    parser = argparse.ArgumentParser(
        description='Network Packet Sniffer - 网络数据包嗅探器\n'
                    '捕获并分析经过网卡的网络数据包（需管理员/root 权限）',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例 Examples:
  %(prog)s -i eth0                              # 指定网卡
  %(prog)s -f "tcp port 80"                     # 仅 HTTP 流量
  %(prog)s -p capture.pcap                      # 保存到 PCAP
  %(prog)s -c 100 -o stats.json --output-format json  # 抓 100 个包并导出 JSON 统计
  %(prog)s -f "udp port 53" --no-color          # 仅 DNS 流量，无颜色
        """
    )
    parser.add_argument('-i', '--interface', default=None,
                        help='指定网卡接口 Specify network interface (默认: 自动选择)')
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='抓包数量 Packet count (默认: 0 = 无限 unlimited)')
    parser.add_argument('-f', '--filter', default='',
                        help='BPF 过滤表达式，如 "tcp port 80" 或 "host 192.168.1.1"')
    parser.add_argument('-p', '--pcap', metavar='FILE',
                        help='保存到 PCAP 文件 Save packets to PCAP file')
    parser.add_argument('--promisc', action='store_true', default=True,
                        help='开启混杂模式 Enable promiscuous mode (默认开启)')
    parser.add_argument('--no-promisc', action='store_false', dest='promisc',
                        help='关闭混杂模式 Disable promiscuous mode')
    parser.add_argument('-o', '--output', metavar='FILE',
                        help='导出统计到文件 Export statistics to file (配合 --output-format 使用)')
    parser.add_argument('--output-format', choices=['text', 'json'], default='text',
                        help='统计导出格式 Output format (默认: text)')
    parser.add_argument('--no-color', action='store_true',
                        help='禁用彩色输出 Disable colored output')
    args = parser.parse_args()

    # 设置颜色 Color setup
    global _color
    if args.no_color:
        _color = NO_COLOR
    else:
        _color = COLOR

    # 设置 PCAP 写入
    global _pcap_path
    if args.pcap:
        _pcap_path = args.pcap
        # 检查目录是否可写
        pcap_dir = os.path.dirname(_pcap_path) or '.'
        if not os.access(pcap_dir, os.W_OK):
            print(f"{_color['RED']}[!] 无法写入目录: {pcap_dir}{_color['RESET']}", file=sys.stderr)
            sys.exit(1)
        # 如果文件已存在，清空它 (wrpcap append=True 会追加)
        try:
            with open(_pcap_path, 'wb'):
                pass
        except Exception as e:
            print(f"{_color['RED']}[!] 无法创建 PCAP 文件: {e}{_color['RESET']}", file=sys.stderr)
            sys.exit(1)

    color = _color

    print(f"{color['BOLD']}{'='*60}{color['RESET']}")
    print(f"{color['BOLD']}[*] Network Packet Sniffer - 网络数据包嗅探器{color['RESET']}")
    print(f"[*] 网卡接口 Interface: {args.interface or '自动选择 auto'}")
    print(f"[*] 过滤条件 Filter:   {args.filter or '无 none'}")
    print(f"[*] 抓包数量 Count:    {'无限 unlimited' if args.count == 0 else args.count}")
    if args.pcap:
        print(f"[*] PCAP 保存:        {args.pcap}")
    print(f"[*] 开始时间 Start:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{color['BOLD']}{'='*60}{color['RESET']}")
    print()

    try:
        sniff(iface=args.interface,
              filter=args.filter if args.filter else None,
              count=args.count if args.count > 0 else 0,
              prn=analyze_packet,
              store=False,
              promisc=args.promisc)
    except PermissionError:
        print(f"{color['RED']}[!] 权限不足，请以管理员/root 身份运行 Permission denied{color['RESET']}")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n{color['YELLOW']}[*] 抓包已停止 Capture stopped{color['RESET']}")
    finally:
        # 刷写 PCAP 缓冲区
        if _pcap_path:
            with _pcap_lock:
                _flush_pcap()
        # 打印统计
        print_stats(output_path=args.output, output_format=args.output_format)


if __name__ == '__main__':
    main()
