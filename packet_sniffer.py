#!/usr/bin/env python3
"""
Network Packet Sniffer - 网络数据包嗅探器
捕获并分析经过网卡的网络数据包（需管理员/root 权限）
依赖: pip install scapy
"""

import argparse
import sys
import time
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] scapy 未安装，请运行: pip install scapy")

# 协议号映射
PROTO_MAP = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}

# 统计信息
stats = {
    'packet_count': 0,
    'total_bytes': 0,
    'protocols': defaultdict(int),
    'src_ips': defaultdict(int),
    'dst_ports': defaultdict(int),
    'connections': defaultdict(int),
}

def analyze_packet(packet) -> None:
    """分析单个数据包"""
    stats['packet_count'] += 1
    stats['total_bytes'] += len(packet)

    timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-4]
    info_parts = []

    if IP in packet:
        ip_layer = packet[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        proto = PROTO_MAP.get(ip_layer.proto, f"P{ip_layer.proto}")
        info_parts.append(f"{src_ip:15s} -> {dst_ip:15s}")

        stats['src_ips'][src_ip] += 1
        stats['protocols'][proto] += 1
        stats['connections'][(src_ip, dst_ip)] += 1

        if TCP in packet:
            tcp = packet[TCP]
            sport, dport = tcp.sport, tcp.dport
            flags = []
            if tcp.flags.S: flags.append('SYN')
            if tcp.flags.A: flags.append('ACK')
            if tcp.flags.F: flags.append('FIN')
            if tcp.flags.R: flags.append('RST')
            if tcp.flags.P: flags.append('PSH')
            flag_str = '/'.join(flags) if flags else '-'
            info_parts.append(f"TCP {sport:5d} -> {dport:5d} [{flag_str}]")
            stats['dst_ports'][dport] += 1

        elif UDP in packet:
            udp = packet[UDP]
            info_parts.append(f"UDP {udp.sport:5d} -> {udp.dport:5d}")
            stats['dst_ports'][udp.dport] += 1

        elif ICMP in packet:
            icmp = packet[ICMP]
            info_parts.append(f"ICMP type={icmp.type} code={icmp.code}")

        # 显示负载预览
        if Raw in packet:
            payload = packet[Raw].load
            if len(payload) > 0:
                preview = bytes(payload[:50]).decode(errors='ignore').replace('\n', ' ').replace('\r', '')
                info_parts.append(f'"{preview}"')

    elif ARP in packet:
        arp = packet[ARP]
        info_parts.append(f"ARP  {arp.psrc} -> {arp.pdst}  op={arp.op}")

    else:
        info_parts.append(f"{packet.summary()[:80]}")

    print(f"[{timestamp}] {' | '.join(info_parts)}")


def print_stats():
    """打印统计摘要"""
    print(f"\n{'='*60}")
    print(f"[统计摘要]")
    print(f"  总数据包: {stats['packet_count']}")
    print(f"  总流量:   {stats['total_bytes']:,} bytes")
    print(f"\n  协议分布:")
    for proto, cnt in sorted(stats['protocols'].items(), key=lambda x: -x[1])[:5]:
        print(f"    {proto:8s}: {cnt:6d}")

    print(f"\n  活跃源 IP (Top 5):")
    for ip, cnt in sorted(stats['src_ips'].items(), key=lambda x: -x[1])[:5]:
        print(f"    {ip:15s}: {cnt:6d}")

    print(f"\n  目标端口 (Top 5):")
    for port, cnt in sorted(stats['dst_ports'].items(), key=lambda x: -x[1])[:5]:
        print(f"    {port:5d}/tcp : {cnt:6d}")


def main():
    if not SCAPY_AVAILABLE:
        sys.exit(1)

    parser = argparse.ArgumentParser(description='Network Packet Sniffer - 网络数据包嗅探器')
    parser.add_argument('-i', '--interface', default=None,
                        help='指定网卡接口 (默认: 自动选择)')
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='抓包数量 (默认: 0 = 无限)')
    parser.add_argument('-f', '--filter', default='',
                        help='BPF 过滤表达式，如 "tcp port 80" 或 "host 192.168.1.1"')
    parser.add_argument('-p', '--pcap', help='保存到 PCAP 文件')
    parser.add_argument('--promisc', action='store_true', default=True,
                        help='开启混杂模式 (默认开启)')
    args = parser.parse_args()

    print(f"{'='*60}")
    print(f"[*] 网卡接口: {args.interface or '自动选择'}")
    print(f"[*] 过滤条件: {args.filter or '无'}")
    print(f"[*] 抓包数量: {'无限' if args.count == 0 else args.count}")
    print(f"[*] 开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}")
    print()

    try:
        sniff(iface=args.interface,
              filter=args.filter,
              count=args.count,
              prn=analyze_packet,
              store=False,
              promisc=args.promisc)
    except PermissionError:
        print("[!] 权限不足，请以管理员/root 身份运行")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[*] 抓包已停止")
    finally:
        print_stats()

if __name__ == '__main__':
    main()
