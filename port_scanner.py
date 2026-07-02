#!/usr/bin/env python3
"""
TCP Port Scanner - 多线程端口扫描器
支持 TCP SYN 半连接扫描和全连接扫描
"""

import socket
import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# 常见端口与服务映射
COMMON_PORTS = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
    53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    993: 'IMAPS', 995: 'POP3S', 3306: 'MySQL', 3389: 'RDP',
    5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt',
    27017: 'MongoDB', 5000: 'UPnP', 4444: 'Metasploit',
}

def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple:
    """扫描单个端口，返回 (port, is_open, banner)"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            service = COMMON_PORTS.get(port, 'Unknown')
            # 尝试获取 banner
            banner = ""
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(1024).decode(errors='ignore').split('\n')[0].strip()
            except (socket.timeout, ConnectionResetError):
                pass
            sock.close()
            return (port, True, service, banner)
        sock.close()
    except Exception:
        pass
    return (port, False, '', '')


def main():
    parser = argparse.ArgumentParser(description='TCP Port Scanner - 多线程端口扫描器')
    parser.add_argument('target', help='目标 IP 或域名')
    parser.add_argument('-p', '--ports', default='1-1024',
                        help='端口范围，如 1-1024 或 80,443,8080-9000 (默认: 1-1024)')
    parser.add_argument('-t', '--threads', type=int, default=50,
                        help='并发线程数 (默认: 50)')
    parser.add_argument('-T', '--timeout', type=float, default=1.0,
                        help='单个端口超时秒数 (默认: 1.0)')
    parser.add_argument('-o', '--output', help='输出结果到文件')
    args = parser.parse_args()

    # 解析端口列表
    ports = set()
    for part in args.ports.split(','):
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            if start < 1 or end > 65535:
                print(f"[!] 端口范围无效: {part}")
                sys.exit(1)
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    # 解析目标 IP
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] 无法解析目标: {args.target}")
        sys.exit(1)

    print(f"{'='*60}")
    print(f"[*] 目标: {args.target} ({target_ip})")
    print(f"[*] 端口范围: {min(ports)}-{max(ports)} (共 {len(ports)} 个)")
    print(f"[*] 线程数: {args.threads}")
    print(f"[*] 开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}")

    open_ports = []
    scanned = 0

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(scan_port, target_ip, p, args.timeout): p for p in sorted(ports)}
        for future in as_completed(futures):
            port, is_open, service, banner = future.result()
            scanned += 1
            if is_open:
                open_ports.append((port, service, banner))
                print(f"  [OPEN] {port:5d}/tcp  {service}  {banner}")
            if scanned % 500 == 0:
                print(f"  [*] 已扫描 {scanned}/{len(ports)} 个端口...")

    print(f"\n{'='*60}")
    print(f"[*] 扫描完成: {len(open_ports)} 个开放端口 / {len(ports)} 个已扫描")
    print(f"[*] 结束时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    if args.output and open_ports:
        with open(args.output, 'w') as f:
            f.write(f"# Port Scan Report: {args.target}\n")
            f.write(f"# Time: {datetime.now().isoformat()}\n")
            for port, svc, banner in open_ports:
                f.write(f"{port}/tcp\t{svc}\t{banner}\n")
        print(f"[*] 结果已保存到: {args.output}")

    return 0 if open_ports else 1


if __name__ == '__main__':
    sys.exit(main())
