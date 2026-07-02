#!/usr/bin/env python3
"""
Network Security Utilities - 网络安全工具集
包含:
  - ARP 欺骗检测
  - DNS 查询工具
  - Whois 查询
  - HTTP Header 分析
  - SSL/TLS 证书检查
"""

import socket
import ssl
import argparse
import sys
import re
import json
from datetime import datetime
from typing import Dict, Optional


def dns_lookup(domain: str, record_type: str = 'A') -> Dict:
    """DNS 查询（使用系统 DNS）"""
    results = {'domain': domain, 'type': record_type, 'records': []}

    try:
        if record_type == 'A':
            answers = socket.getaddrinfo(domain, None, socket.AF_INET)
            for answer in answers:
                results['records'].append(answer[4][0])

        elif record_type == 'AAAA':
            answers = socket.getaddrinfo(domain, None, socket.AF_INET6)
            for answer in answers:
                results['records'].append(answer[4][0])

        elif record_type == 'MX':
            # 尝试通过 smtplib 获取 MX（简化版）
            try:
                import smtplib
                # 这里使用简化的方法
                results['records'] = [f"MX 记录需要 dig/nslookup 工具获取"]
            except ImportError:
                results['records'] = [f"需要 Python smtplib 模块"]

        elif record_type == 'PTR':
            try:
                hostname = socket.gethostbyaddr(domain)[0]
                results['records'].append(hostname)
            except socket.herror:
                results['records'] = []

    except Exception as e:
        results['error'] = str(e)

    return results


def reverse_dns(ip: str) -> Dict:
    """反向 DNS 查询"""
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip)
        return {'ip': ip, 'hostname': hostname, 'aliases': aliases}
    except socket.herror:
        return {'ip': ip, 'hostname': None, 'aliases': []}


def ssl_cert_info(hostname: str, port: int = 443, timeout: int = 10) -> Dict:
    """获取 SSL/TLS 证书信息"""
    result = {
        'hostname': hostname,
        'port': port,
        'connected': False,
    }

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                result['connected'] = True
                cert = ssock.getpeercert()

                result['subject'] = dict(
                    x[0] for x in cert.get('subject', [])
                )
                result['issuer'] = dict(
                    x[0] for x in cert.get('issuer', [])
                )
                result['version'] = cert.get('version')
                result['serial'] = cert.get('serialNumber')

                not_before = cert.get('notBefore', '')
                not_after = cert.get('notAfter', '')
                result['not_before'] = not_before
                result['not_after'] = not_after

                # 解析 SAN (Subject Alternative Name)
                san_ext = cert.get('subjectAltName', [])
                result['san_domains'] = [s[1] for s in san_ext]

                # 检查过期
                if not_after:
                    try:
                        expire_date = datetime.strptime(
                            not_after, '%b %d %H:%M:%S %Y %Z')
                        days_left = (expire_date - datetime.now()).days
                        result['days_until_expiry'] = days_left
                        result['expired'] = days_left < 0
                    except ValueError:
                        pass

                result['cipher'] = ssock.cipher()

    except ssl.SSLError as e:
        result['error'] = f"SSL Error: {e}"
    except socket.timeout:
        result['error'] = 'Connection timed out'
    except ConnectionRefusedError:
        result['error'] = 'Connection refused'
    except Exception as e:
        result['error'] = str(e)

    return result


def http_header_analysis(url: str, timeout: int = 10) -> Dict:
    """HTTP 响应头安全分析"""
    import urllib.request
    import urllib.error

    result = {'url': url, 'headers': {}, 'security_issues': []}

    # 安全相关的响应头检查
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'description': '强制 HTTPS 连接 (HSTS)',
            'severity': 'high',
        },
        'Content-Security-Policy': {
            'description': '防止 XSS 和数据注入攻击',
            'severity': 'high',
        },
        'X-Content-Type-Options': {
            'description': '防止 MIME 类型嗅探',
            'severity': 'medium',
        },
        'X-Frame-Options': {
            'description': '防止点击劫持',
            'severity': 'medium',
        },
        'X-XSS-Protection': {
            'description': '启用浏览器 XSS 过滤器',
            'severity': 'low',
        },
        'Referrer-Policy': {
            'description': '控制 Referer 信息泄露',
            'severity': 'low',
        },
        'Permissions-Policy': {
            'description': '限制浏览器 API 使用',
            'severity': 'low',
        },
        'Cross-Origin-Resource-Policy': {
            'description': '控制跨域资源访问',
            'severity': 'medium',
        },
    }

    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'
        })
        resp = urllib.request.urlopen(req, timeout=timeout)

        result['status_code'] = resp.status
        result['final_url'] = resp.url

        # 提取所有响应头
        for key, value in resp.headers.items():
            result['headers'][key] = value

        # 检查安全头
        for header, info in SECURITY_HEADERS.items():
            if header not in resp.headers:
                result['security_issues'].append({
                    'type': 'missing_header',
                    'header': header,
                    'description': info['description'],
                    'severity': info['severity'],
                })

        # 检查服务器信息泄露
        server_header = resp.headers.get('Server', '')
        if server_header:
            # 检查是否暴露版本号
            version_match = re.search(r'\d+\.\d+', server_header)
            if version_match:
                result['security_issues'].append({
                    'type': 'info_disclosure',
                    'header': 'Server',
                    'value': server_header,
                    'severity': 'low',
                    'description': 'Server 头暴露了服务器软件和版本信息',
                })

        # 检查 Cookie 安全
        set_cookie_headers = resp.headers.get_all('Set-Cookie') or []
        for cookie in set_cookie_headers:
            if 'secure' not in cookie.lower():
                result['security_issues'].append({
                    'type': 'insecure_cookie',
                    'detail': 'Cookie 缺少 Secure 标记',
                    'severity': 'medium',
                })
            if 'httponly' not in cookie.lower():
                result['security_issues'].append({
                    'type': 'insecure_cookie',
                    'detail': 'Cookie 缺少 HttpOnly 标记',
                    'severity': 'medium',
                })
            if 'samesite' not in cookie.lower():
                result['security_issues'].append({
                    'type': 'insecure_cookie',
                    'detail': 'Cookie 缺少 SameSite 属性',
                    'severity': 'low',
                })

    except urllib.error.HTTPError as e:
        result['error'] = f"HTTP {e.code}: {e.reason}"
    except urllib.error.URLError as e:
        result['error'] = f"URL Error: {e.reason}"
    except Exception as e:
        result['error'] = str(e)

    return result


def detect_arp_spoofing(interface: str = None) -> Dict:
    """
    ARP 欺骗检测 — 检测网络中的 ARP 欺骗攻击
    需要以管理员权限运行 (Linux: sudo)
    依赖: pip install scapy
    """
    result = {
        'arp_cache': [],
        'potential_spoofing': [],
        'notes': '需要 root/管理员权限和 scapy 库',
    }

    try:
        # 系统 ARP 表
        import platform
        system = platform.system()

        if system == 'Windows':
            import subprocess
            output = subprocess.check_output(['arp', '-a']).decode('gbk', errors='ignore')
            # 解析 Windows ARP 表
            for line in output.split('\n'):
                match = re.match(r'\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]+)\s+(\w+)', line.strip())
                if match:
                    ip, mac, mtype = match.groups()
                    entry = {'ip': ip, 'mac': mac, 'type': mtype}
                    result['arp_cache'].append(entry)

                    # 检测: 同一个 IP 出现多个 MAC 地址
                    macs_for_ip = [e['mac'] for e in result['arp_cache'] if e['ip'] == ip]
                    if len(set(macs_for_ip)) > 1:
                        result['potential_spoofing'].append({
                            'ip': ip,
                            'macs': list(set(macs_for_ip)),
                            'risk': 'HIGH - 同一 IP 对应多个 MAC 地址',
                        })

        elif system == 'Linux':
            with open('/proc/net/arp') as f:
                lines = f.readlines()[1:]  # 跳过表头
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 4:
                        ip, mac = parts[0], parts[3]
                        entry = {'ip': ip, 'mac': mac}
                        result['arp_cache'].append(entry)

        # MAC-IP 映射一致性检查
        mac_to_ips = {}
        for entry in result['arp_cache']:
            mac = entry['mac']
            if mac not in mac_to_ips:
                mac_to_ips[mac] = set()
            mac_to_ips[mac].add(entry['ip'])

        for mac, ips in mac_to_ips.items():
            if len(ips) > 1 and mac.lower() != 'ff-ff-ff-ff-ff-ff':
                result['potential_spoofing'].append({
                    'mac': mac,
                    'ips': list(ips),
                    'risk': 'WARN - 同一 MAC 对应多个 IP',
                })

    except Exception as e:
        result['error'] = str(e)

    return result


def main():
    parser = argparse.ArgumentParser(
        description='Network Security Utilities - 网络安全工具集',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python network_utils.py dns -d example.com
  python network_utils.py ssl -h example.com
  python network_utils.py headers -u https://example.com
  python network_utils.py arp-detect
  python network_utils.py reverse -i 8.8.8.8
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令')

    # DNS 查询
    dns_parser = subparsers.add_parser('dns', help='DNS 查询')
    dns_parser.add_argument('-d', '--domain', required=True, help='域名')
    dns_parser.add_argument('-t', '--type', default='A',
                            choices=['A', 'AAAA', 'MX', 'PTR', 'CNAME', 'NS', 'TXT'],
                            help='记录类型')

    # SSL 证书
    ssl_parser = subparsers.add_parser('ssl', help='SSL/TLS 证书检查')
    ssl_parser.add_argument('-h', '--hostname', required=True, help='目标域名')
    ssl_parser.add_argument('-p', '--port', type=int, default=443, help='端口号')

    # HTTP 头分析
    headers_parser = subparsers.add_parser('headers', help='HTTP 安全头分析')
    headers_parser.add_argument('-u', '--url', required=True, help='目标 URL')

    # ARP 欺骗检测
    subparsers.add_parser('arp-detect', help='ARP 欺骗检测')

    # 反向 DNS
    rdns_parser = subparsers.add_parser('reverse', help='反向 DNS 查询')
    rdns_parser.add_argument('-i', '--ip', required=True, help='IP 地址')

    args = parser.parse_args()

    if args.command == 'dns':
        print(f"\n[*] DNS 查询: {args.domain} (类型: {args.type})")
        result = dns_lookup(args.domain, args.type)
        print(json.dumps(result, indent=2, ensure_ascii=False))

    elif args.command == 'ssl':
        print(f"\n[*] 检查 SSL/TLS 证书: {args.hostname}:{args.port}")
        result = ssl_cert_info(args.hostname, args.port)

        print(f"\n{'='*60}")
        print(f"  SSL/TLS 证书分析")
        print(f"{'='*60}")
        print(f"  主题:     {result.get('subject', {}).get('commonName', 'N/A')}")
        print(f"  颁发者:   {result.get('issuer', {}).get('commonName', 'N/A')}")
        print(f"  有效期:   {result.get('not_before', 'N/A')} ~ {result.get('not_after', 'N/A')}")

        days = result.get('days_until_expiry')
        if days is not None:
            status = '🟢' if days > 30 else ('🟡' if days > 7 else '🔴')
            print(f"  剩余天数: {status} {days} 天")

        if result.get('san_domains'):
            print(f"  SAN 域名: {', '.join(result['san_domains'][:5])}")
        if result.get('cipher'):
            print(f"  加密套件: {result['cipher']}")
        if result.get('error'):
            print(f"  ❌ 错误: {result['error']}")
        print(f"{'='*60}\n")

    elif args.command == 'headers':
        print(f"\n[*] HTTP 安全头分析: {args.url}")
        result = http_header_analysis(args.url)

        print(f"\n{'='*60}")
        print(f"  HTTP 安全头分析报告")
        print(f"  URL: {args.url}")
        print(f"  状态码: {result.get('status_code', 'N/A')}")
        print(f"{'='*60}")

        if result.get('error'):
            print(f"  ❌ {result['error']}")
        else:
            issues = result.get('security_issues', [])
            if issues:
                print(f"\n  ⚠️  发现 {len(issues)} 个安全问题:\n")
                for issue in issues:
                    severity_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢'}.get(
                        issue['severity'], '⚪')
                    if issue['type'] == 'missing_header':
                        print(f"  {severity_icon} [{issue['severity'].upper()}] "
                              f"缺少安全头: {issue['header']}")
                        print(f"     {issue['description']}")
                    else:
                        print(f"  {severity_icon} [{issue['severity'].upper()}] "
                              f"{issue.get('detail', issue.get('description', ''))}")
            else:
                print(f"\n  ✅ 未发现明显的响应头安全问题")

            # 显示关键头
            print(f"\n  [关键响应头]:")
            for key in ['Server', 'Strict-Transport-Security', 'Content-Security-Policy',
                         'X-Content-Type-Options', 'X-Frame-Options']:
                val = result['headers'].get(key, '(未设置)')
                print(f"    {key}: {val}")
        print(f"{'='*60}\n")

    elif args.command == 'arp-detect':
        print(f"\n[*] ARP 欺骗检测中...")
        result = detect_arp_spoofing()

        print(f"\n{'='*60}")
        print(f"  ARP 欺骗检测报告")
        print(f"{'='*60}")
        print(f"  ARP 表条目: {len(result['arp_cache'])}")

        if result.get('error'):
            print(f"  ❌ 错误: {result['error']}")
        elif result['potential_spoofing']:
            print(f"\n  ⚠️  疑似 ARP 欺骗:\n")
            for spoof in result['potential_spoofing']:
                print(f"  {spoof['risk']}")
                print(f"    {json.dumps(spoof, indent=4, ensure_ascii=False)}")
        else:
            print(f"\n  ✅ 未检测到 ARP 欺骗迹象")
        print(f"{'='*60}\n")

    elif args.command == 'reverse':
        print(f"\n[*] 反向 DNS: {args.ip}")
        result = reverse_dns(args.ip)
        print(json.dumps(result, indent=2, ensure_ascii=False))

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
