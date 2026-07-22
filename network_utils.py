#!/usr/bin/env python3
"""
Network Security Utilities - 网络安全工具集
包含:
  - DNS 查询工具 (支持自定义 DNS 服务器)
  - 子域名枚举
  - 反向 DNS 查询
  - CDN/WAF 检测
  - Whois 查询
  - HTTP Header 分析 (安全头检查)
  - SSL/TLS 证书检查
  - ARP 欺骗检测
"""

import socket
import ssl
import argparse
import sys
import re
import json
import struct
import random
import urllib.request
import urllib.error
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple

# ──────────────────────────────────────────────────────────────────────
#  常量定义
# ──────────────────────────────────────────────────────────────────────

SUBDOMAIN_WORDLIST = [
    'www', 'mail', 'ftp', 'dev', 'api', 'admin', 'vpn', 'cdn', 'staging',
    'test', 'portal', 'blog', 'shop', 'remote', 'webmail', 'cpanel', 'dns',
    'ns1', 'ns2', 'autodiscover', 'owa', 'exchange', 'secure', 'status',
    'monitor', 'dashboard', 'git', 'svn', 'jenkins', 'gitlab', 'jira',
    'confluence', 'wiki', 'docs', 'help', 'support', 'kb', 'forum', 'chat',
    'im', 'mobile', 'm', 'app', 'apps', 'static', 'assets', 'media', 'images',
    'img', 'video', 'origin', 'edge', 'proxy', 'gateway', 'router', 'firewall',
    'lb', 'cluster', 'node', 'sql', 'db', 'redis', 'mongo', 'elastic', 'kibana',
    'grafana', 'prometheus', 'alert', 'log', 'sentry', 'trace', 'code', 'build',
    'ci', 'deploy', 'docker', 'k8s', 'kube', 'rancher', 'registry', 'backup',
    'download', 'upload', 'cdn', 'static', 'assets', 'res', 'resource', 'public',
    'private', 'internal', 'external', 'stage', 'beta', 'alpha', 'demo', 'demo1',
    'dev2', 'dev1', 'qa', 'uat', 'prod', 'production', 'release', 'next', 'new',
    'old', 'current', 'previous', 'live', 'online', 'web', 'www2', 'www1',
    'en', 'cn', 'jp', 'de', 'fr', 'es', 'ru', 'br', 'it', 'nl', 'sg', 'hk',
    'au', 'uk', 'us', 'ca', 'mx', 'in', 'kr', 'tw', 'th', 'my', 'ph', 'id',
    'vn', 'pl', 'se', 'no', 'dk', 'fi', 'be', 'at', 'ch', 'ie', 'pt', 'gr',
    'cz', 'sk', 'hu', 'ro', 'bg', 'rs', 'hr', 'si', 'lt', 'lv', 'ee', 'is',
    'lu', 'mt', 'cy', 'tr', 'il', 'ae', 'sa', 'qa', 'kw', 'om', 'bh', 'jo',
    'lb', 'eg', 'ma', 'tn', 'dz', 'ke', 'ng', 'za', 'gh', 'tz', 'ug', 'et',
    'sd', 'cm', 'ci', 'sn', 'ml', 'bf', 'ne', 'mr', 'mg', 'mu', 'sc', 'km',
    'smtp', 'pop3', 'imap', 'smtp2', 'pop', 'smtp1', 'mail2', 'mail1',
    'mx1', 'mx2', 'mx3', 'mx4', 'mail-relay', 'mta', 'mda', 'caldav',
    'carddav', 'webdav', 'dav', 'svn', 'cvs', 'hg', 'bitbucket', 'gitea',
    'gogs', 'sonarqube', 'sonar', 'nexus', 'artifactory', 'harbor',
    'travis', 'circleci', 'teamcity', 'bamboo', 'buddy', 'drone',
    'argocd', 'consul', 'vault', 'nomad', 'terraform', 'packer',
    'ansible', 'puppet', 'chef', 'salt', 'saltstack', 'zabbix',
    'nagios', 'icinga', 'checkmk', 'datadog', 'newrelic', 'appdynamics',
    'dynatrace', 'instana', 'jaeger', 'zipkin', 'skywalking', 'pinpoint',
    'nacos', 'eureka', 'zk', 'zookeeper', 'kafka', 'pulsar', 'rabbitmq',
    'activemq', 'nats', 'nsq', 'bookkeeper', 'minio', 'ceph', 'glusterfs',
    'nfs', 'samba', 'ftp2', 'sftp', 'scp', 'rsync', 'backup2',
    'mirror', 'archive', 'storage', 'files', 'file', 'upload2',
    'download2', 'transfer', 'send', 'receive', 'share', 'cloud',
    'sync', 'sync2', 'agenda', 'calendar', 'cal', 'contacts', 'addressbook',
    'phonebook', 'directory', 'ldap', 'ldaps', 'radius', 'tacacs',
    'kickstart', 'pxe', 'netboot', 'tftp', 'dhcp', 'bootp', 'ntp',
    'chrony', 'time', 'timesync', 'syslog', 'logstash', 'fluentd',
    'fluentbit', 'vector', 'splunk', 'sumologic', 'loggly', 'papertrail',
    'logentries', 'logz', 'logdna', 'logtail', 'betterstack', 'uptime',
]

# 已知 CDN/WAF 服务商检测规则
CDN_SIGNATURES = {
    'Cloudflare': {
        'headers': {'cf-ray': 'cf-ray', 'server': 'cloudflare', 'cf-cache-status': ''},
        'reverse_dns': ['cloudflare.com'],
        'asn_hints': ['13335', '209242', '395747'],
    },
    'CloudFront': {
        'headers': {
            'x-amz-cf-id': '', 'x-amz-cf-pop': '', 'x-cache': '',
            'via': 'cloudfront', 'x-amz-cf': '',
        },
        'reverse_dns': ['cloudfront.net'],
    },
    'Fastly': {
        'headers': {'x-cache': 'Fastly', 'x-served-by': 'cache-', 'x-cache-hits': ''},
        'reverse_dns': ['fastly.net', 'fastlylb.net'],
    },
    'Akamai': {
        'headers': {'x-akamai-transformed': '', 'x-cache': 'akama', 'server': 'Akamai'},
        'reverse_dns': ['akamai.net', 'akamaiedge.net', 'akamaitechnologies.com'],
    },
    'Sucuri': {
        'headers': {'x-sucuri-id': '', 'x-sucuri-cache': '', 'x-sucuri': ''},
        'reverse_dns': ['sucuri.net'],
    },
    'Incapsula/Imperva': {
        'headers': {'x-iinfo': '', 'x-cdn': 'Incapsula', 'x-request-': ''},
        'reverse_dns': ['incapsula.com', 'imperva.com'],
    },
    'StackPath': {
        'headers': {'x-cache': 'stackpath', 'server': 'stackpath'},
        'reverse_dns': ['stackpathdns.com'],
    },
    'KeyCDN': {
        'headers': {'x-cache': 'keycdn', 'x-edge-location': ''},
        'reverse_dns': ['keycdn.com', 'kxcdn.com'],
    },
    'BunnyCDN': {
        'headers': {'x-cache': 'bunnycdn', 'server': 'bunnycdn'},
        'reverse_dns': ['bunnycdn.com', 'b-cdn.net'],
    },
    'Azure CDN': {
        'headers': {'x-cache': 'Azure', 'x-azure-ref': ''},
        'reverse_dns': ['azureedge.net', 'azurefd.net'],
    },
    'G-Core Labs': {
        'headers': {'server': 'gcorelabs', 'x-cache': 'gcore'},
        'reverse_dns': ['gcdn.co', 'gcorelabs.com'],
    },
    'CacheFly': {
        'headers': {'x-cache': 'cachefly', 'server': 'cachefly'},
        'reverse_dns': ['cachefly.net'],
    },
    'Section.io': {
        'headers': {'x-cache': 'section', 'x-section': ''},
        'reverse_dns': ['section.io'],
    },
    'BelugaCDN': {
        'headers': {'server': 'belugacdn', 'x-cache': 'beluga'},
        'reverse_dns': ['belugacdn.com'],
    },
    'Vercel': {
        'headers': {'x-vercel-id': '', 'server': 'vercel'},
        'reverse_dns': ['vercel-dns.com'],
    },
    'Netlify': {
        'headers': {'server': 'Netlify', 'x-nf-request-id': ''},
        'reverse_dns': ['netlify.com', 'netlify.app'],
    },
}

# ──────────────────────────────────────────────────────────────────────
#  底层 DNS 协议工具 (原始 UDP DNS 查询)
# ──────────────────────────────────────────────────────────────────────


def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    """
    构建原始 DNS 查询数据包 (RFC 1035)
    qtype: 1=A, 28=AAAA, 15=MX, 16=TXT
    """
    tid = random.randint(0, 0xFFFF)

    # Header: ID(2) + Flags(2) + QDCOUNT(2) + ANCOUNT(2) + NSCOUNT(2) + ARCOUNT(2)
    header = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)

    # Question: QNAME (encoded labels) + QTYPE(2) + QCLASS(2)
    qname = b''
    for part in domain.split('.'):
        qname += struct.pack('!B', len(part)) + part.encode('ascii', errors='ignore')
    qname += b'\x00'

    question = qname + struct.pack('!HH', qtype, 1)  # QCLASS=1 (IN)

    return header + question


def _parse_dns_response(data: bytes) -> List[str]:
    """
    解析 DNS 响应数据包，提取回答段 (ANSWER SECTION) 的 rdata
    返回字符串列表 (IP 地址、MX 目标、TXT 文本等)
    """
    if len(data) < 12:
        return []

    # 解析 Header
    header = struct.unpack('!HHHHHH', data[:12])
    ancount = header[3]

    if ancount == 0:
        return []

    offset = 12

    # 跳过 QNAME (变长)
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            offset += 2
            break
        offset += 1 + length

    # 跳过 QTYPE + QCLASS (4 bytes)
    offset += 4

    records = []

    for _ in range(ancount):
        if offset + 14 > len(data):
            break

        # NAME (可能是指针)
        name_field = data[offset]
        if name_field & 0xC0 == 0xC0:
            offset += 2
        else:
            while offset < len(data):
                length = data[offset]
                if length == 0:
                    offset += 1
                    break
                if length & 0xC0 == 0xC0:
                    offset += 2
                    break
                offset += 1 + length

        if offset + 10 > len(data):
            break

        rtype, rclass, ttl, rdlength = struct.unpack('!HHIH', data[offset:offset + 10])
        offset += 10

        if offset + rdlength > len(data):
            break

        rdata = data[offset:offset + rdlength]
        offset += rdlength

        # 根据类型解析 rdata
        if rtype == 1:  # A
            if len(rdata) == 4:
                ip = '.'.join(str(b) for b in rdata)
                records.append(ip)
        elif rtype == 28:  # AAAA
            if len(rdata) == 16:
                ipv6 = ':'.join(
                    f'{rdata[i]:02x}{rdata[i + 1]:02x}'
                    for i in range(0, 16, 2)
                )
                records.append(ipv6)
        elif rtype == 15:  # MX
            if len(rdata) >= 3:
                preference = struct.unpack('!H', rdata[:2])[0]
                mx_name = _decode_dns_name(rdata[2:])
                records.append(f'{preference} {mx_name}')
        elif rtype == 16:  # TXT
            txt_parts = []
            pos = 0
            while pos < len(rdata):
                length = rdata[pos]
                pos += 1
                if pos + length <= len(rdata):
                    txt_parts.append(rdata[pos:pos + length].decode('ascii', errors='replace'))
                    pos += length
                else:
                    break
            records.append(''.join(txt_parts))
        elif rtype == 5:  # CNAME
            cname = _decode_dns_name(rdata)
            records.append(cname)
        elif rtype == 2:  # NS
            ns_name = _decode_dns_name(rdata)
            records.append(ns_name)

    return records


def _decode_dns_name(data: bytes) -> str:
    """解码 DNS 名字 (支持指针)"""
    parts = []
    pos = 0
    jumped = False
    jump_pos = 0

    try:
        while pos < len(data):
            length = data[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0 == 0xC0:  # 指针
                if not jumped:
                    jump_pos = pos + 2
                pos = ((length & 0x3F) << 8) | data[pos + 1]
                jumped = True
                continue
            pos += 1
            if pos + length <= len(data):
                parts.append(data[pos:pos + length].decode('ascii', errors='ignore'))
                pos += length
            else:
                break

        if jumped:
            pos = jump_pos
    except (IndexError, UnicodeDecodeError):
        pass

    return '.'.join(parts)


def _raw_dns_query(domain: str, qtype: int, dns_server: str = '8.8.8.8',
                   timeout: int = 5) -> List[str]:
    """
    使用原始 UDP DNS 查询指定记录类型
    qtype: 1=A, 28=AAAA, 15=MX, 16=TXT, 2=NS, 5=CNAME
    """
    query = _build_dns_query(domain, qtype)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        sock.sendto(query, (dns_server, 53))
        response, _ = sock.recvfrom(4096)
        return _parse_dns_response(response)
    except (socket.timeout, OSError):
        return []
    finally:
        sock.close()


def _resolve_dns_type(record_type: str) -> int:
    """将 DNS 记录类型字符串转换为 QTYPE 值"""
    mapping = {
        'A': 1, 'AAAA': 28, 'MX': 15, 'TXT': 16,
        'NS': 2, 'CNAME': 5, 'SOA': 6, 'PTR': 12,
        'SRV': 33, 'CAA': 257,
    }
    return mapping.get(record_type.upper(), 1)


# ──────────────────────────────────────────────────────────────────────
#  DNS 查询
# ──────────────────────────────────────────────────────────────────────

def dns_lookup(domain: str, record_type: str = 'A',
               dns_server: Optional[str] = None) -> Dict:
    """
    DNS 查询 (支持自定义 DNS 服务器)
    DNS query (custom DNS server supported)

    Args:
        domain: 目标域名
        record_type: 记录类型 (A/AAAA/MX/TXT/NS/CNAME)
        dns_server: 自定义 DNS 服务器 IP (可选)

    Returns:
        Dict with 'domain', 'type', 'records' keys
    """
    results = {'domain': domain, 'type': record_type, 'records': []}

    if dns_server:
        qtype = _resolve_dns_type(record_type)
        records = _raw_dns_query(domain, qtype, dns_server)
        results['records'] = records
        results['dns_server'] = dns_server
        return results

    # 使用系统解析器
    try:
        if record_type == 'A':
            answers = socket.getaddrinfo(domain, None, socket.AF_INET)
            for answer in answers:
                ip = answer[4][0]
                if ip not in results['records']:
                    results['records'].append(ip)

        elif record_type == 'AAAA':
            answers = socket.getaddrinfo(domain, None, socket.AF_INET6)
            for answer in answers:
                ip = answer[4][0]
                if ip not in results['records']:
                    results['records'].append(ip)

        elif record_type == 'PTR':
            hostname = socket.gethostbyaddr(domain)[0]
            results['records'].append(hostname)

        elif record_type in ('MX', 'TXT', 'NS', 'CNAME'):
            # 回退到系统 dig/nslookup 调用 (跨平台提示)
            results['records'] = [f'{record_type} 记录需要 dig/nslookup 工具 (或使用 --dns-server)']
            results['note'] = f'请使用 --dns-server 参数指定 DNS 服务器以获取 {record_type} 记录'

    except Exception as e:
        results['error'] = str(e)

    return results


def reverse_dns(ip: str) -> Dict:
    """
    反向 DNS 查询
    Reverse DNS lookup

    Args:
        ip: IP 地址

    Returns:
        Dict with 'ip', 'hostname', 'aliases'
    """
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip)
        return {'ip': ip, 'hostname': hostname, 'aliases': list(aliases)}
    except socket.herror:
        return {'ip': ip, 'hostname': None, 'aliases': []}


# ──────────────────────────────────────────────────────────────────────
#  子域名枚举
# ──────────────────────────────────────────────────────────────────────

def subdomain_enum(domain: str, wordlist_file: Optional[str] = None,
                   dns_server: Optional[str] = None) -> Dict:
    """
    子域名枚举 — 通过 DNS A 记录检测子域名存活
    Subdomain enumeration via DNS A record resolution

    Args:
        domain: 目标域名 (如 'example.com')
        wordlist_file: 自定义子域名词典文件路径 (可选)
        dns_server: 自定义 DNS 服务器 IP (可选)

    Returns:
        Dict: { subdomain: resolved_ip, ... }
    """
    results = {
        'domain': domain,
        'total': 0,
        'resolved': 0,
        'subdomains': {},
        'wordlist_source': 'built-in',
    }

    # 加载单词列表
    wordlist: List[str] = []
    if wordlist_file:
        try:
            with open(wordlist_file, 'r', encoding='utf-8', errors='ignore') as f:
                wordlist = [
                    line.strip() for line in f
                    if line.strip() and not line.startswith('#')
                ]
            results['wordlist_source'] = wordlist_file
        except FileNotFoundError:
            results['error'] = f'单词列表文件未找到: {wordlist_file}'
            return results
    else:
        wordlist = SUBDOMAIN_WORDLIST

    results['total'] = len(wordlist)

    for sub in wordlist:
        fqdn = f'{sub}.{domain}'
        try:
            if dns_server:
                ips = _raw_dns_query(fqdn, 1, dns_server)
            else:
                ips = dns_lookup(fqdn, 'A').get('records', [])

            if ips:
                # 过滤掉 NXDOMAIN 类似的结果
                valid_ips = [ip for ip in ips if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip)]
                if valid_ips:
                    results['subdomains'][fqdn] = valid_ips
                    results['resolved'] += 1
        except Exception:
            continue

    return results


# ──────────────────────────────────────────────────────────────────────
#  CDN/WAF 检测
# ──────────────────────────────────────────────────────────────────────

def detect_cdn(domain: str, dns_server: Optional[str] = None) -> Dict:
    """
    CDN/WAF 检测 — 通过 DNS 解析 + HTTP 响应头分析
    CDN/WAF detection via DNS resolution and HTTP header analysis

    Args:
        domain: 目标域名
        dns_server: 自定义 DNS 服务器 IP (可选)

    Returns:
        Dict with 'is_cdn', 'provider', 'evidence', 'details'
    """
    result = {
        'domain': domain,
        'is_cdn': False,
        'provider': None,
        'evidence': [],
        'details': {},
    }

    provider_scores: Dict[str, List[str]] = {}

    # ── DNS 阶段: 解析 IP → 反向 DNS → ASN 提示 ──
    try:
        if dns_server:
            ips = _raw_dns_query(domain, 1, dns_server)
        else:
            ips = []
            try:
                answers = socket.getaddrinfo(domain, None, socket.AF_INET)
                ips = list(set(a[4][0] for a in answers))
            except Exception:
                pass

        if ips:
            result['details']['resolved_ips'] = ips

            for ip in ips:
                rdns = reverse_dns(ip)
                ptr_name = rdns.get('hostname') or ''

                if ptr_name:
                    result['details'].setdefault('reverse_dns', []).append({
                        'ip': ip,
                        'ptr': ptr_name,
                    })

                    for provider, sig in CDN_SIGNATURES.items():
                        rdns_hints = sig.get('reverse_dns', [])
                        for hint in rdns_hints:
                            if hint in ptr_name:
                                provider_scores.setdefault(provider, []).append(
                                    f'DNS PTR 匹配 {hint} ({ip} → {ptr_name})'
                                )

                    # ASN 提示 (通过 PTR 关键字)
                    asn_hints = [
                        'akamai', 'cloudflare', 'cloudfront', 'fastly',
                        'incapsula', 'imperva', 'sucuri', 'stackpath',
                        'keycdn', 'bunnycdn', 'azure', 'gcore', 'cachefly',
                        'vercel', 'netlify',
                    ]
                    for hint in asn_hints:
                        if hint in ptr_name.lower():
                            for provider, sig in CDN_SIGNATURES.items():
                                if hint in str(sig.get('asn_hints', [])) or \
                                   hint in str(sig.get('reverse_dns', [])):
                                    provider_scores.setdefault(provider, []).append(
                                        f'DNS PTR 关键字匹配: {hint}'
                                    )

    except Exception as e:
        result['details']['dns_error'] = str(e)

    # ── HTTP 阶段: 发送 GET 请求检查响应头 ──
    try:
        req = urllib.request.Request(
            f'http://{domain}',
            headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/2.0)'},
        )
        resp = urllib.request.urlopen(req, timeout=10)

        headers_dict = dict(resp.headers)

        # 尝试 HTTPS
        try:
            req_ssl = urllib.request.Request(
                f'https://{domain}',
                headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/2.0)'},
            )
            resp_ssl = urllib.request.urlopen(req_ssl, timeout=10)
            headers_dict.update(dict(resp_ssl.headers))
        except Exception:
            pass

        result['details']['http_headers'] = headers_dict

        # 检查 CDN 头特征
        for provider, sig in CDN_SIGNATURES.items():
            header_sigs = sig.get('headers', {})
            for hdr_name, hdr_value_hint in header_sigs.items():
                # 模糊匹配: 忽略大小写和连字符/下划线差异
                for actual_header, actual_value in headers_dict.items():
                    actual_lower = actual_header.lower().replace('_', '-')
                    sig_lower = hdr_name.lower().replace('_', '-')

                    if sig_lower in actual_lower or actual_lower in sig_lower:
                        if hdr_value_hint:
                            if hdr_value_hint.lower() in actual_value.lower():
                                provider_scores.setdefault(provider, []).append(
                                    f'HTTP 头 {actual_header}: {actual_value} (匹配: {hdr_value_hint})'
                                )
                        else:
                            provider_scores.setdefault(provider, []).append(
                                f'HTTP 头 {actual_header}: {actual_value}'
                            )
                        break

    except Exception as e:
        result['details']['http_error'] = str(e)

    # ── 综合评分: 选择证据最多的提供商 ──
    if provider_scores:
        # 按证据数量排序
        sorted_providers = sorted(
            provider_scores.items(), key=lambda x: len(x[1]), reverse=True
        )
        best_provider = sorted_providers[0][0]
        best_evidence = sorted_providers[0][1]

        if len(best_evidence) >= 1:
            result['is_cdn'] = True
            result['provider'] = best_provider
            result['evidence'] = best_evidence

    return result


# ──────────────────────────────────────────────────────────────────────
#  Whois 查询
# ──────────────────────────────────────────────────────────────────────

def whois_lookup(domain: str, timeout: int = 15) -> Dict:
    """
    Whois 域名信息查询
    Whois domain information lookup

    流程:
      1. 连接 whois.iana.org:43 获取 TLD whois 服务器
      2. 连接 TLD whois 服务器获取完整记录
      3. 若失败，回退到 rdap.org HTTP API

    Args:
        domain: 目标域名
        timeout: 超时秒数

    Returns:
        Dict with registrar, creation_date, expiry_date, name_servers, raw
    """
    result = {
        'domain': domain,
        'registrar': None,
        'creation_date': None,
        'expiry_date': None,
        'updated_date': None,
        'name_servers': [],
        'raw': '',
        'source': None,
    }

    def _parse_whois_text(text: str, result_dict: Dict) -> None:
        """解析 Whois 文本的关键字段"""
        patterns = {
            'registrar': [
                r'Registrar:\s*(.+)',
                r'registrar:\s*(.+)',
                r'Registration Service Provider:\s*(.+)',
            ],
            'creation_date': [
                r'Creation Date:\s*(.+)',
                r'created:\s*(.+)',
                r'Domain Registration Date:\s*(.+)',
            ],
            'expiry_date': [
                r'Registry Expiry Date:\s*(.+)',
                r'Expiration Date:\s*(.+)',
                r'expire:\s*(.+)',
                r'Expiry Date:\s*(.+)',
            ],
            'updated_date': [
                r'Updated Date:\s*(.+)',
                r'Last Updated:\s*(.+)',
                r'changed:\s*(.+)',
            ],
            'name_servers': [
                r'Name Server:\s*(.+)',
                r'nserver:\s*(.+)',
                r'Nameserver:\s*(.+)',
            ],
        }

        for field, paterns in patterns.items():
            for pat in paterns:
                matches = re.findall(pat, text, re.IGNORECASE | re.MULTILINE)
                if matches:
                    if field == 'name_servers':
                        ns_list = [m.strip().lower() for m in matches]
                        result_dict['name_servers'] = list(set(ns_list))
                    else:
                        result_dict[field] = matches[0].strip()

    def _whois_tcp(server: str, query: str, tm: int) -> Optional[str]:
        """通过 TCP 43 端口执行 Whois 查询"""
        try:
            sock = socket.create_connection((server, 43), timeout=tm)
            sock.sendall(f'{query}\r\n'.encode('ascii', errors='ignore'))
            response = b''
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            sock.close()
            return response.decode('ascii', errors='ignore')
        except (socket.timeout, OSError):
            return None

    # ── Step 1: 从 whois.iana.org 获取 TLD whois 服务器 ──
    tld = domain.split('.')[-1]
    iana_text = _whois_tcp('whois.iana.org', tld, timeout)

    tld_whois_server = None
    if iana_text:
        result['raw'] = iana_text
        result['source'] = 'whois.iana.org'
        match = re.search(r'whois:\s*(\S+)', iana_text, re.IGNORECASE)
        if match:
            tld_whois_server = match.group(1).strip()

    # ── Step 2: 连接 TLD whois 服务器 ──
    if tld_whois_server:
        tld_text = _whois_tcp(tld_whois_server, domain, timeout)
        if tld_text:
            result['raw'] = tld_text
            result['source'] = f'whois.{tld}'
            _parse_whois_text(tld_text, result)
            return result

    # ── Step 3: 回退到 RDAP HTTP API ──
    try:
        rdap_url = f'https://rdap.org/domain/{domain}'
        rdap_req = urllib.request.Request(
            rdap_url,
            headers={'User-Agent': 'SecurityScanner/2.0', 'Accept': 'application/json'},
        )
        with urllib.request.urlopen(rdap_req, timeout=timeout) as rdap_resp:
            rdap_data = json.loads(rdap_resp.read().decode('utf-8'))
            result['source'] = 'rdap.org'
            result['raw'] = json.dumps(rdap_data, indent=2, ensure_ascii=False)

            # 解析 RDAP 格式
            events = rdap_data.get('events', [])
            for event in events:
                action = event.get('eventAction', '')
                date = event.get('eventDate', '')
                if action == 'registration':
                    result['creation_date'] = date
                elif action == 'expiration':
                    result['expiry_date'] = date
                elif action == 'last changed':
                    result['updated_date'] = date

            entities = rdap_data.get('entities', [])
            for entity in entities:
                if entity.get('roles', []) and 'registrar' in entity.get('roles', []):
                    vcard = entity.get('vcardArray', [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if len(item) >= 3 and item[0] == 'fn':
                                result['registrar'] = item[3]

            ns_objects = rdap_data.get('nameservers', [])
            for ns in ns_objects:
                ldh_name = ns.get('ldhName', '')
                if ldh_name:
                    result['name_servers'].append(ldh_name.lower())

    except Exception:
        result['error'] = '所有 whois 查询方式均失败'

    return result


# ──────────────────────────────────────────────────────────────────────
#  SSL/TLS 证书信息
# ──────────────────────────────────────────────────────────────────────

def ssl_cert_info(hostname: str, port: int = 443, timeout: int = 10) -> Dict:
    """
    获取 SSL/TLS 证书信息
    Retrieve SSL/TLS certificate details

    Args:
        hostname: 目标主机名
        port: 端口号
        timeout: 超时秒数

    Returns:
        Dict with certificate details
    """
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
        result['error'] = f'SSL Error: {e}'
    except socket.timeout:
        result['error'] = 'Connection timed out'
    except ConnectionRefusedError:
        result['error'] = 'Connection refused'
    except Exception as e:
        result['error'] = str(e)

    return result


# ──────────────────────────────────────────────────────────────────────
#  HTTP 安全头分析
# ──────────────────────────────────────────────────────────────────────

def http_header_analysis(url: str, timeout: int = 10) -> Dict:
    """
    HTTP 响应头安全分析
    HTTP security header analysis

    Args:
        url: 目标 URL
        timeout: 超时秒数

    Returns:
        Dict with headers, status_code, security_issues
    """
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
            'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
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
        set_cookie_headers = resp.headers.get_all('Set-Cookie') if hasattr(resp.headers, 'get_all') else []
        if not set_cookie_headers:
            set_cookie_val = resp.headers.get('Set-Cookie', '')
            set_cookie_headers = [set_cookie_val] if set_cookie_val else []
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
        result['error'] = f'HTTP {e.code}: {e.reason}'
    except urllib.error.URLError as e:
        result['error'] = f'URL Error: {e.reason}'
    except Exception as e:
        result['error'] = str(e)

    return result


# ──────────────────────────────────────────────────────────────────────
#  ARP 欺骗检测
# ──────────────────────────────────────────────────────────────────────

def detect_arp_spoofing(interface: Optional[str] = None) -> Dict:
    """
    ARP 欺骗检测 — 检测网络中的 ARP 欺骗攻击
    ARP spoofing detection

    需要以管理员权限运行 (Linux: sudo / Windows: 管理员)
    Requires root/administrator privileges

    Args:
        interface: 网络接口名 (可选)

    Returns:
        Dict with arp_cache and potential_spoofing
    """
    result = {
        'arp_cache': [],
        'potential_spoofing': [],
        'notes': '需要 root/管理员权限和 scapy 库',
    }

    try:
        import platform
        system = platform.system()

        if system == 'Windows':
            import subprocess
            output = subprocess.check_output(['arp', '-a']).decode('gbk', errors='ignore')
            for line in output.split('\n'):
                match = re.match(
                    r'\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]+)\s+(\w+)',
                    line.strip(),
                )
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
            try:
                with open('/proc/net/arp') as f:
                    lines = f.readlines()[1:]  # 跳过表头
                    for line in lines:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip, mac = parts[0], parts[3]
                            entry = {'ip': ip, 'mac': mac}
                            result['arp_cache'].append(entry)
            except FileNotFoundError:
                result['error'] = '/proc/net/arp 不可用 (需要 root 权限?)'

        # MAC-IP 映射一致性检查
        mac_to_ips = {}
        for entry in result['arp_cache']:
            mac = entry['mac']
            if mac not in mac_to_ips:
                mac_to_ips[mac] = set()
            mac_to_ips[mac].add(entry['ip'])

        for mac, ips in mac_to_ips.items():
            if len(ips) > 1 and mac.lower() not in ('ff-ff-ff-ff-ff-ff', '00-00-00-00-00-00'):
                result['potential_spoofing'].append({
                    'mac': mac,
                    'ips': list(ips),
                    'risk': 'WARN - 同一 MAC 对应多个 IP',
                })

    except Exception as e:
        result['error'] = str(e)

    return result


# ──────────────────────────────────────────────────────────────────────
#  输出格式化辅助函数
# ──────────────────────────────────────────────────────────────────────

def _format_output(data: Any, fmt: str = 'text') -> str:
    """根据格式类型输出"""
    if fmt == 'json':
        return json.dumps(data, indent=2, ensure_ascii=False)
    return str(data)


def _print_result(data: Dict, fmt: str = 'text') -> None:
    """统一打印结果"""
    print(_format_output(data, fmt))


# ──────────────────────────────────────────────────────────────────────
#  CLI 入口
# ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='Network Security Utilities - 网络安全工具集',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例 / Examples:
  python network_utils.py dns -d example.com
  python network_utils.py dns -d example.com --dns-server 1.1.1.1 -t MX
  python network_utils.py subdomain -d example.com
  python network_utils.py subdomain -d example.com -w wordlist.txt --dns-server 8.8.8.8
  python network_utils.py cdn -d example.com
  python network_utils.py whois -d example.com
  python network_utils.py ssl -n example.com
  python network_utils.py headers -u https://example.com
  python network_utils.py arp-detect
  python network_utils.py reverse -i 8.8.8.8
  python network_utils.py dns -d example.com --json
  python network_utils.py subdomain -d example.com --format json
        """,
    )

    # 全局参数
    parser.add_argument('--json', dest='format', action='store_const',
                        const='json', default='text', help='JSON 格式输出 (简写)')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                        help='输出格式 (text/json)')
    parser.add_argument('--dns-server', dest='dns_server', default=None,
                        help='自定义 DNS 服务器 IP')

    subparsers = parser.add_subparsers(dest='command', help='子命令 / Sub-commands')

    # ── DNS 查询 ──
    dns_parser = subparsers.add_parser('dns', help='DNS 查询 / DNS lookup')
    dns_parser.add_argument('-d', '--domain', required=True, help='域名 / Domain')
    dns_parser.add_argument('-t', '--type', default='A',
                            choices=['A', 'AAAA', 'MX', 'PTR', 'CNAME', 'NS', 'TXT'],
                            help='记录类型 / Record type')

    # ── 子域名枚举 ──
    sub_parser = subparsers.add_parser('subdomain', help='子域名枚举 / Subdomain enumeration')
    sub_parser.add_argument('-d', '--domain', required=True, help='目标域名 / Target domain')
    sub_parser.add_argument('-w', '--wordlist', dest='wordlist_file', default=None,
                            help='自定义子域名词典文件路径')
    sub_parser.add_argument('--dns-server', dest='sub_dns_server', default=None,
                            help='自定义 DNS 服务器 (覆盖全局)')

    # ── CDN 检测 ──
    cdn_parser = subparsers.add_parser('cdn', help='CDN/WAF 检测 / CDN/WAF detection')
    cdn_parser.add_argument('-d', '--domain', required=True, help='目标域名 / Target domain')
    cdn_parser.add_argument('--dns-server', dest='cdn_dns_server', default=None,
                            help='自定义 DNS 服务器 (覆盖全局)')

    # ── Whois 查询 ──
    whois_parser = subparsers.add_parser('whois', help='Whois 查询 / Whois lookup')
    whois_parser.add_argument('-d', '--domain', required=True, help='目标域名 / Target domain')

    # ── SSL 证书 ──
    ssl_parser = subparsers.add_parser('ssl', help='SSL/TLS 证书检查 / SSL/TLS cert check')
    ssl_parser.add_argument('-n', '--hostname', required=True, help='目标域名 / Hostname')
    ssl_parser.add_argument('-p', '--port', type=int, default=443, help='端口号 / Port')

    # ── HTTP 头分析 ──
    headers_parser = subparsers.add_parser('headers', help='HTTP 安全头分析 / HTTP header analysis')
    headers_parser.add_argument('-u', '--url', required=True, help='目标 URL')

    # ── ARP 欺骗检测 ──
    subparsers.add_parser('arp-detect', help='ARP 欺骗检测 / ARP spoofing detection')

    # ── 反向 DNS ──
    rdns_parser = subparsers.add_parser('reverse', help='反向 DNS 查询 / Reverse DNS lookup')
    rdns_parser.add_argument('-i', '--ip', required=True, help='IP 地址')

    args = parser.parse_args()

    # 确定输出格式 (--json 简写优先)
    output_format = 'json' if hasattr(args, 'format') and args.format == 'json' else 'text'

    if args.command == 'dns':
        dns_srv = getattr(args, 'dns_server', None) or getattr(args, 'dns_server_global', None)
        result = dns_lookup(args.domain, args.type, dns_srv)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            print(f"\n[*] DNS 查询: {args.domain} (类型: {args.type})" +
                  (f" [DNS 服务器: {dns_srv}]" if dns_srv else ''))
            print(json.dumps(result, indent=2, ensure_ascii=False))

    elif args.command == 'subdomain':
        dns_srv = args.sub_dns_server or getattr(args, 'dns_server', None)
        print(f"\n[*] 子域名枚举: {args.domain}" +
              (f" [DNS 服务器: {dns_srv}]" if dns_srv else ''))
        print(f"[*] 单词列表: {args.wordlist_file or '内置 ({} 个)'.format(len(SUBDOMAIN_WORDLIST))}")
        result = subdomain_enum(args.domain, args.wordlist_file, dns_srv)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            if 'error' in result:
                print(f"  ❌ 错误: {result['error']}")
            else:
                print(f"\n{'='*60}")
                print(f"  子域名枚举结果")
                print(f"{'='*60}")
                print(f"  扫描域:        {result['domain']}")
                print(f"  单词列表源:    {result['wordlist_source']}")
                print(f"  总计:          {result['total']}")
                print(f"  解析成功:      {result['resolved']}")
                if result['subdomains']:
                    print(f"\n  发现的子域名:")
                    for fqdn, ips in sorted(result['subdomains'].items()):
                        print(f"    ✅ {fqdn} → {', '.join(ips[:3])}")
                else:
                    print(f"\n  未发现任何解析成功的子域名")
                print(f"{'='*60}\n")

    elif args.command == 'cdn':
        dns_srv = args.cdn_dns_server or getattr(args, 'dns_server', None)
        print(f"\n[*] CDN/WAF 检测: {args.domain}" +
              (f" [DNS 服务器: {dns_srv}]" if dns_srv else ''))
        result = detect_cdn(args.domain, dns_srv)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            print(f"\n{'='*60}")
            print(f"  CDN/WAF 检测报告")
            print(f"{'='*60}")
            if result['is_cdn']:
                print(f"  ✅ 检测到 CDN/WAF: {result['provider']}")
                print(f"\n  证据:")
                for ev in result['evidence']:
                    print(f"    • {ev}")
            else:
                print(f"  ⚠️  未检测到已知 CDN/WAF 服务")
            print(f"{'='*60}\n")

    elif args.command == 'whois':
        print(f"\n[*] Whois 查询: {args.domain}")
        result = whois_lookup(args.domain)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            print(f"\n{'='*60}")
            print(f"  Whois 查询结果")
            print(f"{'='*60}")
            print(f"  域名:          {result['domain']}")
            print(f"  数据来源:      {result.get('source', 'N/A')}")
            print(f"  注册商:        {result.get('registrar', 'N/A')}")
            print(f"  创建日期:      {result.get('creation_date', 'N/A')}")
            print(f"  过期日期:      {result.get('expiry_date', 'N/A')}")
            print(f"  更新日期:      {result.get('updated_date', 'N/A')}")
            ns = result.get('name_servers', [])
            if ns:
                print(f"  域名服务器:    {', '.join(ns)}")
            if result.get('error'):
                print(f"  ❌ 错误: {result['error']}")
            print(f"{'='*60}\n")

    elif args.command == 'ssl':
        result = ssl_cert_info(args.hostname, args.port)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            print(f"\n[*] 检查 SSL/TLS 证书: {args.hostname}:{args.port}")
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
        result = http_header_analysis(args.url)

        if output_format == 'json':
            _print_result(result, 'json')
        else:
            print(f"\n[*] HTTP 安全头分析: {args.url}")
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

                print(f"\n  [关键响应头]:")
                for key in ['Server', 'Strict-Transport-Security', 'Content-Security-Policy',
                            'X-Content-Type-Options', 'X-Frame-Options']:
                    val = result['headers'].get(key, '(未设置)')
                    print(f"    {key}: {val}")
            print(f"{'='*60}\n")

    elif args.command == 'arp-detect':
        print(f"\n[*] ARP 欺骗检测中...")
        result = detect_arp_spoofing()

        if output_format == 'json':
            _print_result(result, 'json')
        else:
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
        result = reverse_dns(args.ip)
        _print_result(result, output_format)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
