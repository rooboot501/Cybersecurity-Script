#!/usr/bin/env python3
"""
TCP/UDP Port Scanner - 多线程端口扫描器
Multithreaded port scanner with service version detection, UDP scanning,
vulnerability association, OS fingerprinting, structured output, and progress.

Features:
  - TCP full-connect scanning (default)
  - UDP scanning (--udp)
  - Service version detection via protocol-specific probes
  - OS fingerprinting via SYN-ACK TTL analysis (--os-fingerprint)
  - Vulnerability risk warnings per open port
  - Top-ports quick-scan mode (--top-ports N)
  - Progress percentage + ETA display
  --exclude-ports flag
  - Structured JSON / text output with -o/--output

Python 3.10+, pure stdlib (socket, threading, concurrent.futures, json).
No external dependencies (scapy / nmap / npcap).
"""

import socket
import argparse
import sys
import json
import time
import struct
import os
import platform
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any, Set
from dataclasses import dataclass, asdict, field
from collections import OrderedDict

# ============================================================
#  常量定义  Constants
# ============================================================

# 常见端口与服务映射  /  Common port -> service name
COMMON_PORTS: Dict[int, str] = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
    53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'RPC',
    137: 'NetBIOS-NS', 138: 'NetBIOS-DGM', 139: 'NetBIOS-SSN',
    143: 'IMAP', 161: 'SNMP', 162: 'SNMP-Trap', 389: 'LDAP',
    443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 500: 'ISAKMP',
    512: 'rexec', 513: 'rlogin', 514: 'syslog',
    587: 'SMTP-Sub', 593: 'HTTP-RPC', 636: 'LDAPS',
    993: 'IMAPS', 995: 'POP3S', 1025: 'NFS-or-IIS', 1080: 'SOCKS',
    1194: 'OpenVPN', 1352: 'Lotus-Notes', 1433: 'MSSQL',
    1434: 'MSSQL-Mon', 1521: 'Oracle-DB', 1723: 'PPTP',
    2049: 'NFS', 2082: 'cPanel', 2083: 'cPanel-SSL',
    2181: 'ZooKeeper', 2222: 'DirectAdmin', 2375: 'Docker',
    2376: 'Docker-SSL', 3128: 'Squid', 3306: 'MySQL',
    3389: 'RDP', 3690: 'SVN', 4333: 'mSQL', 4444: 'Metasploit',
    4560: 'default', 4848: 'GlassFish', 5000: 'UPnP',
    5001: 'Commplex', 5432: 'PostgreSQL', 5555: 'Freeciv',
    5631: 'pcAnywhere', 5666: 'Nagios', 5800: 'VNC-HTTP',
    5900: 'VNC', 5901: 'VNC-1', 5985: 'WinRM-HTTP',
    5986: 'WinRM-HTTPS', 6000: 'X11', 6001: 'X11-1',
    6379: 'Redis', 6667: 'IRC', 7001: 'WebLogic',
    7070: 'RTSP', 7777: 'Ultima-Online', 8000: 'HTTP-Alt',
    8009: 'AJP', 8080: 'HTTP-Proxy', 8081: 'HTTP-Alt',
    8443: 'HTTPS-Alt', 8888: 'HTTP-Alt', 9000: 'SonarQube',
    9001: 'Tor', 9042: 'Cassandra', 9050: 'Tor-SOCKS',
    9090: 'WebAdmin', 9092: 'Kafka', 9200: 'Elasticsearch',
    9300: 'Elasticsearch-Transport', 9418: 'Git',
    9999: 'Abyss', 10000: 'Webmin', 10050: 'Zabbix-Agent',
    10051: 'Zabbix-Server', 10250: 'Kubelet', 11211: 'Memcached',
    27017: 'MongoDB', 27018: 'MongoDB-Shard', 27019: 'MongoDB-Config',
    50070: 'HDFS', 50075: 'HDFS-Data', 61616: 'ActiveMQ',
}

# 服务版本探测载荷  /  Protocol-specific probe payloads per port
# Empty bytes = just read the server banner (no probe sent).
SERVICE_PROBES: Dict[int, bytes] = {
    21: b'',                              # FTP: 服务端先发横幅
    22: b'',                              # SSH: 服务端先发横幅
    23: b'',                              # Telnet: 服务端先发横幅
    25: b'EHLO scanner.local\r\n',        # SMTP: EHLO
    53: b'',                              # DNS: 需要构造 DNS 查询包，暂不实现
    80: b'GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: PortScanner/1.0\r\n\r\n',
    110: b'',                             # POP3: 服务端先发 +OK 横幅
    111: b'',                             # RPC: 直接读取
    135: b'',                             # RPC: 直接读取
    139: b'',                             # NetBIOS
    143: b'',                             # IMAP: 服务端先发 * OK 横幅
    389: b'',                             # LDAP
    443: b'GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: PortScanner/1.0\r\n\r\n',
    445: b'',                             # SMB: 直接读取
    465: b'',                             # SMTPS
    587: b'EHLO scanner.local\r\n',       # SMTP Submission
    636: b'',                             # LDAPS
    993: b'',                             # IMAPS
    995: b'',                             # POP3S
    1080: b'',                            # SOCKS
    1194: b'',                            # OpenVPN
    1433: b'',                            # MSSQL: 直接读取横幅
    1521: b'',                            # Oracle: 直接读取
    1723: b'',                            # PPTP
    2049: b'',                            # NFS
    2082: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    2083: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    2181: b'',                            # ZooKeeper
    2375: b'',                            # Docker
    2376: b'',                            # Docker SSL
    3128: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    3306: b'',                            # MySQL: 服务端先发握手包
    3389: b'',                            # RDP: 直接读取
    3690: b'',                            # SVN
    4444: b'',                            # Metasploit
    5000: b'',                            # UPnP
    5432: b'',                            # PostgreSQL: 服务端先发
    5555: b'',                            # Freeciv
    5631: b'',                            # pcAnywhere
    5666: b'',                            # Nagios
    5800: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    5900: b'',                            # VNC
    5901: b'',                            # VNC
    5985: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    5986: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    6000: b'',                            # X11
    6379: b'PING\r\n',                    # Redis
    6667: b'NICK scanner\r\nUSER scanner 0 * :Scanner\r\n',
    7001: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    7070: b'',                            # RTSP
    8000: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    8009: b'',                            # AJP
    8080: b'GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: PortScanner/1.0\r\n\r\n',
    8081: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    8443: b'GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: PortScanner/1.0\r\n\r\n',
    8888: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    9000: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    9042: b'',                            # Cassandra
    9090: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    9092: b'',                            # Kafka
    9200: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    9418: b'',                            # Git
    9999: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    10000: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    10050: b'',                           # Zabbix Agent
    11211: b'',                           # Memcached: 直接读取
    27017: b'',                           # MongoDB: 直接读取
    50070: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    50075: b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n',
    61616: b'',                           # ActiveMQ
}

# 漏洞风险关联  /  Vulnerability & risk notes per port
VULN_PORTS: Dict[int, str] = {
    21:    '风险: FTP 匿名登录风险，可被暴力破解，建议禁用匿名登录并改用 SFTP',
    22:    '风险: SSH 弱口令/暴力破解风险，建议使用密钥认证并禁用密码登录',
    23:    '风险: Telnet 明文传输，凭据与数据可被嗅探，强烈建议替换为 SSH',
    25:    '风险: SMTP 开放中继风险，可能被用于发送垃圾邮件，建议限制中继',
    53:    '风险: DNS 开放解析可被用于 DNS 放大攻击，建议限制递归查询',
    110:   '风险: POP3 明文传输凭据，建议使用 POP3S/IMAPS',
    111:   '风险: RPC portmapper 信息泄露，可被用于远程枚举',
    135:   '风险: RPC 服务，远程过程调用漏洞 (MS03-026)',
    137:   '风险: NetBIOS 名称服务，可被用于信息收集',
    139:   '风险: NetBIOS 会话服务，信息泄露与 SMB 攻击风险',
    143:   '风险: IMAP 明文传输，建议使用 IMAPS',
    161:   '风险: SNMP 默认 community 字符串风险，可导致设备信息泄露',
    162:   '风险: SNMP Trap 信息泄露',
    389:   '风险: LDAP 未授权访问风险，可能泄露目录信息',
    443:   '信息: HTTPS 服务，检查证书与 TLS 配置',
    445:   '高危: SMB 服务，EternalBlue (MS17-010) 可致远程代码执行',
    465:   '信息: SMTPS 加密邮件传输',
    500:   '风险: ISAKMP VPN 服务，可能被用于 IKE 扫描',
    512:   '风险: rexec 远程执行服务，明文传输',
    513:   '风险: rlogin 远程登录，无加密',
    514:   '风险: syslog 可能泄露系统日志信息',
    587:   '信息: SMTP Submission 端口',
    593:   '风险: HTTP RPC Endpoint Mapper',
    636:   '信息: LDAPS 加密目录服务',
    993:   '信息: IMAPS 加密邮件访问',
    995:   '信息: POP3S 加密邮件接收',
    1025:  '风险: NFS 或 IIS 服务，需进一步确认',
    1080:  '风险: SOCKS 代理，可能被用于非法代理转发',
    1194:  '信息: OpenVPN 服务',
    1352:  '风险: Lotus Notes 数据库服务',
    1433:  '风险: MSSQL 弱口令风险，默认帐户 sa 暴力破解',
    1434:  '风险: MSSQL 监视器，信息泄露',
    1521:  '风险: Oracle TNS 监听器投毒 (CVE-2012-1675)',
    1723:  '风险: PPTP VPN, MS-CHAP v2 可被破解',
    2049:  '风险: NFS 未授权访问，可能挂载敏感目录',
    2082:  '风险: cPanel 默认凭据风险',
    2083:  '信息: cPanel SSL 管理面板',
    2181:  '风险: ZooKeeper 未授权访问，可读取配置和节点数据',
    2222:  '信息: DirectAdmin 管理面板',
    2375:  '高危: Docker Remote API 未授权访问，可远程执行容器命令',
    2376:  '信息: Docker Remote API (TLS)',
    3128:  '风险: Squid 开放代理转发风险',
    3306:  '风险: MySQL 未授权访问/弱口令风险，建议限制 IP',
    3389:  '高危: RDP 弱口令 & BlueKeep (CVE-2019-0708) 远程代码执行',
    3690:  '信息: SVN 版本控制服务',
    4444:  '风险: Metasploit 默认监听端口，可能为后门',
    4848:  '风险: GlassFish 管理控制台默认凭据风险',
    5000:  '风险: UPnP SSDP 放大攻击风险',
    5432:  '风险: PostgreSQL 弱口令风险，默认配置可能允许任意连接',
    5555:  '风险: Freeciv 或 Android ADB 反向连接',
    5631:  '风险: pcAnywhere 远程控制，弱口令风险',
    5666:  '风险: Nagios 默认凭据风险',
    5800:  '信息: VNC HTTP 控制台',
    5900:  '风险: VNC 未授权访问/弱口令风险',
    5901:  '风险: VNC 弱口令风险',
    5985:  '风险: WinRM HTTP 明文传输，凭据可被嗅探',
    5986:  '信息: WinRM HTTPS 远程管理',
    6000:  '风险: X11 未授权访问，可截取屏幕和键盘记录',
    6379:  '高危: Redis 未授权访问风险，可能导致数据泄露或远程代码执行',
    6667:  '信息: IRC 聊天服务',
    7001:  '风险: WebLogic 反序列化漏洞高风险 (CVE-2017-10271 等)',
    7070:  '风险: RTSP 服务，可能被用于放大攻击',
    8000:  '信息: HTTP 备用端口',
    8009:  '风险: AJP 协议，Ghostcat 漏洞 (CVE-2020-1938)',
    8080:  '风险: HTTP 代理/管理后台，可能存在默认凭证或未授权访问',
    8081:  '信息: HTTP 备用端口',
    8443:  '信息: HTTPS 备用端口 / 管理面板',
    8888:  '信息: HTTP 备用端口',
    9000:  '风险: SonarQube 默认凭风险 admin/admin',
    9001:  '信息: Tor 控制端口',
    9042:  '风险: Cassandra 未授权访问',
    9050:  '信息: Tor SOCKS 代理',
    9090:  '风险: Web 管理面板默认凭据风险',
    9092:  '风险: Kafka 未授权访问风险',
    9200:  '高危: Elasticsearch 未授权访问，可导致全部数据泄露',
    9300:  '风险: Elasticsearch 传输端口',
    9418:  '信息: Git 协议',
    9999:  '信息: Abyss Web 服务或控制台',
    10000: '风险: Webmin 默认凭据风险',
    10050: '风险: Zabbix Agent 未授权访问',
    10051: '风险: Zabbix Server 默认凭据',
    10250: '高危: Kubernetes Kubelet API 未授权访问',
    11211: '高危: Memcached UDP 放大攻击 (反射放大 10000x+)',
    27017: '高危: MongoDB 未授权访问风险，可导致全部数据泄露 (MongoDB Ransom)',
    27018: '风险: MongoDB Shard 未授权访问',
    27019: '风险: MongoDB Config Server 未授权访问',
    50070: '风险: HDFS NameNode Web UI 信息泄露',
    50075: '风险: HDFS DataNode Web UI 信息泄露',
    61616: '风险: ActiveMQ 默认凭据风险',
}

# TOP 100 常见 TCP 端口（按频率降序）  /  Top 100 TCP ports by frequency
TOP_PORTS: List[int] = [
    80, 443, 22, 21, 3389, 3306, 8080, 8443, 25, 53,
    110, 143, 993, 995, 1433, 1521, 5432, 5900, 6379, 27017,
    445, 135, 139, 389, 636, 23, 53, 161, 162, 500,
    587, 993, 995, 1080, 1194, 1723, 2049, 2082, 2083, 2181,
    2222, 2375, 2376, 3128, 3389, 3690, 4444, 4560, 4848, 5000,
    5001, 5555, 5631, 5666, 5800, 5901, 5985, 5986, 6000, 6001,
    6667, 7001, 7070, 7777, 8000, 8009, 8081, 8443, 8888, 9000,
    9001, 9042, 9050, 9090, 9092, 9200, 9300, 9418, 9999, 10000,
    10050, 10051, 10250, 11211, 27018, 27019, 50070, 50075, 61616,
    135, 137, 138, 139, 445, 993, 995, 587, 465, 514,
]

# OS 指纹识别：TTL -> OS 推测  /  TTL-based OS fingerprinting
TTL_OS_MAP: Dict[int, str] = {
    64: 'Linux / macOS / BSD',
    128: 'Windows (经典)',
    255: 'Solaris / AIX / Cisco IOS',
    60: 'Linux (某些较新内核)',
    32: 'Windows 95/98/ME',
    # 中间值
    65: 'Linux (变体)',
    127: 'Windows (变体)',
    254: 'Solaris (变体)',
}

# DNS 默认查询：用于 DNS 端口探测  /  Minimal DNS query for port 53 probe
DNS_QUERY_BYTES: bytes = (
    b'\x00\x01'  # Transaction ID
    b'\x01\x00'  # Flags: standard query, recursion desired
    b'\x00\x01'  # Questions: 1
    b'\x00\x00'  # Answer RRs: 0
    b'\x00\x00'  # Authority RRs: 0
    b'\x00\x00'  # Additional RRs: 0
    b'\x07' b'example' b'\x03' b'com' b'\x00'  # www.example.com
    b'\x00\x01'  # Type A
    b'\x00\x01'  # Class IN
)


# ============================================================
#  数据结构  Data Structures
# ============================================================

@dataclass
class ScanResult:
    """单个端口的扫描结果  /  Single port scan result."""
    port: int
    state: str                        # 'open' | 'closed' | 'filtered'
    protocol: str                     # 'tcp' | 'udp'
    service: str = ''
    version: str = ''                 # 提取的版本信息  /  extracted version string
    banner: str = ''                  # 原始横幅  /  raw banner text
    risk: str = ''                    # 风险提示  /  vulnerability / risk note
    ttl: Optional[int] = None         # 探测到的 TTL  /  observed TTL
    os_guess: str = ''                # OS 推测  /  OS guess from TTL


# ============================================================
#  核心扫描函数  Core Scanning Functions
# ============================================================

def parse_ports(port_str: str, top_ports_n: Optional[int] = None,
                exclude_ports: Optional[Set[int]] = None) -> List[int]:
    """解析端口范围字符串，返回排序去重后的端口列表。

    Args:
        port_str:   端口描述，如 '1-1024' 或 '80,443,8080-9000'
        top_ports_n: 若指定，返回 TOP_PORTS 前 N 个端口
        exclude_ports: 排除的端口集合

    Returns:
        排序后的端口列表
    """
    ports: Set[int] = set()

    if top_ports_n is not None:
        ports = set(TOP_PORTS[:top_ports_n])
    else:
        for part in port_str.split(','):
            part = part.strip()
            if '-' in part:
                try:
                    start_s, end_s = part.split('-', 1)
                    start, end = int(start_s.strip()), int(end_s.strip())
                    if start < 1 or end > 65535 or start > end:
                        print(f"[!] 端口范围无效: {part}", file=sys.stderr)
                        continue
                    ports.update(range(start, end + 1))
                except ValueError:
                    print(f"[!] 端口格式错误: {part}", file=sys.stderr)
                    continue
            else:
                try:
                    ports.add(int(part))
                except ValueError:
                    print(f"[!] 端口格式错误: {part}", file=sys.stderr)
                    continue

    if exclude_ports:
        ports -= exclude_ports

    return sorted(ports)


def get_service_name(port: int) -> str:
    """获取端口对应的服务名称。"""
    return COMMON_PORTS.get(port, 'Unknown')


def get_vuln_risk(port: int) -> str:
    """获取端口对应的漏洞风险描述。"""
    return VULN_PORTS.get(port, '')


def get_service_version(host: str, port: int, timeout: float = 2.0) -> Tuple[str, str, Optional[int]]:
    """向开放端口发送协议专用探测并读取 Banner，提取版本信息。

    Args:
        host:    目标 IP
        port:    目标端口
        timeout: 超时秒数

    Returns:
        (version, banner, ttl) 元组
        - version:  提取的版本字符串，如 "OpenSSH_8.9p1"、"nginx/1.24.0"
        - banner:   原始 banner 文本
        - ttl:      从响应中获取的 TTL（仅 RAW socket 方式）
    """
    version = ''
    banner = ''
    ttl = None
    is_ssl = port in (443, 465, 636, 993, 995, 2083, 2376, 5986, 8443)

    try:
        # 先尝试 RAW socket 获取 SYN-ACK TTL 进行 OS 指纹识别
        ttl = _capture_ttl(host, port, timeout)

        if port == 53:
            # DNS: 使用 UDP 发送 DNS 查询并读取响应
            banner, version = _probe_dns_udp(host, timeout)
            return version, banner, ttl

        if is_ssl:
            # SSL/TLS 端口：尝试建立 TLS 连接读取证书信息
            # 纯 stdlib 无法直接处理 TLS，退化为 TCP banner 读取
            banner = _tcp_banner_grab(host, port, timeout, probe=True)
        else:
            # 普通 TCP banner 抓取
            banner = _tcp_banner_grab(host, port, timeout)

        # 从 banner 中解析版本信息
        version = _extract_version(banner, port)

    except socket.timeout:
        pass
    except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
        pass
    except OSError as e:
        # RAW socket 权限错误静默处理
        if hasattr(e, 'winerror') and e.winerror == 10013:  # WSAEACCES
            pass
        elif not isinstance(e, PermissionError):
            pass
    except Exception:
        pass

    return version, banner, ttl


def _tcp_banner_grab(host: str, port: int, timeout: float,
                     probe: bool = False) -> str:
    """TCP 连接后发送探测并读取 banner。

    Args:
        host:    目标 IP
        port:    目标端口
        timeout: 超时秒数
        probe:   是否发送 HTTP 探测（用于 SSL 端口回退）

    Returns:
        banner 字符串
    """
    banner = ''
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))

        # 读取初始横幅（服务端主动发送的）
        initial_banner = b''
        try:
            initial_banner = sock.recv(2048)
        except socket.timeout:
            pass

        # 发送协议专用探测载荷
        probe_data = SERVICE_PROBES.get(port)
        if probe_data and probe_data != b'':
            try:
                sock.send(probe_data)
            except OSError:
                pass

        # 读取探测后的响应
        probe_banner = b''
        try:
            probe_banner = sock.recv(4096)
        except socket.timeout:
            pass

        banner = (initial_banner + probe_banner).decode(errors='replace')

        # 在 HTTP 端口上尝试获取 Server header
        if port in (80, 8080, 8000, 8008, 8888, 9000, 9090) and \
           ('HTTP/' not in banner.upper()):
            try:
                sock.send(b'HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n')
                more = sock.recv(2048).decode(errors='replace')
                banner += more
            except (socket.timeout, OSError):
                pass

    except socket.timeout:
        pass
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return banner.strip()


def _probe_dns_udp(host: str, timeout: float) -> Tuple[str, str]:
    """通过 UDP 探测 DNS 服务版本。"""
    banner = ''
    version = ''
    try:
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        usock.settimeout(timeout)
        usock.sendto(DNS_QUERY_BYTES, (host, 53))
        data, addr = usock.recvfrom(1024)
        if data:
            banner = f'DNS response ({len(data)} bytes)'
            version = 'DNS Server'
        usock.close()
    except (socket.timeout, OSError):
        pass
    return banner, version


def _extract_version(banner: str, port: int) -> str:
    """从 banner 中提取版本字符串。

    使用端口特定的正则表达式规则。
    """
    if not banner:
        return ''

    banner_lower = banner.lower()

    # SSH
    if port == 22 and 'ssh' in banner_lower:
        # SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
        for line in banner.split('\n'):
            line = line.strip()
            if line.startswith('SSH-'):
                return line

    # FTP
    if port == 21:
        # 220 ProFTPD 1.3.5 Server ready
        for line in banner.split('\n'):
            line = line.strip()
            if '220-' in line or line.startswith('220 '):
                return line

    # SMTP / EHLO response
    if port in (25, 587):
        for line in banner.split('\n'):
            line = line.strip()
            if 'ESMTP' in line.upper():
                return line

    # HTTP Server header
    if port in (80, 443, 8080, 8443, 8000, 9090, 9200):
        for line in banner.split('\n'):
            l = line.strip()
            if l.lower().startswith('server:'):
                return l.split(':', 1)[1].strip()
            if l.lower().startswith('www-authenticate:'):
                return l

    # MySQL (握手横幅)
    if port == 3306:
        if '\x00' in banner[:20]:
            return 'MySQL Protocol (version in handshake)'
        for line in banner.split('\n'):
            if 'mysql' in line.lower():
                return line.strip()

    # Redis: +PONG / -NOAUTH
    if port == 6379:
        if '+PONG' in banner:
            return 'Redis (PONG)'
        if '-NOAUTH' in banner:
            return 'Redis (requires AUTH)'
        if '+OK' in banner:
            return 'Redis (authenticated)'

    # PostgreSQL
    if port == 5432:
        if 'postgresql' in banner_lower:
            return banner[:80]

    # Elasticsearch
    if port == 9200 and '{' in banner:
        banner_clean = banner.strip()
        if banner_clean.startswith('{'):
            return banner_clean[:120]

    # VNC
    if port in (5900, 5901) and 'RFB' in banner:
        return banner.strip()[:80]

    return banner[:80] if banner else ''


def _capture_ttl(host: str, port: int, timeout: float) -> Optional[int]:
    """通过 RAW socket 捕获 TCP SYN-ACK 的 IP 头 TTL。

    需要管理员/root 权限；无权限时返回 None。
    仅对 --os-fingerprint 启用时调用。

    Returns:
        TTL 值，或 None（失败/无权限）
    """
    try:
        # RAW socket: IPPROTO_TCP 用于捕获 TCP 段
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        raw_sock.settimeout(timeout)

        # 发起一个短暂的 TCP 连接以产生 SYN-ACK
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
            c.settimeout(timeout)
            try:
                c.connect_ex((host, port))
            except OSError:
                pass

        start = time.time()
        while time.time() - start < timeout:
            try:
                packet = raw_sock.recvfrom(65535)[0]
                # 解析 IP 头（前 20 字节标准 IP 头）
                # 版本和 IHL 在第一个字节
                ip_header_len = (packet[0] & 0x0F) * 4
                if ip_header_len < 20:
                    continue
                # TTL 在偏移 8 处
                ttl = packet[8]
                raw_sock.close()
                return ttl
            except socket.timeout:
                break

        raw_sock.close()
    except PermissionError:
        # 没有管理员权限
        pass
    except OSError as e:
        # Windows: WSAEACCES (10013), WSAEAFNOSUPPORT
        if hasattr(e, 'winerror') and e.winerror in (10013, 10022):
            pass
        else:
            pass
    except Exception:
        pass

    return None


def guess_os_from_ttl(ttl: int) -> str:
    """根据 TTL 值推测操作系统。"""
    return TTL_OS_MAP.get(ttl, f'Unknown (TTL={ttl})')


# ============================================================
#  TCP 端口扫描  TCP Port Scanning
# ============================================================

def scan_tcp_port(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """扫描单个 TCP 端口，返回 ScanResult。

    Args:
        host:    目标 IP
        port:    目标端口
        timeout: 超时秒数

    Returns:
        ScanResult 对象
    """
    result = ScanResult(port=port, state='closed', protocol='tcp',
                        service=get_service_name(port),
                        risk=get_vuln_risk(port))
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        res = sock.connect_ex((host, port))
        if res == 0:
            result.state = 'open'
            # 不在此处关闭 sock，banner 抓取需要连接
        else:
            sock.close()
    except socket.timeout:
        result.state = 'filtered'
        return result
    except (ConnectionRefusedError, ConnectionResetError):
        return result
    except OSError:
        return result

    return result


def scan_tcp_port_with_banner(host: str, port: int, timeout: float = 1.0,
                              version_detect: bool = False,
                              os_fingerprint: bool = False) -> ScanResult:
    """扫描单个 TCP 端口并获取 banner/版本/OS 信息。

    Args:
        host:          目标 IP
        port:          目标端口
        timeout:       超时秒数
        version_detect: 是否进行版本探测
        os_fingerprint: 是否进行 OS 指纹识别

    Returns:
        ScanResult 对象
    """
    result = scan_tcp_port(host, port, timeout)

    if result.state == 'open' and (version_detect or os_fingerprint):
        version, banner, ttl = get_service_version(host, port, timeout)
        result.version = version
        result.banner = banner
        if ttl is not None:
            result.ttl = ttl
            result.os_guess = guess_os_from_ttl(ttl)
        elif os_fingerprint and not result.os_guess:
            result.os_guess = '无法获取 TTL (需管理员权限)'

    return result


# ============================================================
#  UDP 端口扫描  UDP Port Scanning
# ============================================================

def scan_udp_port(host: str, port: int, timeout: float = 2.0) -> ScanResult:
    """扫描单个 UDP 端口。

    UDP 扫描原理：
    1. 发送一个空 UDP 数据报到目标端口
    2. 若收到 ICMP Port Unreachable → 端口关闭
    3. 若收到响应数据 → 端口开放
    4. 若超时无响应 → 端口可能开放/被过滤（不确定状态）

    Args:
        host:    目标 IP
        port:    目标端口
        timeout: 超时秒数（UDP 需要更长超时）

    Returns:
        ScanResult 对象
    """
    result = ScanResult(port=port, state='filtered', protocol='udp',
                        service=get_service_name(port),
                        risk=get_vuln_risk(port))
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)

        # 发送空数据报
        payload = b''
        # 对一些 UDP 端口发送专用探测
        if port == 53:
            payload = DNS_QUERY_BYTES
        elif port == 161:
            # SNMP GET request (public community)
            payload = bytes.fromhex(
                '302002010004067075626c6963a00c02010002010030003000'
            )
        elif port in (137, 138):
            payload = b'\x00' * 50  # NetBIOS name query
        elif port == 500:
            payload = b'\x00' * 20  # ISAKMP
        elif port in (1900, 5000):
            payload = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'
        elif port == 5351:
            payload = b'\x00' * 8  # NAT-PMP
        elif port == 5353:
            payload = b'\x00' * 12  # mDNS
        elif port == 11211:
            payload = b'stats\r\n'  # Memcached stats

        sock.sendto(payload, (host, port))

        try:
            data, addr = sock.recvfrom(2048)
            if data:
                result.state = 'open'
                result.banner = data[:200].decode(errors='replace').strip()
        except socket.timeout:
            # 无响应 = 可能开放或被过滤
            result.state = 'filtered'
            result.banner = ''

        sock.close()

    except (ConnectionResetError, ConnectionRefusedError):
        # Windows: WSAECONNRESET = ICMP Port Unreachable
        result.state = 'closed'
    except OSError as e:
        # Windows 上 WSAEHOSTUNREACH / WSAENETUNREACH 也可能表示关闭
        if hasattr(e, 'winerror'):
            if e.winerror in (10051, 10054, 10060, 10061, 10065):
                result.state = 'closed'
            else:
                result.state = 'error'
        else:
            result.state = 'error'
    except Exception:
        result.state = 'error'

    return result


# ============================================================
#  进度显示  Progress Display
# ============================================================

class ProgressTracker:
    """扫描进度跟踪器，支持百分比和 ETA 显示。"""

    def __init__(self, total: int, desc: str = ''):
        self.total = total
        self.completed = 0
        self.start_time = time.time()
        self.desc = desc
        self._lock = threading.Lock()
        self._last_print_len = 0

    def update(self, n: int = 1) -> None:
        """更新已完成的扫描数。"""
        with self._lock:
            self.completed += n
            self._display()

    def _display(self) -> None:
        """在终端显示进度条。"""
        if self.total == 0:
            return
        pct = self.completed / self.total * 100
        elapsed = time.time() - self.start_time

        if self.completed > 0:
            rate = self.completed / elapsed
            remaining = (self.total - self.completed) / rate if rate > 0 else 0
            eta_str = str(timedelta(seconds=int(remaining)))
        else:
            eta_str = '--:--:--'

        bar_len = 30
        filled = int(bar_len * self.completed / self.total)
        bar = '█' * filled + '░' * (bar_len - filled)

        line = (f"\r{self.desc}[{bar}] {pct:5.1f}%  "
                f"{self.completed}/{self.total}  "
                f"ETA {eta_str}")

        # 清除上一行
        if self._last_print_len:
            line = '\r' + ' ' * self._last_print_len + '\r' + line
        print(line, end='', file=sys.stderr)
        self._last_print_len = len(line)

    def finish(self) -> None:
        """完成扫描，清除进度行。"""
        if self._last_print_len:
            print('\r' + ' ' * self._last_print_len + '\r', end='', file=sys.stderr)


# ============================================================
#  主扫描流程  Main Scan Orchestration
# ============================================================

def run_scan(
    host: str,
    ports: List[int],
    protocol: str = 'tcp',
    threads: int = 50,
    timeout: float = 1.0,
    version_detect: bool = False,
    os_fingerprint: bool = False,
    progress: bool = True,
) -> List[ScanResult]:
    """执行端口扫描主流程。

    Args:
        host:           目标 IP
        ports:          待扫描端口列表
        protocol:       'tcp' 或 'udp'
        threads:        并发线程数
        timeout:        单端口超时秒数
        version_detect: 是否版本探测
        os_fingerprint: 是否 OS 指纹识别
        progress:       是否显示进度

    Returns:
        ScanResult 列表（仅开放端口+有状态端口）
    """
    results: List[ScanResult] = []
    total = len(ports)

    tracker = ProgressTracker(total, desc='  [*] 扫描中 ') if progress else None

    if protocol == 'tcp':
        scan_fn = lambda p: scan_tcp_port_with_banner(
            host, p, timeout, version_detect, os_fingerprint
        )
    else:
        scan_fn = lambda p: scan_udp_port(host, p, timeout)

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_fn, p): p for p in ports}
        for future in as_completed(futures):
            try:
                result = future.result()
                if result.state in ('open', 'filtered'):
                    results.append(result)
            except Exception as e:
                pass
            if tracker:
                tracker.update()

    if tracker:
        tracker.finish()

    return results


# ============================================================
#  输出格式化  Output Formatting
# ============================================================

def format_text(results: List[ScanResult], target: str, target_ip: str,
                start_time: datetime, end_time: datetime,
                total_ports: int) -> str:
    """格式化为文本输出。"""
    lines = []
    lines.append('=' * 70)
    lines.append(f'[*] 目标 Target: {target} ({target_ip})')
    lines.append(f'[*] 扫描端口数: {total_ports}')
    lines.append(f'[*] 开始时间: {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    lines.append(f'[*] 结束时间: {end_time.strftime("%Y-%m-%d %H:%M:%S")}')
    lines.append(f'[*] 耗时: {(end_time - start_time).total_seconds():.1f}s')
    lines.append('=' * 70)

    open_ports = [r for r in results if r.state == 'open']
    filtered_ports = [r for r in results if r.state == 'filtered']

    if open_ports:
        lines.append(f'\n{"开放端口 Open Ports":^70}')
        lines.append('-' * 70)
        lines.append(f'{"PORT":<8} {"STATE":<10} {"SERVICE":<18} {"VERSION":<30}')
        lines.append('-' * 70)
        for r in sorted(open_ports, key=lambda x: x.port):
            port_str = f'{r.port}/{r.protocol}'
            lines.append(f'{port_str:<8} {r.state:<10} {r.service:<18} {r.version:<30}')
            if r.banner:
                lines.append(f'  {"Banner:":<8} {r.banner[:120]}')
            if r.risk:
                lines.append(f'  {"⚠ " + r.risk}')
            if r.os_guess:
                lines.append(f'  {"OS:":<8} {r.os_guess}')
            lines.append('')

    if filtered_ports:
        count = len(filtered_ports)
        lines.append(f'[*] 过滤/不确定的端口: {count} 个')

    lines.append('')
    lines.append(f'[*] 结果统计: {len(open_ports)} open / {len(filtered_ports)} filtered / {total_ports} total')
    lines.append('=' * 70)

    return '\n'.join(lines)


def format_json(results: List[ScanResult], target: str, target_ip: str,
                start_time: datetime, end_time: datetime,
                total_ports: int) -> str:
    """格式化为 JSON 输出。"""
    data = {
        'target': target,
        'target_ip': target_ip,
        'scan_start': start_time.isoformat(),
        'scan_end': end_time.isoformat(),
        'duration_seconds': (end_time - start_time).total_seconds(),
        'total_ports_scanned': total_ports,
        'results': [asdict(r) for r in sorted(results, key=lambda x: x.port)],
        'summary': {
            'open': sum(1 for r in results if r.state == 'open'),
            'filtered': sum(1 for r in results if r.state == 'filtered'),
            'closed': sum(1 for r in results if r.state == 'closed'),
        },
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


# ============================================================
#  命令参数  CLI Argument Parser
# ============================================================

def build_parser() -> argparse.ArgumentParser:
    """构建命令行参数解析器。"""
    parser = argparse.ArgumentParser(
        description='TCP/UDP Port Scanner - 多线程端口扫描器\n'
                    '支持 TCP 全连接扫描、UDP 扫描、服务版本探测、OS 指纹识别、漏洞关联',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''示例 / Examples:
  python port_scanner.py 192.168.1.1
  python port_scanner.py 192.168.1.1 -p 22,80,443
  python port_scanner.py 192.168.1.1 -p 1-1000 -t 100
  python port_scanner.py 192.168.1.1 --top-ports 50
  python port_scanner.py 192.168.1.1 --udp -p 53,161,500
  python port_scanner.py 192.168.1.1 --version-detect --os-fingerprint
  python port_scanner.py 192.168.1.1 --format json -o scan.json
  python port_scanner.py 192.168.1.1 --exclude-ports 22,80
        '''
    )
    parser.add_argument('target', help='目标 IP 或域名 / Target IP or domain')
    parser.add_argument('-p', '--ports', default='1-1024',
                        help='扫描端口范围，如 1-1024 或 80,443,8080-9000 (默认: 1-1024)')
    parser.add_argument('-t', '--threads', type=int, default=50,
                        help='并发线程数 (默认: 50)')
    parser.add_argument('-T', '--timeout', type=float, default=1.0,
                        help='单端口超时秒数 (默认: 1.0; UDP 建议 2.0+)')
    parser.add_argument('-o', '--output', help='输出到文件 / Output file path')
    parser.add_argument('--udp', action='store_true', default=False,
                        help='UDP 扫描模式 (默认: TCP)')
    parser.add_argument('--version-detect', action='store_true', default=False,
                        help='启用服务版本探测 / Enable service version detection')
    parser.add_argument('--os-fingerprint', action='store_true', default=False,
                        help='启用 OS 指纹识别 (需管理员权限) / OS fingerprinting')
    parser.add_argument('--top-ports', type=int, default=None,
                        help='扫描 TOP N 个最常用端口 (覆盖 -p 设置) / Scan top N ports')
    parser.add_argument('--exclude-ports', type=str, default='',
                        help='排除的端口列表 (逗号分隔) / Exclude ports (comma-separated)')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                        dest='fmt', help='输出格式 (默认: text)')
    parser.add_argument('--no-progress', action='store_true', default=False,
                        help='不显示进度条 / Disable progress display')
    return parser


# ============================================================
#  入口函数  Entry Point
# ============================================================

def main() -> int:
    """主入口函数。"""
    parser = build_parser()
    args = parser.parse_args()

    # --- 解析目标 IP ---
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] 无法解析目标: {args.target}", file=sys.stderr)
        return 1

    # --- 解析排除端口 ---
    exclude_set: Set[int] = set()
    if args.exclude_ports:
        for part in args.exclude_ports.split(','):
            part = part.strip()
            if part:
                try:
                    exclude_set.add(int(part))
                except ValueError:
                    print(f"[!] 排除端口格式错误: {part}", file=sys.stderr)

    # --- 解析端口列表 ---
    if args.top_ports is not None:
        if args.top_ports < 1 or args.top_ports > len(TOP_PORTS):
            print(f"[!] --top-ports 应在 1-{len(TOP_PORTS)} 之间", file=sys.stderr)
            return 1
        ports = parse_ports('', top_ports_n=args.top_ports, exclude_ports=exclude_set)
        port_desc = f"Top {args.top_ports}"
    else:
        ports = parse_ports(args.ports, exclude_ports=exclude_set)
        port_desc = f"{min(ports)}-{max(ports)}" if ports else ''

    if not ports:
        print("[!] 无有效端口需扫描", file=sys.stderr)
        return 1

    protocol = 'udp' if args.udp else 'tcp'
    show_progress = not args.no_progress

    # --- 打印扫描概览 ---
    print(f"{'='*70}")
    print(f"[*] 目标 Target:     {args.target} ({target_ip})")
    print(f"[*] 扫描端口:       {port_desc} (共 {len(ports)} 个)")
    print(f"[*] 协议 Protocol:  {protocol.upper()}")
    print(f"[*] 线程数 Threads:  {args.threads}")
    print(f"[*] 超时 Timeout:   {args.timeout}s")
    if args.version_detect:
        print(f"[*] 服务版本探测:   启用")
    if args.os_fingerprint:
        print(f"[*] OS 指纹识别:    启用 (需要管理员权限)")
    if exclude_set:
        print(f"[*] 排除端口:       {sorted(exclude_set)}")
    print(f"[*] 开始时间:      {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*70}")

    # --- 执行扫描 ---
    start_time = datetime.now()
    results = run_scan(
        host=target_ip,
        ports=ports,
        protocol=protocol,
        threads=args.threads,
        timeout=args.timeout,
        version_detect=args.version_detect,
        os_fingerprint=args.os_fingerprint,
        progress=show_progress,
    )
    end_time = datetime.now()

    # --- 过滤仅开放端口用于输出 ---
    open_results = [r for r in results if r.state == 'open']
    filtered_results = [r for r in results if r.state == 'filtered']

    # --- 格式化输出 ---
    if args.fmt == 'json':
        output = format_json(
            results, args.target, target_ip,
            start_time, end_time, len(ports)
        )
    else:
        output = format_text(
            open_results + [r for r in results if r.state == 'filtered'],
            args.target, target_ip,
            start_time, end_time, len(ports)
        )

    # --- 输出 ---
    print(output)

    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output)
            print(f"[*] 结果已保存到: {args.output}")
        except OSError as e:
            print(f"[!] 无法写入输出文件 {args.output}: {e}", file=sys.stderr)

    return 0 if open_results else 1


if __name__ == '__main__':
    sys.exit(main())
