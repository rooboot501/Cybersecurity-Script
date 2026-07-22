#!/usr/bin/env python3
"""
Log Analysis & Threat Detection - 日志分析与威胁检测工具
支持:
  - Web 服务器日志分析 (Apache/Nginx)
  - SSH 暴力破解检测
  - SQL 注入 / XSS 攻击模式匹配
  - 攻击者 IP 统计与 GeoIP 查询
  - 实时尾随监控 (tail -f 模式)
  - IP 黑名单 CIDR 匹配
  - 时间窗口聚合告警 (暴力破解 / 扫描 / 突发 / 非工作时间)
  - 彩色终端输出与结构化 JSON / CSV 导出
"""

import re
import argparse
import sys
import json
import gzip
import os
import time
import csv
import io
import ipaddress
from collections import defaultdict, Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple, Optional, Set, Any

# ========== GeoIP 可选支持 ==========
GEOIP2_AVAILABLE = False
try:
    import geoip2.database
    GEOIP2_AVAILABLE = True
except ImportError:
    pass

# ========== ANSI 颜色常量 ==========
ANSI_RESET = "\033[0m"
ANSI_RED = "\033[91m"
ANSI_YELLOW = "\033[93m"
ANSI_GREEN = "\033[92m"
ANSI_CYAN = "\033[96m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"


def colorize(text: str, severity: str) -> str:
    """根据严重等级返回带 ANSI 颜色的文本"""
    sev_lower = severity.lower()
    if sev_lower in ('critical', 'high'):
        return f"{ANSI_RED}{text}{ANSI_RESET}"
    elif sev_lower == 'medium':
        return f"{ANSI_YELLOW}{text}{ANSI_RESET}"
    elif sev_lower in ('low', 'info'):
        return f"{ANSI_GREEN}{text}{ANSI_RESET}"
    return text


def severity_level(sev: str) -> int:
    """严重等级数值化，用于排序"""
    mapping = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1}
    return mapping.get(sev.lower(), 0)


# ========== 攻击模式库 ==========
ATTACK_PATTERNS = {
    'SQL Injection': [
        r"(\%27|\')\s*(\%6F|o|\%4F)(\%72|r|\%52)",
        r"select\s+.*\s+from\s+",
        r"union\s+(all\s+)?select\s+",
        r"or\s+['\"]?\d?['\"]?\s*=\s*['\"]?\d?",
        r"(?:exec|sp_executesql)\s+",
        r"waitfor\s+delay\s+",
        r"(?:into\s+)?(?:out|dump)file\s+",
        r"/\*!.*?\*/",       # MySQL 内联注释
        r"group\s+by\s+.+\s+having\s+.*\d",
        r"benchmark\(\d+,\s*\w+\(\)\)",
    ],
    'XSS (Cross-Site Scripting)': [
        r"<script[^>]*>",
        r"<img[^>]+onerror\s*=",
        r"<svg[^>]*onload\s*=",
        r"javascript\s*:",
        r"on(?:load|click|mouseover|focus|blur)\s*=",
        r"document\.(?:cookie|write|location)",
        r"alert\s*\(\s*[0-9X]",
        r"String\.fromCharCode",
        r"<iframe\s+",
        r"eval\s*\([^)]*un?escape\s*\(",
    ],
    'Path Traversal': [
        r"\.\./\.\./",
        r"\.\.\\\.\.\\",
        r"(?:(?:%2e){2}|\.\.)%2f",
        r"(?:(?:%2e){2}|\.\.)%5c",
        r"etc/(?:passwd|shadow|hosts|group)",
        r"(?:win\.ini|boot\.ini)",
        r"/proc/self/environ",
        r"c:\\windows\\system32\\",
    ],
    'Command Injection': [
        r"[;&|`]\s*(?:cat|ls|id|whoami|uname|pwd|dir|type|wget|curl|nc|bash|sh)\b",
        r"\$\([^)]+(?:cat|ls|id|whoami)[^)]*\)",
        r"\$\{IFS\}",
        r"(?:cmd|ping|nslookup)\s+/[cCnN]",
    ],
    'File Inclusion (LFI/RFI)': [
        r"(?:include|require)(?:_once)?\s*[\(;]",
        r"(?:php|data|expect|input)://",
        r"=https?://.*\.txt\??",
        r"=\s*https?://[^&\s]+",
    ],
    'SSH Brute Force': [
        r"Failed password for (?:\w+) from (\d+\.\d+\.\d+\.\d+)",
        r"Failed password for (?:invalid user )?(\w+) from (\d+\.\d+\.\d+\.\d+)",
        r"authentication failure.*rhost=(\d+\.\d+\.\d+\.\d+)",
        r"Did not receive identification string from (\d+\.\d+\.\d+\.\d+)",
        r"Connection closed by (\d+\.\d+\.\d+\.\d+)",
        r"BREAK-IN attempt",
    ],
    'Web Shell Access': [
        r"(?:c99|r57|wso|b374k)\.php",
        r"passthru\s*\(.*\$_(?:GET|POST|REQUEST)",
        r"shell_exec\s*\(.*\$_(?:GET|POST|REQUEST)",
        r"system\s*\(.*\$_(?:GET|POST|REQUEST)",
        r"preg_replace\s*\(\s*['\"]/.*/e['\"]",
    ],
}

# ========== Apache/Nginx 日志正则 ==========
COMBINED_LOG = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
    r'(?P<identd>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+'
    r'(?P<path>\S+)\s+'
    r'(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d+)\s+'
    r'(?P<size>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+'
    r'"(?P<user_agent>[^"]*)"'
)

COMMON_LOG = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
    r'(?P<identd>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+'
    r'(?P<path>\S+)\s+'
    r'(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d+)\s+'
    r'(?P<size>\S+)'
)


class LogAnalyzer:
    """日志分析引擎 / Log Analysis Engine"""

    def __init__(self, verbose: bool = False, use_color: bool = True):
        self.verbose = verbose
        self.use_color = use_color
        self.results: Dict[str, Any] = {
            'total_lines': 0,
            'attacks': defaultdict(list),
            'ips': Counter(),
            'status_codes': Counter(),
            'paths': Counter(),
            'methods': Counter(),
            'timeline': defaultdict(int),
            'blacklist_hits': [],
            'anomalies': [],
            'findings': [],  # all structured findings for JSON/CSV export
        }
        self._blacklist_networks: List[ipaddress.IPv4Network] = []
        self._geoip_reader = None

    # ---------- 颜色输出辅助 ----------

    def _c(self, text: str, severity: str = 'info') -> str:
        """返回带颜色的文本（如果启用了颜色）"""
        if self.use_color:
            return colorize(text, severity)
        return text

    def _print(self, text: str, severity: str = 'info', end: str = '\n'):
        """带颜色打印（自动判断是否启用颜色）"""
        print(self._c(text, severity), end=end)

    # ---------- 文件 I/O ----------

    def _open_log(self, filepath: str):
        """打开日志文件（支持 gzip）"""
        if filepath.endswith('.gz'):
            return gzip.open(filepath, 'rt', encoding='utf-8', errors='ignore')
        return open(filepath, 'r', encoding='utf-8', errors='ignore')

    # ---------- 黑名单 ----------

    def load_blacklist(self, filepath: str) -> int:
        """
        加载黑名单文件（每行一个 IP 或 CIDR，# 开头的行为注释）
        返回加载的条目数
        """
        if not os.path.exists(filepath):
            print(f"[!] 黑名单文件不存在: {filepath}")
            return 0

        count = 0
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    network = ipaddress.IPv4Network(line, strict=False)
                    self._blacklist_networks.append(network)
                    count += 1
                except ValueError as e:
                    if self.verbose:
                        print(f"[!] 黑名单解析失败: {line} - {e}")
        self._print(f"[*] 已加载 {count} 个黑名单条目", 'info')
        return count

    def is_blacklisted(self, ip_str: str) -> bool:
        """检查 IP 是否命中黑名单（CIDR 匹配）"""
        try:
            ip = ipaddress.IPv4Address(ip_str)
            for network in self._blacklist_networks:
                if ip in network:
                    return True
        except ValueError:
            pass
        return False

    # ---------- GeoIP ----------

    def init_geoip(self, db_path: str):
        """初始化 GeoIP2 数据库"""
        if not GEOIP2_AVAILABLE:
            print("[!] geoip2 未安装。请运行: pip install geoip2")
            print("    然后下载 GeoLite2-City.mmdb 并指定路径")
            return False
        try:
            self._geoip_reader = geoip2.database.Reader(db_path)
            self._print(f"[*] GeoIP 数据库已加载: {db_path}", 'info')
            return True
        except Exception as e:
            print(f"[!] GeoIP 数据库加载失败: {e}")
            return False

    def _geoip_lookup(self, ip_str: str) -> str:
        """查询 IP 地理位置，返回 '国家,城市' 字符串"""
        if not self._geoip_reader:
            return ''
        try:
            response = self._geoip_reader.city(ip_str)
            parts = []
            if response.country.name:
                parts.append(response.country.name)
            if response.city.name:
                parts.append(response.city.name)
            return ', '.join(parts) if parts else ''
        except Exception:
            return ''

    # ---------- 日志解析 ----------

    def _parse_log_line(self, line: str) -> Optional[Dict]:
        """解析单行日志 / Parse a single log line"""
        match = COMBINED_LOG.match(line)
        if not match:
            match = COMMON_LOG.match(line)
        if match:
            return match.groupdict()
        return None

    def _parse_timestamp(self, time_str: str) -> Optional[datetime]:
        """解析 [dd/MMM/yyyy:HH:mm:ss ±zzzz] 格式的时间戳"""
        try:
            return datetime.strptime(time_str, '%d/%b/%Y:%H:%M:%S %z')
        except ValueError:
            return None

    # ---------- 攻击检测 ----------

    def _detect_attacks(self, line: str) -> List[Tuple[str, str]]:
        """检测攻击模式 / Detect attack patterns in a log line"""
        detected = []
        for attack_type, patterns in ATTACK_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    detected.append((attack_type, match.group(0)))
                    break  # 每种类型只报告一次
        return detected

    def _make_finding(self, type_: str, severity: str, ip: str,
                      timestamp: str, matched_pattern: str,
                      raw_line: str, remediation: str) -> Dict:
        """构造结构化发现记录"""
        return {
            'type': type_,
            'severity': severity,
            'ip': ip,
            'timestamp': timestamp,
            'matched_pattern': matched_pattern,
            'raw_line': raw_line[:500],
            'remediation': remediation,
        }

    # ---------- 时间窗口异常检测 ----------

    def detect_anomalies(self):
        """
        时间窗口聚合异常检测 / Time-window aggregated anomaly detection
        检测: 暴力破解、扫描、突发流量、非工作时间活动
        """
        findings = []
        anom_list = []  # for report text

        # 1. Brute force: 同一 IP >10 次请求在 5 分钟内
        #    使用 timeline 的精确时间戳 -> 需要从 findings / 原始解析数据中提取
        #    重新扫描 timeline 数据结构为 {ip: [(timestamp, path)]}
        ip_timestamps: Dict[str, List[datetime]] = defaultdict(list)
        ip_paths: Dict[str, Set[str]] = defaultdict(set)
        ip_hourly: Dict[str, Counter] = defaultdict(Counter)

        # 从 results['attacks'] 和 parsed data 重建时间轴
        # 我们已存储 timeline by hour；但精确检测需要从原始数据重建
        # 我们会在 analyze_file 中保留更多细节，以便这里使用
        # 这里我们操作 analyze_file 中填充的数据
        # 注意：我们只能在 analyze_file 中填充 ip_timestamps / ip_paths / ip_hourly

        # 重建数据结构（在 analyze_file 中维护，在此使用）
        # 通过 self.results 中额外的字段实现
        raw_entries = getattr(self, '_raw_ip_entries', [])
        ip_hourly_counter = getattr(self, '_ip_hourly', None)
        ip_unique_paths = getattr(self, '_ip_unique_paths', None)

        if not raw_entries:
            return findings

        # --- Brute force (5分钟窗口 >10次) ---
        brute_force_alerted: Set[str] = set()
        for ip in set(e['ip'] for e in raw_entries if e['ip']):
            ts_list = sorted([
                e['ts'] for e in raw_entries
                if e['ip'] == ip and e['ts'] is not None
            ])
            if len(ts_list) < 10:
                continue
            # 滑动窗口：检查是否有 5 分钟窗口内 >10 次
            for i in range(len(ts_list) - 10 + 1):
                window_start = ts_list[i]
                window_end = window_start + timedelta(minutes=5)
                count_in_window = sum(
                    1 for t in ts_list if window_start <= t <= window_end
                )
                if count_in_window > 10:
                    if ip not in brute_force_alerted:
                        anom_list.append(
                            f"🚨 暴力破解 (Brute Force): {ip} - "
                            f"5 分钟内 {count_in_window} 次请求"
                        )
                        findings.append(self._make_finding(
                            type_='Brute Force',
                            severity='critical',
                            ip=ip,
                            timestamp=ts_list[i].isoformat(),
                            matched_pattern='',
                            raw_line='',
                            remediation='立即封锁该 IP；检查账号安全；启用速率限制'
                        ))
                        brute_force_alerted.add(ip)
                    break

        # --- Scanning (同一 IP >20 唯一路径) ---
        if ip_unique_paths:
            for ip, paths in ip_unique_paths.items():
                if len(paths) > 20:
                    anom_list.append(
                        f"🔍 扫描行为 (Scanning): {ip} - "
                        f"访问了 {len(paths)} 个不同路径"
                    )
                    findings.append(self._make_finding(
                        type_='Scanning',
                        severity='high',
                        ip=ip,
                        timestamp='',
                        matched_pattern='',
                        raw_line='',
                        remediation='添加 WAF 规则；对目录遍历/敏感路径做访问控制'
                    ))

        # --- Burst (同一 IP 1 小时内 >100 次) ---
        if ip_hourly_counter:
            for ip, hours in ip_hourly_counter.items():
                for hour_key, cnt in hours.items():
                    if cnt > 100:
                        anom_list.append(
                            f"💥 突发流量 (Burst): {ip} - {hour_key} "
                            f"共 {cnt} 次请求"
                        )
                        findings.append(self._make_finding(
                            type_='Traffic Burst',
                            severity='high',
                            ip=ip,
                            timestamp=hour_key,
                            matched_pattern='',
                            raw_line='',
                            remediation='检查是否为 CC 攻击；考虑限流或 DDoS 防护'
                        ))

        # --- Off-hours (1AM-5AM 来自非预期 IP) ---
        off_hours_alerted: Set[str] = set()
        for ip in set(e['ip'] for e in raw_entries if e['ip']):
            off_hour_entries = [
                e for e in raw_entries
                if e['ip'] == ip and e['ts'] is not None
                and 1 <= e['ts'].hour < 5
            ]
            if len(off_hour_entries) >= 3 and ip not in off_hours_alerted:
                anom_list.append(
                    f"🌙 非工作时间活动 (Off-hours): {ip} - "
                    f"凌晨时段 {len(off_hour_entries)} 次请求"
                )
                findings.append(self._make_finding(
                    type_='Off-hours Activity',
                    severity='medium',
                    ip=ip,
                    timestamp=off_hour_entries[0]['ts'].isoformat(),
                    matched_pattern='',
                    raw_line='',
                    remediation='确认是否为计划任务；若非则调查该 IP 行为'
                ))
                off_hours_alerted.add(ip)

        self.results['anomalies'] = anom_list
        self.results['findings'].extend(findings)
        return findings

    # ---------- 单文件分析核心 ----------

    def analyze_file(self, filepath: str) -> Dict:
        """分析单个日志文件 / Analyze a single log file"""
        self._print(f"\n[*] 分析文件: {filepath}", 'info')

        # 用于异常检测的原始条目
        _raw_entries: List[Dict] = []
        # 记录每个 IP 访问过的唯一路径
        _ip_unique_paths: Dict[str, Set[str]] = defaultdict(set)
        # 记录每个 IP 每小时请求数
        _ip_hourly: Dict[str, Counter] = defaultdict(Counter)

        with self._open_log(filepath) as f:
            for line_num, line in enumerate(f, 1):
                self.results['total_lines'] += 1
                line = line.strip()
                if not line:
                    continue

                # 攻击模式检测
                attacks = self._detect_attacks(line)
                for attack_type, matched in attacks:
                    self.results['attacks'][attack_type].append({
                        'line': line_num,
                        'matched': matched,
                        'content': line[:200],
                    })

                # 日志解析
                parsed = self._parse_log_line(line)
                if parsed:
                    ip = parsed['ip']
                    self.results['ips'][ip] += 1
                    self.results['status_codes'][parsed['status']] += 1
                    self.results['paths'][parsed['path']] += 1
                    self.results['methods'][parsed['method']] += 1

                    # 时间线 (hourly)
                    ts = self._parse_timestamp(parsed['time'])
                    if ts:
                        hour_key = ts.strftime('%Y-%m-%d %H:00')
                        self.results['timeline'][hour_key] += 1

                        # 异常检测数据收集
                        _raw_entries.append({
                            'ip': ip,
                            'ts': ts,
                            'path': parsed['path'],
                        })
                        _ip_unique_paths[ip].add(parsed['path'])
                        _ip_hourly[ip][hour_key] += 1

                    # 黑名单检测
                    if self._blacklist_networks and self.is_blacklisted(ip):
                        severity = 'critical'
                        finding = self._make_finding(
                            type_='Blacklisted IP',
                            severity=severity,
                            ip=ip,
                            timestamp=parsed.get('time', ''),
                            matched_pattern='BLACKLIST',
                            raw_line=line,
                            remediation='黑名单来源 IP，立即阻断'
                        )
                        self.results['blacklist_hits'].append(finding)
                        self.results['findings'].append(finding)

                        self._print(
                            f"  🚫 黑名单命中: {ip} (行 {line_num})",
                            severity
                        )

                    # 如果攻击检测命中，也记录为 finding
                    for attack_type, matched in attacks:
                        attack_severity_map = {
                            'SQL Injection': 'critical',
                            'XSS (Cross-Site Scripting)': 'high',
                            'Path Traversal': 'high',
                            'Command Injection': 'critical',
                            'File Inclusion (LFI/RFI)': 'critical',
                            'SSH Brute Force': 'critical',
                            'Web Shell Access': 'critical',
                        }
                        sev = attack_severity_map.get(attack_type, 'medium')
                        finding = self._make_finding(
                            type_=attack_type,
                            severity=sev,
                            ip=ip,
                            timestamp=parsed.get('time', ''),
                            matched_pattern=matched,
                            raw_line=line,
                            remediation=self._get_remediation(attack_type)
                        )
                        self.results['findings'].append(finding)

        # 保存异常检测所需数据
        self._raw_ip_entries = _raw_entries
        self._ip_unique_paths = _ip_unique_paths
        self._ip_hourly = _ip_hourly

        return self.results

    # ---------- 实时追踪（Tail 模式） ----------

    def follow_log(self, filepath: str, ssh_filepath: str = None):
        """
        实时追踪日志文件（类似 tail -f）
        处理日志轮转（检测文件截断或 inode 变更）
        Ctrl+C 停止
        """
        if not os.path.exists(filepath):
            print(f"[!] 文件不存在: {filepath}")
            return

        self._print(f"\n[*] 进入实时跟踪模式: {filepath}", 'cyan')
        self._print("[*] 按 Ctrl+C 停止\n", 'dim')

        # 获取初始 inode 信息
        try:
            stat_info = os.stat(filepath)
            inode = stat_info.st_ino
            file_size = stat_info.st_size
        except OSError:
            inode = None
            file_size = 0

        # 初始化 seek 到文件末尾
        f = open(filepath, 'r', encoding='utf-8', errors='ignore')
        try:
            f.seek(0, io.SEEK_END)
        except OSError:
            f.seek(0, 2)

        try:
            while True:
                line = f.readline()
                if line:
                    line = line.strip()
                    if not line:
                        continue
                    self.results['total_lines'] += 1
                    self._process_follow_line(line, filepath)

                    if ssh_filepath and os.path.exists(ssh_filepath):
                        self._process_follow_line_ssh(line, ssh_filepath)
                else:
                    # 检查日志轮转
                    try:
                        current_stat = os.stat(filepath)
                        current_inode = current_stat.st_ino
                        current_size = current_stat.st_size

                        if current_inode != inode or current_size < file_size:
                            # 日志轮转或截断
                            self._print(
                                f"\n[*] 检测到日志轮转，重新打开文件", 'cyan'
                            )
                            f.close()
                            f = open(filepath, 'r', encoding='utf-8', errors='ignore')
                            inode = current_inode
                            file_size = current_size
                            continue

                        file_size = current_size
                    except OSError:
                        pass

                    time.sleep(0.5)
        except KeyboardInterrupt:
            self._print("\n[*] 停止实时跟踪", 'cyan')
        finally:
            f.close()

    def _process_follow_line(self, line: str, filepath: str):
        """处理实时跟踪中的单行日志"""
        # 攻击检测
        attacks = self._detect_attacks(line)
        for attack_type, matched in attacks:
            alert_msg = f"⚠️  [{attack_type}] {matched[:80]}"
            self._print(f"  {alert_msg}", 'critical')

        # 解析日志行
        parsed = self._parse_log_line(line)
        if parsed:
            ip = parsed['ip']
            self.results['ips'][ip] += 1
            self.results['paths'][parsed['path']] += 1

            # 黑名单检测 - 实时告警
            if self._blacklist_networks and self.is_blacklisted(ip):
                self._print(
                    f"  🚫 黑名单 IP {ip} 访问: {parsed['path']}",
                    'critical'
                )

            # 简短摘要输出
            if self.verbose:
                self._print(
                    f"  {parsed['ip']:15s} {parsed['method']:6s} "
                    f"{parsed['path'][:60]:60s} {parsed['status']:3s}",
                    'info'
                )

    def _process_follow_line_ssh(self, line: str, ssh_filepath: str):
        """处理实时跟踪中的 SSH 日志行（可选）"""
        failed_pattern = re.compile(
            r'Failed password for (?:invalid user )?(\S+) from '
            r'(\d+\.\d+\.\d+\.\d+)'
        )
        match = failed_pattern.search(line)
        if match:
            user, ip = match.groups()
            self._print(
                f"  🔐 SSH 失败: {ip:15s} 用户 '{user}'",
                'high'
            )

    # ---------- SSH 日志分析 ----------

    def analyze_ssh_log(self, filepath: str) -> Dict:
        """分析 SSH 登录日志 / Analyze SSH auth log"""
        ssh_results = {
            'brute_force': [],
            'failed_ips': Counter(),
            'failed_users': Counter(),
            'suspicious_ips': [],
        }

        failed_pattern = re.compile(
            r'Failed password for (?:invalid user )?(\S+) from '
            r'(\d+\.\d+\.\d+\.\d+)'
        )

        with self._open_log(filepath) as f:
            for line in f:
                match = failed_pattern.search(line)
                if match:
                    user, ip = match.groups()
                    ssh_results['failed_ips'][ip] += 1
                    ssh_results['failed_users'][user] += 1

                    if ssh_results['failed_ips'][ip] >= 5:
                        if ip not in ssh_results['suspicious_ips']:
                            ssh_results['suspicious_ips'].append(ip)
                            ssh_results['brute_force'].append({
                                'ip': ip,
                                'attempts': ssh_results['failed_ips'][ip],
                            })

                            # 也加入 findings
                            finding = self._make_finding(
                                type_='SSH Brute Force',
                                severity='critical',
                                ip=ip,
                                timestamp=datetime.now().isoformat(),
                                matched_pattern='Failed password',
                                raw_line=line.strip(),
                                remediation='封锁该 IP；启用密钥认证；检查弱口令'
                            )
                            self.results['findings'].append(finding)

        return ssh_results

    # ---------- 报告输出 ----------

    def print_report(self, top_ips: int = 20, top_paths: int = 10,
                     stats_only: bool = False):
        """打印分析报告 / Print analysis report"""
        r = self.results

        # 异常检测
        if not stats_only:
            self.detect_anomalies()

        print(f"\n{'='*60}")
        self._print(f"  日志分析报告 / Log Analysis Report", 'cyan')
        print(f"{'='*60}")
        print(f"  总行数 (Total Lines):  {r['total_lines']:,}")

        if stats_only:
            print(f"  IP 总数:                {len(r['ips'])}")
            print(f"  路径总数:               {len(r['paths'])}")
            print(f"  状态码总数:             {len(r['status_codes'])}")
            print(f"  告警总数 (Total Alerts): "
                  f"{sum(len(v) for v in r['attacks'].values())}")
            if r['blacklist_hits']:
                print(f"  黑名单命中:             {len(r['blacklist_hits'])}")
            print()
            return

        # 时间线摘要
        if r['timeline']:
            print(f"\n  [📊 时间线 / Timeline]")
            sorted_hours = sorted(r['timeline'].items())
            for hour_key, cnt in sorted_hours[:24]:  # 最多 24 小时
                bar = '█' * min(cnt // 10 + 1, 40)
                self._print(
                    f"    {hour_key}: {cnt:6d}  {bar}",
                    'info' if cnt < 100 else 'medium'
                )

        print(f"\n  [📊 状态码分布 / Status Codes]")
        for code, cnt in r['status_codes'].most_common(10):
            color = 'info'
            if code.startswith('4') or code.startswith('5'):
                color = 'medium' if code.startswith('4') else 'high'
            self._print(f"    HTTP {code:5s}: {cnt:6d}", color)

        print(f"\n  [📊 请求方法 / Methods]")
        for method, cnt in r['methods'].most_common(5):
            print(f"    {method:8s}: {cnt:6d}")

        print(f"\n  [📊 活跃 IP / Top {top_ips}]")
        for ip, cnt in r['ips'].most_common(top_ips):
            geo = self._geoip_lookup(ip)
            geo_str = f"  [{geo}]" if geo else ""
            self._print(
                f"    {ip:15s}: {cnt:6d}{geo_str}",
                'high' if cnt > 100 else ('medium' if cnt > 50 else 'info')
            )

        print(f"\n  [📊 高频路径 / Top {top_paths}]")
        for path, cnt in r['paths'].most_common(top_paths):
            truncated = path[:55] if len(path) > 55 else path
            self._print(
                f"    {truncated:55s}: {cnt:6d}",
                'high' if cnt > 500 else ('medium' if cnt > 200 else 'info')
            )

        # 黑名单报告
        if r['blacklist_hits']:
            print(f"\n  [🚫 黑名单命中 / Blacklist Hits]")
            for hit in r['blacklist_hits'][:10]:
                self._print(
                    f"    {hit['ip']:15s} - {hit['type']}",
                    'critical'
                )

        # 异常告警
        if r['anomalies']:
            print(f"\n  {'🚨' * 15}")
            self._print(f"  [异常行为检测 / Anomaly Detection]", 'high')
            for anom in r['anomalies']:
                self._print(f"    {anom}", 'critical')

        # 攻击检测结果
        if r['attacks']:
            print(f"\n  {'⚠️' * 15}")
            self._print(f"  [威胁检测结果 / Threat Detection]", 'high')
            total_alerts = sum(len(v) for v in r['attacks'].values())
            self._print(f"  总告警数 (Total Alerts): {total_alerts}", 'medium')
            for attack_type, instances in sorted(r['attacks'].items()):
                print(f"\n  [{attack_type}] - {len(instances)} 次")
                for inst in instances[:3]:
                    print(f"    L{inst['line']}: ...{inst['matched'][:60]}...")
        else:
            self._print(f"\n  ✅ 未检测到明显攻击特征 / No attacks detected", 'low')

    # ---------- 结构化输出 ----------

    def output_json(self) -> str:
        """输出结构化 JSON / Output structured JSON"""
        report = {
            'analyzed_at': datetime.now().isoformat(),
            'summary': {
                'total_lines': self.results['total_lines'],
                'total_ips': len(self.results['ips']),
                'total_attacks': sum(
                    len(v) for v in self.results['attacks'].values()
                ),
                'total_findings': len(self.results['findings']),
                'blacklist_hits': len(self.results['blacklist_hits']),
                'anomalies': len(self.results['anomalies']),
            },
            'findings': self.results['findings'],
            'top_ips': [
                {'ip': ip, 'count': cnt}
                for ip, cnt in self.results['ips'].most_common(20)
            ],
            'top_paths': [
                {'path': path, 'count': cnt}
                for path, cnt in self.results['paths'].most_common(20)
            ],
            'status_codes': dict(self.results['status_codes'].most_common()),
            'methods': dict(self.results['methods']),
            'anomalies': self.results['anomalies'],
            'attacks': {
                k: len(v) for k, v in self.results['attacks'].items()
            },
        }
        return json.dumps(report, indent=2, ensure_ascii=False, default=str)

    def output_csv(self, filepath: str):
        """导出发现到 CSV 文件 / Export findings to CSV"""
        columns = ['timestamp', 'type', 'severity', 'ip',
                   'matched', 'description']
        with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
            writer = csv.writer(f)
            writer.writerow(columns)
            for finding in self.results['findings']:
                writer.writerow([
                    finding.get('timestamp', ''),
                    finding.get('type', ''),
                    finding.get('severity', ''),
                    finding.get('ip', ''),
                    finding.get('matched_pattern', '')[:100],
                    finding.get('remediation', '')[:200],
                ])
        self._print(f"[*] CSV 已导出: {filepath}", 'info')

    # ---------- 修复建议 ----------

    @staticmethod
    def _get_remediation(attack_type: str) -> str:
        """根据攻击类型返回修复建议"""
        remediation_map = {
            'SQL Injection': '使用参数化查询；启用 WAF 规则；对用户输入进行严格过滤',
            'XSS (Cross-Site Scripting)': '对输出进行 HTML 实体编码；设置 Content-Security-Policy',
            'Path Traversal': '对文件路径参数进行校验；禁止 ../ 等目录跳转字符',
            'Command Injection': '禁止直接拼接系统命令；使用白名单机制',
            'File Inclusion (LFI/RFI)': '禁用 allow_url_include；对包含路径做白名单限制',
            'SSH Brute Force': '封锁该 IP；启用密钥认证；考虑 fail2ban',
            'Web Shell Access': '检查上传目录权限；扫描文件完整性；移除可疑文件',
            'Blacklisted IP': '拦截该 IP 所有访问',
        }
        return remediation_map.get(attack_type, '调查并采取相应安全措施')


def main():
    """主入口 / Main entry point"""
    parser = argparse.ArgumentParser(
        description='Log Analysis & Threat Detection - 日志分析与威胁检测',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例 / Examples:
  python log_analyzer.py -f access.log
  python log_analyzer.py -f access.log --ssh /var/log/auth.log
  python log_analyzer.py -f access.log -F                    # 实时跟踪
  python log_analyzer.py -f access.log --blacklist block.txt
  python log_analyzer.py -f access.log --json                # JSON 输出
  python log_analyzer.py -f access.log --csv findings.csv
  python log_analyzer.py -f access.log --format text
  python log_analyzer.py -f access.log --stats-only
  python log_analyzer.py -f access.log --top-ips 50 --top-paths 20
  python log_analyzer.py -f access.log --geoip GeoLite2-City.mmdb
        """
    )
    parser.add_argument('-f', '--file', required=False,
                        help='日志文件 (支持 .gz)')
    parser.add_argument('--ssh', help='SSH 认证日志 (auth.log)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='详细输出 / Verbose output')
    parser.add_argument('-o', '--output', help='输出 JSON 报告到文件')
    parser.add_argument('--top-ips', type=int, default=20,
                        help='显示 Top N IP (默认 20)')
    parser.add_argument('--top-paths', type=int, default=10,
                        help='显示 Top N 路径 (默认 10)')
    parser.add_argument('--stats-only', action='store_true',
                        help='仅显示统计摘要 / Stats only')

    # --- 新增功能参数 ---
    parser.add_argument('-F', '--follow', action='store_true',
                        help='实时跟踪模式 (tail -f) / Follow mode')
    parser.add_argument('--blacklist', metavar='FILE',
                        help='IP 黑名单文件 (每行一个 IP/CIDR)')
    parser.add_argument('--json', action='store_true',
                        help='以 JSON 格式输出结果 / JSON output')
    parser.add_argument('--format', choices=['text', 'json'],
                        default='text',
                        help='输出格式 (默认 text)')
    parser.add_argument('--csv', metavar='FILE',
                        help='导出发现到 CSV 文件')
    parser.add_argument('--geoip', metavar='FILE',
                        help='GeoIP2 数据库路径 (.mmdb)')
    parser.add_argument('--no-color', action='store_true',
                        help='禁用 ANSI 颜色输出')

    args = parser.parse_args()

    # --file 在 --follow 模式下可不指定
    if not args.file and not args.follow:
        parser.error("需要指定 -f/--file 日志文件路径")

    use_color = not args.no_color and sys.stdout.isatty()
    analyzer = LogAnalyzer(verbose=args.verbose, use_color=use_color)

    # 加载 GeoIP
    if args.geoip:
        analyzer.init_geoip(args.geoip)
    elif GEOIP2_AVAILABLE and use_color:
        pass  # 提示可安装
    elif not GEOIP2_AVAILABLE and use_color:
        print("[*] 提示: 安装 geoip2 可获得 IP 地理定位功能")
        print("    pip install geoip2")
        print("    并在 https://dev.maxmind.com/geoip/geolite2-free-geolocation-data")
        print("    下载 GeoLite2-City.mmdb\n")

    # 加载黑名单
    if args.blacklist:
        analyzer.load_blacklist(args.blacklist)

    # ---- Follow / 实时跟踪模式 ----
    if args.follow:
        file_to_follow = args.file
        if not file_to_follow:
            print("[!] --follow 模式需要指定 -f 日志文件")
            sys.exit(1)
        if not os.path.exists(file_to_follow):
            print(f"[!] 文件不存在: {file_to_follow}")
            sys.exit(1)

        analyzer.follow_log(file_to_follow, args.ssh)
        # 退出 follow 后打印汇总
        print(f"\n[*] 实时跟踪期间共处理 {analyzer.results['total_lines']} 行")
        return

    # ---- 标准分析模式 ----
    if not os.path.exists(args.file):
        print(f"[!] 文件不存在: {args.file}")
        sys.exit(1)

    # 分析主日志
    results = analyzer.analyze_file(args.file)

    # 检测异常
    analyzer.detect_anomalies()

    # SSH 日志分析
    ssh_results = None
    if args.ssh and os.path.exists(args.ssh):
        print(f"\n{'='*60}")
        analyzer._print(f"  SSH 暴力破解分析 / SSH Brute Force Analysis", 'cyan')
        print(f"{'='*60}")
        ssh_results = analyzer.analyze_ssh_log(args.ssh)
        if ssh_results['brute_force']:
            print(f"  ⚠️  疑似暴力破解 (>=5 次失败):")
            for bf in ssh_results['brute_force'][:10]:
                analyzer._print(
                    f"    {bf['ip']:15s} - {bf['attempts']} 次失败",
                    'critical'
                )
        else:
            analyzer._print(f"  ✅ 未发现明显暴力破解", 'low')

        print(f"\n  [失败 IP Top {args.top_ips}]:")
        for ip, cnt in ssh_results['failed_ips'].most_common(args.top_ips):
            analyzer._print(f"    {ip:15s}: {cnt} 次", 'medium' if cnt > 10 else 'info')

        print(f"\n  [失败用户 Top 10]:")
        for user, cnt in ssh_results['failed_users'].most_common(10):
            print(f"    {user:20s}: {cnt} 次")

    # 判断输出格式
    output_format = 'json' if args.json else args.format

    if output_format == 'json':
        # JSON 输出
        report_json = analyzer.output_json()
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report_json)
            print(f"\n[*] JSON 报告已保存到: {args.output}")
        else:
            print(report_json)
    else:
        # 文本报告
        analyzer.print_report(
            top_ips=args.top_ips,
            top_paths=args.top_paths,
            stats_only=args.stats_only
        )

    # 导出 CSV
    if args.csv:
        analyzer.output_csv(args.csv)

    # 保存 JSON 报告（如果指定了 -o）
    if args.output and output_format == 'text':
        full_report = {
            'analyzed_at': datetime.now().isoformat(),
            'files': [args.file],
            'ssh_analysis': ssh_results if args.ssh else None,
            'web_analysis': {
                'total_lines': results['total_lines'],
                'attacks': {
                    k: len(v) for k, v in results['attacks'].items()
                },
                'top_ips': [
                    {'ip': ip, 'count': cnt}
                    for ip, cnt in results['ips'].most_common(20)
                ],
                'top_paths': [
                    {'path': path, 'count': cnt}
                    for path, cnt in results['paths'].most_common(20)
                ],
                'findings': results['findings'],
                'anomalies': results['anomalies'],
            },
        }
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(full_report, f, indent=2, ensure_ascii=False, default=str)
        print(f"\n[*] 完整报告已保存到: {args.output}")


if __name__ == '__main__':
    main()
