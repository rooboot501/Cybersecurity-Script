#!/usr/bin/env python3
"""
Log Analysis & Threat Detection - 日志分析与威胁检测工具
支持:
  - Web 服务器日志分析 (Apache/Nginx)
  - SSH 暴力破解检测
  - SQL 注入 / XSS 攻击模式匹配
  - 攻击者 IP 统计与 GeoIP 查询
"""

import re
import argparse
import sys
import json
import gzip
import os
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional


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
    """日志分析引擎"""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.results = {
            'total_lines': 0,
            'attacks': defaultdict(list),
            'ips': Counter(),
            'status_codes': Counter(),
            'paths': Counter(),
            'methods': Counter(),
            'timeline': defaultdict(int),
        }

    def _open_log(self, filepath: str):
        """打开日志文件（支持 gzip）"""
        if filepath.endswith('.gz'):
            return gzip.open(filepath, 'rt', encoding='utf-8', errors='ignore')
        return open(filepath, 'r', encoding='utf-8', errors='ignore')

    def _parse_log_line(self, line: str) -> Optional[Dict]:
        """解析单行日志"""
        match = COMBINED_LOG.match(line)
        if not match:
            match = COMMON_LOG.match(line)
        if match:
            return match.groupdict()
        return None

    def _detect_attacks(self, line: str) -> List[Tuple[str, str]]:
        """检测攻击模式"""
        detected = []
        for attack_type, patterns in ATTACK_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    detected.append((attack_type, match.group(0)))
                    break  # 每种类型只报告一次
        return detected

    def analyze_file(self, filepath: str) -> Dict:
        """分析单个日志文件"""
        print(f"\n[*] 分析文件: {filepath}")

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

                    # 时间线
                    try:
                        ts = datetime.strptime(
                            parsed['time'], '%d/%b/%Y:%H:%M:%S %z')
                        hour_key = ts.strftime('%Y-%m-%d %H:00')
                        self.results['timeline'][hour_key] += 1
                    except ValueError:
                        pass

        return self.results

    def analyze_ssh_log(self, filepath: str) -> Dict:
        """分析 SSH 登录日志"""
        ssh_results = {
            'brute_force': [],
            'failed_ips': Counter(),
            'failed_users': Counter(),
            'suspicious_ips': [],
        }

        failed_pattern = re.compile(
            r'Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)'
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

        return ssh_results

    def print_report(self):
        """打印分析报告"""
        r = self.results
        print(f"\n{'='*60}")
        print(f"  日志分析报告")
        print(f"{'='*60}")
        print(f"  总行数:    {r['total_lines']:,}")
        print(f"\n  [状态码分布]")
        for code, cnt in r['status_codes'].most_common(10):
            print(f"    HTTP {code:5s}: {cnt:6d}")

        print(f"\n  [请求方法]")
        for method, cnt in r['methods'].most_common(5):
            print(f"    {method:8s}: {cnt:6d}")

        print(f"\n  [活跃 IP (Top 10)]")
        for ip, cnt in r['ips'].most_common(10):
            print(f"    {ip:15s}: {cnt:6d}")

        print(f"\n  [高频路径 (Top 10)]")
        for path, cnt in r['paths'].most_common(10):
            print(f"    {path[:50]:50s}: {cnt:6d}")

        # 攻击检测结果
        if r['attacks']:
            print(f"\n  {'⚠️ '*15}")
            print(f"  [威胁检测结果]")
            total_alerts = sum(len(v) for v in r['attacks'].values())
            print(f"  总告警数: {total_alerts}")
            for attack_type, instances in sorted(r['attacks'].items()):
                print(f"\n  [{attack_type}] - {len(instances)} 次")
                for inst in instances[:3]:
                    print(f"    L{inst['line']}: ...{inst['matched'][:60]}...")
        else:
            print(f"\n  ✅ 未检测到明显攻击特征")


def main():
    parser = argparse.ArgumentParser(
        description='Log Analysis & Threat Detection - 日志分析与威胁检测',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python log_analyzer.py -f access.log
  python log_analyzer.py -f access.log --ssh /var/log/auth.log
  python log_analyzer.py -f access.log --report report.json
        """
    )
    parser.add_argument('-f', '--file', required=True, help='日志文件 (支持 .gz)')
    parser.add_argument('--ssh', help='SSH 认证日志 (auth.log)')
    parser.add_argument('-v', '--verbose', action='store_true', help='详细输出')
    parser.add_argument('-o', '--output', help='输出 JSON 报告')
    parser.add_argument('--top-ips', type=int, default=20, help='显示 Top N IP')

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"[!] 文件不存在: {args.file}")
        sys.exit(1)

    analyzer = LogAnalyzer(verbose=args.verbose)

    # 分析主日志
    results = analyzer.analyze_file(args.file)
    analyzer.print_report()

    # SSH 日志分析
    if args.ssh and os.path.exists(args.ssh):
        print(f"\n{'='*60}")
        print(f"  SSH 暴力破解分析")
        print(f"{'='*60}")
        ssh_results = analyzer.analyze_ssh_log(args.ssh)
        if ssh_results['brute_force']:
            print(f"  ⚠️  疑似暴力破解 (>=5 次失败):")
            for bf in ssh_results['brute_force'][:10]:
                print(f"    {bf['ip']:15s} - {bf['attempts']} 次失败")
        else:
            print(f"  ✅ 未发现明显暴力破解")

        print(f"\n  [失败 IP Top {args.top_ips}]:")
        for ip, cnt in ssh_results['failed_ips'].most_common(args.top_ips):
            print(f"    {ip:15s}: {cnt} 次")

        print(f"\n  [失败用户 Top 10]:")
        for user, cnt in ssh_results['failed_users'].most_common(10):
            print(f"    {user:20s}: {cnt} 次")

    # 保存报告
    if args.output:
        full_report = {
            'analyzed_at': datetime.now().isoformat(),
            'files': [args.file, args.ssh] if args.ssh else [args.file],
            'web_analysis': dict(results),
            'ssh_analysis': ssh_results if args.ssh else None,
        }
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(full_report, f, indent=2, ensure_ascii=False, default=str)
        print(f"\n[*] 完整报告已保存到: {args.output}")


if __name__ == '__main__':
    main()
