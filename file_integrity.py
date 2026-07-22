#!/usr/bin/env python3
"""
File Integrity Monitor - 文件完整性监控器
计算文件哈希并监控文件变更，适用于检测篡改和恶意软件行为

功能:
  - 创建/加载文件基线 (SHA256/SHA512/SHA1/MD5)
  - 对比目录与基线，检测 新增/删除/修改
  - 实时轮询监控 (watch) 模式
  - YARA 规则可选扫描 (需 yara-python)
  - 变更时执行 Shell 命令通知
  - JSON / 文本输出
  - 通配符排除
"""

import hashlib
import json
import os
import argparse
import sys
import time
import subprocess
import fnmatch
from pathlib import Path
from datetime import datetime
from typing import Dict, Set, Tuple, List, Optional, Any

# ---- YARA 可选支持 ----
YARA_RULES_AVAILABLE = False
try:
    import yara
    YARA_RULES_AVAILABLE = True
except ImportError:
    pass


class FileIntegrityMonitor:
    """文件完整性监控引擎"""

    ALGORITHMS = ['md5', 'sha1', 'sha256', 'sha512']

    def __init__(self, algorithm: str = 'sha256'):
        if algorithm not in self.ALGORITHMS:
            raise ValueError(f"不支持的算法: {algorithm}")
        self.algorithm = algorithm

    # ------------------------------------------------------------------
    #  哈希
    # ------------------------------------------------------------------

    def hash_file(self, filepath: str) -> str:
        """计算文件哈希"""
        h = hashlib.new(self.algorithm)
        with open(filepath, 'rb') as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    def hash_string(self, text: str) -> str:
        """计算字符串哈希"""
        h = hashlib.new(self.algorithm)
        h.update(text.encode())
        return h.hexdigest()

    # ------------------------------------------------------------------
    #  扫描
    # ------------------------------------------------------------------

    def scan_directory(
        self,
        directory: str,
        extensions: Optional[Set[str]] = None,
        exclude_dirs: Optional[Set[str]] = None,
        exclude_patterns: Optional[List[str]] = None,
    ) -> Dict[str, Dict]:
        """扫描目录下所有文件的哈希与元信息

        Args:
            directory: 待扫描目录
            extensions: 只包含的扩展名集合 (如 {'.py', '.js'})
            exclude_dirs: 要跳过的目录名
            exclude_patterns: 通配符模式列表 (如 ['*.tmp', '*.log'])
        Returns:
            {相对路径: {'hash': str, 'size': int, 'mtime': float}}
        """
        if exclude_dirs is None:
            exclude_dirs = {
                '.git', '__pycache__', 'node_modules',
                '.venv', 'venv', '.idea', '.vscode',
            }
        if exclude_patterns is None:
            exclude_patterns = []

        hashes: Dict[str, Dict] = {}
        root_path = Path(directory).resolve()

        for filepath in root_path.rglob('*'):
            if not filepath.is_file():
                continue

            # 排除目录名黑名单
            parts = {p.name for p in filepath.parents if p != root_path}
            if parts & exclude_dirs:
                continue

            # 扩展名过滤
            if extensions and filepath.suffix.lower() not in extensions:
                continue

            # 通配符排除
            rel_str = str(filepath.relative_to(root_path)).replace('\\', '/')
            skip = False
            for pat in exclude_patterns:
                if fnmatch.fnmatch(rel_str, pat) or fnmatch.fnmatch(filepath.name, pat):
                    skip = True
                    break
            if skip:
                continue

            try:
                file_hash = self.hash_file(str(filepath))
                st = filepath.stat()
                hashes[rel_str] = {
                    'hash': file_hash,
                    'size': st.st_size,
                    'mtime': st.st_mtime,
                }
            except (PermissionError, OSError) as e:
                print(f"  [!] 跳过 {filepath}: {e}", file=sys.stderr)

        return hashes

    # ------------------------------------------------------------------
    #  对比
    # ------------------------------------------------------------------

    def compare(self, baseline: Dict, current: Dict) -> Dict:
        """对比基线哈希表与当前哈希表

        Returns:
            {added: [str], removed: [str], modified: [str], unchanged: int}
        """
        baseline_files = set(baseline.keys())
        current_files = set(current.keys())

        added = current_files - baseline_files
        removed = baseline_files - current_files
        modified: Set[str] = set()

        for f in baseline_files & current_files:
            if current[f].get('hash') != baseline[f].get('hash'):
                modified.add(f)

        return {
            'added': sorted(added),
            'removed': sorted(removed),
            'modified': sorted(modified),
            'unchanged': len(baseline_files & current_files) - len(modified),
        }

    # ------------------------------------------------------------------
    #  基线 读写
    # ------------------------------------------------------------------

    def save_baseline(self, hashes: Dict, output: str):
        """保存基线到 JSON 文件"""
        data = {
            'created': datetime.now().isoformat(),
            'algorithm': self.algorithm,
            'files': hashes if isinstance(hashes, dict) else {},
        }
        with open(output, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"[*] 基线已保存到: {output}")

    def load_baseline(self, filepath: str) -> Tuple[Dict, str]:
        """加载基线 JSON 文件

        Returns:
            (files_dict, algorithm_string)
        """
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        files = data.get('files', {})
        algo = data.get('algorithm', 'sha256')
        return files, algo

    # ------------------------------------------------------------------
    #  YARA 扫描
    # ------------------------------------------------------------------

    def scan_yara(self, filepath: str, rules) -> List[Dict]:
        """对单个文件执行 YARA 规则扫描"""
        if not YARA_RULES_AVAILABLE:
            return []
        try:
            matches = rules.match(filepath)
            result = []
            for m in matches:
                result.append({
                    'rule': str(m.rule),
                    'tags': list(getattr(m, 'tags', [])),
                    'strings': [
                        {'offset': s.offset, 'identifier': s.identifier, 'data': s.instances[0] if s.instances else ''}
                        for s in getattr(m, 'strings', [])
                    ] if hasattr(m, 'strings') else [],
                })
            return result
        except Exception as e:
            return [{'error': str(e), 'file': filepath}]

    def compile_yara_rules(self, path: str):
        """从文件或目录编译 YARA 规则"""
        if not YARA_RULES_AVAILABLE:
            return None
        p = Path(path)
        if p.is_file():
            return yara.compile(filepath=str(p))
        elif p.is_dir():
            rule_files = {}
            for f in sorted(p.rglob('*.yar'), key=str):
                rule_files[str(f)] = str(f)
            for f in sorted(p.rglob('*.yara'), key=str):
                rule_files[str(f)] = str(f)
            if not rule_files:
                print(f"[!] 目录中未找到 .yar / .yara 规则文件: {path}", file=sys.stderr)
                return None
            return yara.compile(filepaths=rule_files)
        else:
            print(f"[!] YARA 规则路径不存在: {path}", file=sys.stderr)
            return None

    # ------------------------------------------------------------------
    #  通知
    # ------------------------------------------------------------------

    @staticmethod
    def run_notification(command: str, changes: Dict):
        """变更时执行 Shell 命令"""
        if not command:
            return
        env = os.environ.copy()
        env['FI_CHANGES_JSON'] = json.dumps(changes)
        env['FI_ADDED'] = ','.join(changes.get('added', []))
        env['FI_REMOVED'] = ','.join(changes.get('removed', []))
        env['FI_MODIFIED'] = ','.join(changes.get('modified', []))
        env['FI_TIMESTAMP'] = datetime.now().isoformat()
        try:
            subprocess.run(command, shell=True, env=env, check=False)
        except Exception as e:
            print(f"[!] 通知命令执行失败: {e}", file=sys.stderr)

    # ------------------------------------------------------------------
    #  报告打印
    # ------------------------------------------------------------------

    @staticmethod
    def build_report(
        result: Dict,
        yara_findings: Optional[Dict[str, List]] = None,
        timestamp: Optional[str] = None,
    ) -> Dict:
        """组装结构化报告"""
        rep = {
            'timestamp': timestamp or datetime.now().isoformat(),
            'added': result['added'],
            'removed': result['removed'],
            'modified': result['modified'],
            'unchanged': result['unchanged'],
            'has_changes': bool(result['added'] or result['removed'] or result['modified']),
        }
        if yara_findings:
            rep['yara_matches'] = {
                k: v for k, v in yara_findings.items() if v
            }
        return rep

    @staticmethod
    def print_report(report: Dict, fmt: str = 'text'):
        """输出报告"""
        if fmt == 'json':
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return

        has_changes = report['has_changes']
        print(f"\n{'=' * 60}")
        print(f"  完整性校验报告")
        print(f"  校验时间: {report['timestamp']}")
        print(f"{'=' * 60}")
        print(f"  新增文件: {len(report['added'])}")
        for f in report['added']:
            print(f"    [+] {f}")
        print(f"\n  删除文件: {len(report['removed'])}")
        for f in report['removed']:
            print(f"    [-] {f}")
        print(f"\n  修改文件: {len(report['modified'])}")
        for f in report['modified']:
            print(f"    [~] {f}")
        print(f"\n  未变更:   {report['unchanged']}")
        print(f"{'=' * 60}")

        # YARA 发现
        yara_matches = report.get('yara_matches')
        if yara_matches:
            print(f"\n  🔍 YARA 规则匹配:")
            for filepath, matches in yara_matches.items():
                for m in matches:
                    rule_name = m.get('rule', m.get('error', '?'))
                    print(f"     [{filepath}] → {rule_name}")

        if has_changes:
            print(f"\n  ⚠️  检测到 {len(report['added']) + len(report['removed']) + len(report['modified'])} 个文件变更！")
        else:
            print(f"\n  ✅ 所有文件完整，无变更")


def _common_scan_args(sub: argparse.ArgumentParser):
    """为子命令添加共同的扫描参数"""
    sub.add_argument('-d', '--directory', required=True, help='要监控的目录')
    sub.add_argument('-e', '--extensions', nargs='*', help='仅监控特定扩展名 (如 .py .js)')
    sub.add_argument('--exclude', nargs='*', default=[], help='排除通配符模式 (如 *.tmp *.log)')
    sub.add_argument('--yara-rules', help='YARA 规则文件或目录路径')
    sub.add_argument('--on-change', help='检测变更时执行的 Shell 命令')
    sub.add_argument('-f', '--format', choices=['text', 'json'], default='text', help='输出格式')


def main():
    parser = argparse.ArgumentParser(
        description='File Integrity Monitor - 文件完整性监控器',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 创建基线
  python file_integrity.py baseline -d /path/to/monitor -o baseline.json

  # 校验变更
  python file_integrity.py check -d /path/to/monitor -b baseline.json

  # 实时监控 (每 10 秒轮询)
  python file_integrity.py watch -d /path/to/monitor -b baseline.json

  # 实时监控，单次检查即退出
  python file_integrity.py watch -d /path/to/monitor -b baseline.json --once

  # 计算单个文件哈希
  python file_integrity.py hash -f /path/to/file
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令')

    # ---------- baseline ----------
    baseline_parser = subparsers.add_parser('baseline', help='创建文件基线')
    _common_scan_args(baseline_parser)
    baseline_parser.add_argument('-o', '--output', default='baseline.json', help='基线输出文件')
    baseline_parser.add_argument('-a', '--algorithm', default='sha256',
                                 choices=FileIntegrityMonitor.ALGORITHMS)

    # ---------- check ----------
    check_parser = subparsers.add_parser('check', help='校验文件变更')
    _common_scan_args(check_parser)
    check_parser.add_argument('-b', '--baseline', required=True, help='基线 JSON 文件')

    # ---------- watch ----------
    watch_parser = subparsers.add_parser('watch', help='实时轮询监控文件变更')
    _common_scan_args(watch_parser)
    watch_parser.add_argument('-b', '--baseline', required=True, help='基线 JSON 文件')
    watch_parser.add_argument('--interval', type=int, default=10, help='轮询间隔（秒）')
    watch_parser.add_argument('--once', action='store_true', help='仅执行一次检查后退出')

    # ---------- hash ----------
    hash_parser = subparsers.add_parser('hash', help='计算文件哈希')
    hash_parser.add_argument('-f', '--file', required=True, help='文件路径')
    hash_parser.add_argument('-a', '--algorithm', default='sha256',
                             choices=FileIntegrityMonitor.ALGORITHMS)

    args = parser.parse_args()

    if args.command == 'baseline':
        _cmd_baseline(args)

    elif args.command == 'check':
        _cmd_check(args)

    elif args.command == 'watch':
        _cmd_watch(args)

    elif args.command == 'hash':
        _cmd_hash(args)

    else:
        parser.print_help()


# ======================================================================
#  命令实现
# ======================================================================

def _resolve_extensions(args) -> Optional[Set[str]]:
    if getattr(args, 'extensions', None):
        return {e if e.startswith('.') else f'.{e}' for e in args.extensions}
    return None


def _resolve_yara(monitor: FileIntegrityMonitor, yara_rules: Optional[str]):
    """编译 YARA 规则，返回 rules 对象或 None"""
    if not yara_rules:
        return None
    if not YARA_RULES_AVAILABLE:
        print("[i] yara-python 未安装。执行 `pip install yara-python` 启用 YARA 扫描。", file=sys.stderr)
        return None
    return monitor.compile_yara_rules(yara_rules)


def _scan_and_compare(args, monitor: FileIntegrityMonitor):
    """通用：加载基线 → 扫描目录 → 对比 → 执行 YARA → 输出报告 → 通知"""
    baseline, algo = monitor.load_baseline(args.baseline)
    # **** BUG FIX: 从基线数据读取 algorithm，而非 args.baseline (文件路径) ****
    monitor.algorithm = algo

    extensions = _resolve_extensions(args)
    exclude = getattr(args, 'exclude', None) or []
    print(f"\n[*] 正在校验目录: {args.directory}")
    print(f"[*] 算法: {monitor.algorithm}")
    print(f"[*] 基线文件: {args.baseline}")
    print(f"[*] 基线记录: {len(baseline)} 个文件")

    current = monitor.scan_directory(
        args.directory,
        extensions=extensions,
        exclude_patterns=exclude,
    )
    result = monitor.compare(baseline, current)

    # YARA
    yara_findings: Optional[Dict[str, List]] = None
    yara_rules_obj = _resolve_yara(monitor, getattr(args, 'yara_rules', None))
    if yara_rules_obj:
        print(f"[*] 正在扫描 YARA 规则...")
        yara_findings = {}
        all_files = set(current.keys()) | set(baseline.keys())
        for rel_path in all_files:
            full_path = os.path.join(args.directory, rel_path)
            if os.path.isfile(full_path):
                matches = monitor.scan_yara(full_path, yara_rules_obj)
                if matches:
                    yara_findings[rel_path] = matches

    report = monitor.build_report(result, yara_findings)
    changed = report['has_changes']

    # 输出
    fmt = getattr(args, 'format', 'text')
    monitor.print_report(report, fmt=fmt)

    # 通知
    on_change = getattr(args, 'on_change', None)
    if changed and on_change:
        monitor.run_notification(on_change, result)

    return report


def _cmd_baseline(args):
    monitor = FileIntegrityMonitor(args.algorithm)
    extensions = _resolve_extensions(args)
    exclude = args.exclude or []

    print(f"\n[*] 正在扫描目录: {args.directory}")
    print(f"[*] 算法: {args.algorithm}")
    if extensions:
        print(f"[*] 过滤扩展名: {extensions}")
    if exclude:
        print(f"[*] 排除模式: {exclude}")

    # YARA 规则 warmup — 仅提示
    if getattr(args, 'yara_rules', None):
        _resolve_yara(monitor, args.yara_rules)

    hashes = monitor.scan_directory(
        args.directory,
        extensions=extensions,
        exclude_patterns=exclude,
    )
    monitor.save_baseline(hashes, args.output)
    print(f"[*] 共索引 {len(hashes)} 个文件")


def _cmd_check(args):
    monitor = FileIntegrityMonitor()
    report = _scan_and_compare(args, monitor)
    if report['has_changes']:
        sys.exit(1)


def _cmd_watch(args):
    """实时轮询监控模式"""
    monitor = FileIntegrityMonitor()
    interval = max(1, args.interval)

    print(f"\n[*] 进入实时监控模式")
    print(f"[*] 目录: {args.directory}")
    print(f"[*] 基线: {args.baseline}")
    print(f"[*] 轮询间隔: {interval}s")
    if args.once:
        print(f"[*] 模式: 单次检查")
    print(f"[*] 按 Ctrl+C 停止\n")

    loop_count = 0
    try:
        while True:
            loop_count += 1
            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            print(f"[{now}] 轮询 #{loop_count} ...")

            report = _scan_and_compare(args, monitor)

            if report['has_changes']:
                print(f"\n  🚨 [{now}] 检测到文件变更！")

            if args.once:
                print("\n[*] --once 模式，单次检查完成。")
                break

            print(f"\n[*] 等待 {interval}s ... (Ctrl+C 停止)\n")
            time.sleep(interval)

    except KeyboardInterrupt:
        print(f"\n[*] 收到中断信号，监控停止。")
        sys.exit(0)


def _cmd_hash(args):
    monitor = FileIntegrityMonitor(args.algorithm)
    file_hash = monitor.hash_file(args.file)
    print(f"\n  [{args.algorithm.upper()}] {args.file}")
    print(f"  {file_hash}\n")
    # 同时显示其他常见哈希
    for algo in ['md5', 'sha1', 'sha512']:
        if algo != args.algorithm:
            m = FileIntegrityMonitor(algo)
            print(f"  [{algo.upper()}] {m.hash_file(args.file)}")


if __name__ == '__main__':
    main()
