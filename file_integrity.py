#!/usr/bin/env python3
"""
File Integrity Monitor - 文件完整性监控器
计算文件哈希并监控文件变更，适用于检测篡改和恶意软件行为
"""

import hashlib
import os
import json
import argparse
import sys
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, Set, Tuple


class FileIntegrityMonitor:
    """文件完整性监控引擎"""

    ALGORITHMS = ['md5', 'sha1', 'sha256', 'sha512']

    def __init__(self, algorithm: str = 'sha256'):
        if algorithm not in self.ALGORITHMS:
            raise ValueError(f"不支持的算法: {algorithm}")
        self.algorithm = algorithm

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

    def scan_directory(self, directory: str,
                       extensions: Set[str] = None,
                       exclude_dirs: Set[str] = None) -> Dict[str, str]:
        """扫描目录下所有文件的哈希"""
        if exclude_dirs is None:
            exclude_dirs = {'.git', '__pycache__', 'node_modules', '.venv', 'venv', '.idea', '.vscode'}

        hashes = {}
        root_path = Path(directory).resolve()

        for filepath in root_path.rglob('*'):
            if filepath.is_file():
                # 排除某些目录
                parts = set(p.name for p in filepath.parents if p != root_path)
                if parts & exclude_dirs:
                    continue

                # 扩展名过滤
                if extensions and filepath.suffix.lower() not in extensions:
                    continue

                try:
                    rel_path = str(filepath.relative_to(root_path)).replace('\\', '/')
                    file_hash = self.hash_file(str(filepath))
                    hashes[rel_path] = {
                        'hash': file_hash,
                        'size': filepath.stat().st_size,
                        'mtime': filepath.stat().st_mtime,
                    }
                except (PermissionError, OSError) as e:
                    print(f"  [!] 跳过 {filepath}: {e}")

        return hashes

    def compare(self, baseline: Dict, current: Dict) -> Dict:
        """对比基线哈希表与当前哈希表"""
        baseline_files = set(baseline.keys())
        current_files = set(current.keys())

        added = current_files - baseline_files
        removed = baseline_files - current_files
        modified = set()

        for f in baseline_files & current_files:
            if current[f]['hash'] != baseline[f]['hash']:
                modified.add(f)

        return {
            'added': sorted(added),
            'removed': sorted(removed),
            'modified': sorted(modified),
            'unchanged': len(baseline_files & current_files) - len(modified),
        }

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

    def load_baseline(self, filepath: str) -> Dict:
        """加载基线 JSON 文件"""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data.get('files', {})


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

  # 计算单个文件哈希
  python file_integrity.py hash -f /path/to/file
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令')

    # 创建基线
    baseline_parser = subparsers.add_parser('baseline', help='创建文件基线')
    baseline_parser.add_argument('-d', '--directory', required=True, help='要监控的目录')
    baseline_parser.add_argument('-o', '--output', default='baseline.json', help='基线输出文件')
    baseline_parser.add_argument('-a', '--algorithm', default='sha256',
                                 choices=FileIntegrityMonitor.ALGORITHMS)
    baseline_parser.add_argument('-e', '--extensions', nargs='*',
                                 help='仅监控特定扩展名 (如 .py .js)')

    # 校验变更
    check_parser = subparsers.add_parser('check', help='校验文件变更')
    check_parser.add_argument('-d', '--directory', required=True, help='要校验的目录')
    check_parser.add_argument('-b', '--baseline', required=True, help='基线 JSON 文件')
    check_parser.add_argument('--json', action='store_true', help='JSON 格式输出')

    # 单文件哈希
    hash_parser = subparsers.add_parser('hash', help='计算文件哈希')
    hash_parser.add_argument('-f', '--file', required=True, help='文件路径')
    hash_parser.add_argument('-a', '--algorithm', default='sha256',
                             choices=FileIntegrityMonitor.ALGORITHMS)

    args = parser.parse_args()

    if args.command == 'baseline':
        monitor = FileIntegrityMonitor(args.algorithm)
        extensions = set(args.extensions) if args.extensions else None
        print(f"\n[*] 正在扫描目录: {args.directory}")
        print(f"[*] 算法: {args.algorithm}")
        if extensions:
            print(f"[*] 过滤扩展名: {extensions}")

        hashes = monitor.scan_directory(args.directory, extensions=extensions)
        monitor.save_baseline(hashes, args.output)
        print(f"[*] 共索引 {len(hashes)} 个文件")

    elif args.command == 'check':
        monitor = FileIntegrityMonitor()
        baseline = monitor.load_baseline(args.baseline)
        print(f"\n[*] 正在校验目录: {args.directory}")
        print(f"[*] 基线文件: {args.baseline}")
        print(f"[*] 基线记录: {len(baseline)} 个文件")

        monitor.algorithm = args.baseline  # 从基线中获取算法后续改进
        current = monitor.scan_directory(args.directory)
        result = monitor.compare(baseline, current)

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"\n{'='*60}")
            print(f"  完整性校验报告")
            print(f"  校验时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"{'='*60}")
            print(f"  新增文件: {len(result['added'])}")
            for f in result['added']:
                print(f"    [+] {f}")
            print(f"\n  删除文件: {len(result['removed'])}")
            for f in result['removed']:
                print(f"    [-] {f}")
            print(f"\n  修改文件: {len(result['modified'])}")
            for f in result['modified']:
                print(f"    [~] {f}")
            print(f"\n  未变更:   {result['unchanged']}")
            print(f"{'='*60}")

            if result['modified']:
                print(f"\n  ⚠️  检测到 {len(result['modified'])} 个文件被修改！")
                sys.exit(1)
            else:
                print(f"\n  ✅ 所有文件完整，无变更")

    elif args.command == 'hash':
        monitor = FileIntegrityMonitor(args.algorithm)
        file_hash = monitor.hash_file(args.file)
        print(f"\n  [{args.algorithm.upper()}] {args.file}")
        print(f"  {file_hash}\n")
        # 同时显示其他常见哈希
        for algo in ['md5', 'sha1', 'sha512']:
            if algo != args.algorithm:
                m = FileIntegrityMonitor(algo)
                print(f"  [{algo.upper()}] {m.hash_file(args.file)}")

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
