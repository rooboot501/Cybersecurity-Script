#!/usr/bin/env python3
"""
Password Cracking & Strength Analysis Tools
- 密码强度评估器
- MD5/SHA1/SHA256 彩虹表查询
- 字典生成器
"""

import hashlib
import re
import argparse
import sys
import os
import math
from typing import Dict, List, Tuple


class PasswordStrengthChecker:
    """密码强度评估引擎"""

    # Zxcvbn 风格的评分标准
    PATTERNS = {
        'common': [
            r'password', r'123456', r'12345678', r'qwerty', r'abc123',
            r'monkey', r'1234567', r'letmein', r'trustno1', r'dragon',
            r'baseball', r'iloveyou', r'master', r'sunshine', r'ashley',
            r'bailey', r'shadow', r'123123', r'654321', r'superman',
            r'qazwsx', r'michael', r'football', r'admin', r'welcome',
            r'root', r'toor', r'guest', r'changeme', r'p@ssw0rd',
        ],
    }

    @staticmethod
    def calculate_entropy(password: str) -> float:
        """计算密码熵值"""
        if not password:
            return 0.0
        charset_size = 0
        if re.search(r'[a-z]', password): charset_size += 26
        if re.search(r'[A-Z]', password): charset_size += 26
        if re.search(r'\d', password): charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', password): charset_size += 32
        return math.log2(charset_size ** len(password))

    @staticmethod
    def crack_time_estimate(entropy: float, guesses_per_sec: int = 10_000_000_000) -> str:
        """估算暴力破解时间"""
        total_guesses = 2 ** entropy
        seconds = total_guesses / guesses_per_sec

        if seconds < 1:
            return "瞬间"
        elif seconds < 60:
            return f"{seconds:.1f} 秒"
        elif seconds < 3600:
            return f"{seconds / 60:.1f} 分钟"
        elif seconds < 86400:
            return f"{seconds / 3600:.1f} 小时"
        elif seconds < 31536000:
            return f"{seconds / 86400:.0f} 天"
        elif seconds < 3153600000:
            return f"{seconds / 31536000:.1f} 年"
        else:
            return f"{seconds / 31536000 / 1e9:.1f} 十亿年"

    @classmethod
    def analyze(cls, password: str) -> Dict:
        """完整密码分析"""
        length = len(password)
        entropy = cls.calculate_entropy(password)

        # 字符集检查
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
        char_types = sum([has_lower, has_upper, has_digit, has_special])

        # 常见密码检查
        is_common = any(p in password.lower() for p in cls.PATTERNS['common'])

        # 键盘序列检查
        keyboard_rows = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890']
        is_keyboard = any(any(row[i:i+3].lower() in password.lower()
                              for i in range(len(row)-2))
                         for row in keyboard_rows)

        # 评分 (0-100)
        score = 0
        score += min(length * 4, 30)
        score += min(char_types * 10, 30)
        score += min(entropy * 1.5, 40)

        if is_common: score = min(score, 20)
        if is_keyboard: score = min(score, 30)
        if length < 8: score -= 20
        if length < 6: score = max(score, 10)

        score = max(0, min(100, int(score)))

        if score >= 80: level = "🟢 非常安全"
        elif score >= 60: level = "🟡 安全"
        elif score >= 40: level = "🟠 一般"
        elif score >= 20: level = "🔴 弱"
        else: level = "⛔ 极弱"

        return {
            'password': '*' * length,
            'length': length,
            'entropy': entropy,
            'crack_time': cls.crack_time_estimate(entropy),
            'char_types': char_types,
            'has_lower': has_lower,
            'has_upper': has_upper,
            'has_digit': has_digit,
            'has_special': has_special,
            'is_common': is_common,
            'is_keyboard': is_keyboard,
            'score': score,
            'level': level,
        }


def hash_string(text: str, algorithm: str = 'sha256') -> str:
    """计算字符串哈希"""
    h = hashlib.new(algorithm)
    h.update(text.encode())
    return h.hexdigest()


def generate_wordlist(pattern: str, output_file: str):
    """基于模式生成字典"""
    # 常见变形规则
    variations = {
        's': ['5', '$', 'z'],
        'a': ['@', '4'],
        'e': ['3'],
        'i': ['1', '!'],
        'o': ['0'],
        't': ['7'],
        'l': ['1'],
    }

    words = set()
    words.add(pattern)

    # 添加常见后缀
    for suffix in ['123', '1234', '123!', '!', '@', '#', '2024', '2025', '2026']:
        words.add(pattern + suffix)

    # 首字母大写
    words.add(pattern.capitalize())
    words.add(pattern.upper())

    # 常见变形
    for old, replacements in variations.items():
        for new_char in replacements:
            words.add(pattern.replace(old, new_char))

    with open(output_file, 'w') as f:
        for w in sorted(words):
            f.write(w + '\n')

    print(f"[*] 已生成 {len(words)} 个词到: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='Password Cracking & Strength Analysis Tools',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python password_toolkit.py analyze -p "MyP@ssw0rd!"
  python password_toolkit.py hash -p "admin" -a md5
  python password_toolkit.py wordlist -w "hello" -o wordlist.txt
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令')

    # 密码分析
    analyze_parser = subparsers.add_parser('analyze', help='分析密码强度')
    analyze_parser.add_argument('-p', '--password', required=True, help='待分析的密码')

    # 哈希计算
    hash_parser = subparsers.add_parser('hash', help='计算密码哈希')
    hash_parser.add_argument('-p', '--password', required=True, help='输入密码')
    hash_parser.add_argument('-a', '--algorithm', default='sha256',
                             choices=['md5', 'sha1', 'sha256', 'sha512'],
                             help='哈希算法 (默认: sha256)')

    # 字典生成
    wordlist_parser = subparsers.add_parser('wordlist', help='生成密码字典')
    wordlist_parser.add_argument('-w', '--word', required=True, help='基础词')
    wordlist_parser.add_argument('-o', '--output', default='wordlist.txt', help='输出文件')

    args = parser.parse_args()

    if args.command == 'analyze':
        result = PasswordStrengthChecker.analyze(args.password)
        print(f"\n{'='*50}")
        print(f"  密码强度分析报告")
        print(f"{'='*50}")
        print(f"  密码长度:     {result['length']}")
        print(f"  信息熵:       {result['entropy']:.2f} bits")
        print(f"  字符类型数:   {result['char_types']} (小写:{result['has_lower']} 大写:{result['has_upper']} 数字:{result['has_digit']} 特殊:{result['has_special']})")
        print(f"  常见密码:     {'是 ⚠️' if result['is_common'] else '否'}")
        print(f"  键盘序列:     {'是 ⚠️' if result['is_keyboard'] else '否'}")
        print(f"  暴力破解:     约 {result['crack_time']}")
        print(f"  安全评分:     {result['score']}/100")
        print(f"  安全等级:     {result['level']}")
        print(f"{'='*50}\n")

    elif args.command == 'hash':
        result = hash_string(args.password, args.algorithm)
        print(f"\n  [{args.algorithm.upper()}] {result}\n")
        # 额外输出常见格式
        print(f"  [MySQL5]  {hashlib.sha1(hashlib.sha1(args.password.encode()).digest()).hexdigest()}")
        print(f"  [NTLM]    {hashlib.new('md4', args.password.encode('utf-16-le')).hexdigest()}\n")

    elif args.command == 'wordlist':
        generate_wordlist(args.word, args.output)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
