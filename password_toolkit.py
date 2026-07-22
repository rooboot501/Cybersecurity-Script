#!/usr/bin/env python3
"""
Password Cracking & Strength Analysis Tools / 密码破解与强度分析工具集

Features:
  - Password strength analyzer (entropy, crack-time, score) / 密码强度评估器
  - Hash computation (MD5/SHA1/SHA256/SHA384/SHA512/NTLM) / 哈希计算
  - Wordlist generator with mutation rules / 字典生成器（含变形规则）
  - Dictionary attack engine with multi-threading / 字典攻击引擎（多线程）
  - Hashcat-style rule engine (15+ mutation rules) / Hashcat 风格规则引擎
  - Hash identifier (auto-detect algorithm) / 哈希类型识别器
  - Password policy compliance checker / 密码策略合规检查器
  - JSON machine-readable output / JSON 机器可读输出
"""

import hashlib
import re
import argparse
import sys
import os
import math
import json
import threading
import time
from typing import Dict, List, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed


# ============================================================================
# HASH RULES ENGINE (Hashcat-style mutation rules) / Hashcat 风格规则引擎
# ============================================================================

def rule_reverse(word: str) -> str:
    """反转字符串 / Reverse the word"""
    return word[::-1]


def rule_duplicate(word: str) -> str:
    """重复单词 / Duplicate the word"""
    return word + word


def rule_double_first(word: str) -> str:
    """首字母双写 / Duplicate the first character"""
    return (word[0] * 2) + word[1:] if word else word


def rule_reflect(word: str) -> str:
    """镜像：单词 + 反转 / Word + its reverse"""
    return word + word[::-1]


def rule_toggle_case(word: str) -> str:
    """大小写翻转 / Toggle case of each character"""
    return ''.join(ch.upper() if ch.islower() else ch.lower() for ch in word)


def rule_capitalize_first(word: str) -> str:
    """首字母大写，其余小写 / Capitalize first, lowercase rest"""
    return word.capitalize() if word else word


def rule_upper_all(word: str) -> str:
    """全大写 / All uppercase"""
    return word.upper()


def rule_lower_all(word: str) -> str:
    """全小写 / All lowercase"""
    return word.lower()


def rule_leet_basic(word: str) -> str:
    """基础 Leet 替换: e→3, a→4, i→1, o→0, s→5, t→7"""
    table = str.maketrans({'e': '3', 'E': '3', 'a': '4', 'A': '4',
                           'i': '1', 'I': '1', 'o': '0', 'O': '0',
                           's': '5', 'S': '5', 't': '7', 'T': '7'})
    return word.translate(table)


def rule_leet_advanced(word: str) -> str:
    """高级 Leet 替换: 包含更多字符映射"""
    table = str.maketrans({'e': '3', 'E': '3', 'a': '@', 'A': '@',
                           'i': '!', 'I': '!', 'o': '0', 'O': '0',
                           's': '$', 'S': '$', 't': '7', 'T': '7',
                           'b': '8', 'B': '8', 'g': '9', 'G': '9',
                           'l': '1', 'L': '1', 'z': '2', 'Z': '2'})
    return word.translate(table)


def rule_append_common(word: str) -> List[str]:
    """追加常见后缀 / Append common suffixes"""
    suffixes = ['!', '@', '#', '$', '%', '123', '2024', '2025', '2026',
                '1234', '123!', '1', '69', '00', '123456', '!@#']
    return [word + s for s in suffixes]


def rule_prepend_common(word: str) -> List[str]:
    """添加常见前缀 / Prepend common prefixes"""
    prefixes = ['!', '@', '#', '$', 'super', 'mega', 'cool', 'new',
                'the', 'xX', 'xx', 'admin', 'root']
    return [p + word for p in prefixes]


def rule_insert_underscore(word: str) -> List[str]:
    """在单词中间插入下划线 / Insert underscore at various positions"""
    results = []
    for i in range(1, len(word)):
        results.append(word[:i] + '_' + word[i:])
    return results


def rule_replace_space(word: str) -> List[str]:
    """用特殊字符替换空格 / Replace spaces with special chars"""
    if ' ' not in word:
        return [word]
    replacements = ['_', '-', '.', '@', '#', '~']
    results = []
    for ch in replacements:
        results.append(word.replace(' ', ch))
    return results


def rule_swap_adjacent(word: str) -> List[str]:
    """交换相邻字符 / Swap adjacent character pairs"""
    results = []
    for i in range(len(word) - 1):
        lst = list(word)
        lst[i], lst[i + 1] = lst[i + 1], lst[i]
        results.append(''.join(lst))
    return results


def rule_remove_vowels(word: str) -> str:
    """删除元音 / Remove vowels"""
    return re.sub(r'[aeiouAEIOU]', '', word)


def rule_remove_consonants(word: str) -> str:
    """删除辅音 / Remove consonants"""
    return re.sub(r'[bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ]', '', word)


# Master rule list: each entry is (rule_name, function, returns_list_flag)
# returns_list_flag: False = returns single string, True = returns List[str]
HASH_RULES = [
    ('reverse', rule_reverse, False),
    ('duplicate', rule_duplicate, False),
    ('double_first', rule_double_first, False),
    ('reflect', rule_reflect, False),
    ('toggle_case', rule_toggle_case, False),
    ('capitalize_first', rule_capitalize_first, False),
    ('upper_all', rule_upper_all, False),
    ('lower_all', rule_lower_all, False),
    ('leet_basic', rule_leet_basic, False),
    ('leet_advanced', rule_leet_advanced, False),
    ('remove_vowels', rule_remove_vowels, False),
    ('remove_consonants', rule_remove_consonants, False),
    ('append_common', rule_append_common, True),
    ('prepend_common', rule_prepend_common, True),
    ('insert_underscore', rule_insert_underscore, True),
    ('replace_space', rule_replace_space, True),
    ('swap_adjacent', rule_swap_adjacent, True),
]


def apply_rules(word: str, selected_rules: Optional[List[str]] = None) -> List[str]:
    """对单词应用所有规则（或指定规则），返回所有变形 / Apply rules to word, return all mutations"""
    results = set()
    results.add(word)

    rules_to_apply = HASH_RULES
    if selected_rules:
        rules_to_apply = [r for r in HASH_RULES if r[0] in selected_rules]

    for rule_name, func, returns_list in rules_to_apply:
        try:
            output = func(word)
            if returns_list:
                for item in output:
                    results.add(item)
            else:
                results.add(output)
        except Exception:
            pass  # 跳过该规则的异常 / Skip rule on error

    return sorted(results)


# ============================================================================
# PASSWORD STRENGTH CHECKER / 密码强度评估引擎
# ============================================================================

class PasswordStrengthChecker:
    """密码强度评估引擎 / Password strength analysis engine"""

    # Common password patterns / 常见密码模式
    COMMON_PATTERNS = [
        'password', '123456', '12345678', 'qwerty', 'abc123',
        'monkey', '1234567', 'letmein', 'trustno1', 'dragon',
        'baseball', 'iloveyou', 'master', 'sunshine', 'ashley',
        'bailey', 'shadow', '123123', '654321', 'superman',
        'qazwsx', 'michael', 'football', 'admin', 'welcome',
        'root', 'toor', 'guest', 'changeme', 'p@ssw0rd',
        'passw0rd', 'pass123', 'admin123', 'test123', 'qwerty123',
        '1q2w3e4r', 'zxcvbnm', 'passwd', 'pass1234', 'hello123',
    ]

    KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890']

    SEQUENTIAL_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789'

    @staticmethod
    def calculate_entropy(password: str) -> float:
        """计算密码熵值（比特）/ Calculate password entropy in bits"""
        if not password:
            return 0.0
        charset_size = 0
        if re.search(r'[a-z]', password): charset_size += 26
        if re.search(r'[A-Z]', password): charset_size += 26
        if re.search(r'\d', password): charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', password): charset_size += 32
        if charset_size == 0:
            return 0.0
        return math.log2(charset_size ** len(password))

    @staticmethod
    def crack_time_estimate(entropy: float, guesses_per_sec: int = 10_000_000_000) -> str:
        """估算暴力破解时间 / Estimate brute-force cracking time"""
        total_guesses = 2 ** entropy
        seconds = total_guesses / guesses_per_sec

        if seconds < 0.001:
            return "瞬间 / Instant"
        elif seconds < 60:
            return f"{seconds:.1f} 秒 / seconds"
        elif seconds < 3600:
            return f"{seconds / 60:.1f} 分钟 / minutes"
        elif seconds < 86400:
            return f"{seconds / 3600:.1f} 小时 / hours"
        elif seconds < 31536000:
            return f"{seconds / 86400:.0f} 天 / days"
        elif seconds < 3153600000:
            return f"{seconds / 31536000:.1f} 年 / years"
        else:
            return f"{seconds / 31536000 / 1e9:.1f} 十亿年 / billion years"

    @staticmethod
    def has_sequential_chars(password: str) -> bool:
        """检查是否包含连续字符 / Check for sequential characters"""
        lower = password.lower()
        for i in range(len(lower) - 2):
            chunk = lower[i:i+3]
            if chunk in PasswordStrengthChecker.SEQUENTIAL_CHARS:
                return True
            # Check reverse sequential
            if chunk[::-1] in PasswordStrengthChecker.SEQUENTIAL_CHARS:
                return True
        return False

    @classmethod
    def analyze(cls, password: str) -> Dict:
        """完整密码分析 / Full password analysis"""
        length = len(password)
        entropy = cls.calculate_entropy(password)

        # Character set check / 字符集检查
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
        char_types = sum([has_lower, has_upper, has_digit, has_special])

        # Common password check / 常见密码检查
        is_common = any(p in password.lower() for p in cls.COMMON_PATTERNS)

        # Keyboard sequence check / 键盘序列检查
        is_keyboard = False
        for row in cls.KEYBOARD_ROWS:
            for i in range(len(row) - 2):
                if row[i:i+3].lower() in password.lower():
                    is_keyboard = True
                    break
            if is_keyboard:
                break

        # Sequential characters check / 连续字符检查
        is_sequential = cls.has_sequential_chars(password)

        # Score calculation (0-100) / 评分计算
        score = 0
        score += min(length * 4, 30)      # Length bonus
        score += min(char_types * 10, 30)  # Character diversity
        score += min(entropy * 1.5, 40)    # Entropy bonus

        if is_common: score = min(score, 20)
        if is_keyboard: score = min(score, 30)
        if is_sequential: score = min(score, 40)
        if length < 8: score -= 20
        if length < 6: score = min(score, 10)

        score = max(0, min(100, int(score)))

        if score >= 80: level = "🟢 非常安全 / Very Strong"
        elif score >= 60: level = "🟡 安全 / Strong"
        elif score >= 40: level = "🟠 一般 / Moderate"
        elif score >= 20: level = "🔴 弱 / Weak"
        else: level = "⛔ 极弱 / Very Weak"

        return {
            'password': '*' * length,
            'length': length,
            'entropy': round(entropy, 2),
            'crack_time': cls.crack_time_estimate(entropy),
            'char_types': char_types,
            'has_lower': has_lower,
            'has_upper': has_upper,
            'has_digit': has_digit,
            'has_special': has_special,
            'is_common': is_common,
            'is_keyboard': is_keyboard,
            'is_sequential': is_sequential,
            'score': score,
            'level': level,
        }


# ============================================================================
# PASSWORD POLICY CHECKER / 密码策略合规检查器
# ============================================================================

class PasswordPolicyChecker:
    """密码策略合规检查 / Password policy compliance checker"""

    COMMON_WORDS = [
        'password', 'admin', 'root', 'guest', 'user', 'login',
        'welcome', 'master', 'qwerty', 'test', 'abc', '123',
        'pass', 'pwd', 'security', 'changeme', 'default',
        'iloveyou', 'monkey', 'dragon', 'sunshine', 'shadow',
        'letmein', 'trustno1', 'football', 'baseball', 'superman',
    ]

    @classmethod
    def check(cls, password: str, min_length: int = 8,
              min_length_strict: int = 12,
              require_upper: bool = True,
              require_lower: bool = True,
              require_digit: bool = True,
              require_special: bool = True,
              no_common: bool = True,
              no_sequential: bool = True) -> Dict:
        """检查密码策略合规性 / Check password policy compliance

        Returns:
            Dict with: {'passed': bool, 'violations': List[str], 'score': int}
        """
        violations = []

        # Length checks / 长度检查
        if len(password) < min_length:
            violations.append(f"长度不足{min_length}位 / Length < {min_length}")
        if len(password) < min_length_strict:
            violations.append(f"推荐长度不低于{min_length_strict}位 / Recommended length >= {min_length_strict}")

        # Character type checks / 字符类型检查
        if require_upper and not re.search(r'[A-Z]', password):
            violations.append("缺少大写字母 / Missing uppercase letter")
        if require_lower and not re.search(r'[a-z]', password):
            violations.append("缺少小写字母 / Missing lowercase letter")
        if require_digit and not re.search(r'\d', password):
            violations.append("缺少数字 / Missing digit")
        if require_special and not re.search(r'[^a-zA-Z0-9]', password):
            violations.append("缺少特殊字符 / Missing special character")

        # Common word check / 常见单词检查
        if no_common:
            lower_pwd = password.lower()
            for word in cls.COMMON_WORDS:
                if word in lower_pwd:
                    violations.append(f"包含常见单词 '{word}' / Contains common word '{word}'")
                    break

        # Sequential character check / 连续字符检查
        if no_sequential:
            if PasswordStrengthChecker.has_sequential_chars(password):
                violations.append("包含连续字符（如 abc, 123）/ Contains sequential characters")
            # Also check keyboard sequences / 键盘序列检查
            for row in PasswordStrengthChecker.KEYBOARD_ROWS:
                for i in range(len(row) - 2):
                    if row[i:i+3].lower() in password.lower():
                        violations.append("包含键盘序列（如 qwerty）/ Contains keyboard sequence")
                        break
                else:
                    continue
                break

        # Repetitive character check / 重复字符检查
        if re.search(r'(.)\1{2,}', password):
            violations.append("包含连续重复字符（如 aaa）/ Contains repeated characters")

        # Score (0 = worst, 10 = best)
        base_score = 10
        base_score -= min(len(violations), 10)

        return {
            'passed': len(violations) == 0,
            'violations': violations,
            'violation_count': len(violations),
            'score': max(0, base_score),
        }


# ============================================================================
# HASH IDENTIFIER / 哈希类型识别器
# ============================================================================

def identify_hash(hash_string: str) -> List[Dict]:
    """识别哈希算法类型 / Identify hash algorithm type

    Returns:
        List of {algorithm, confidence} sorted by confidence descending
    """
    results = []
    hs = hash_string.strip()

    # Length-based heuristics / 基于长度的判断
    if re.match(r'^[a-f0-9]{32}$', hs, re.I):
        results.append({'algorithm': 'MD5', 'confidence': 90})
        results.append({'algorithm': 'MD4', 'confidence': 60})
        results.append({'algorithm': 'NTLM', 'confidence': 50 if hs.isupper() else 30})

    if re.match(r'^[a-f0-9]{16}$', hs, re.I):
        results.append({'algorithm': 'MySQL323', 'confidence': 90})
        results.append({'algorithm': 'MySQL OLD', 'confidence': 70})

    if re.match(r'^[a-f0-9]{40}$', hs, re.I):
        results.append({'algorithm': 'SHA1', 'confidence': 95})
        if hs.isupper():
            results.append({'algorithm': 'NTLM', 'confidence': 40})

    if re.match(r'^[a-f0-9]{56}$', hs, re.I):
        results.append({'algorithm': 'SHA224', 'confidence': 90})

    if re.match(r'^[a-f0-9]{64}$', hs, re.I):
        results.append({'algorithm': 'SHA256', 'confidence': 95})

    if re.match(r'^[a-f0-9]{96}$', hs, re.I):
        results.append({'algorithm': 'SHA384', 'confidence': 90})

    if re.match(r'^[a-f0-9]{128}$', hs, re.I):
        results.append({'algorithm': 'SHA512', 'confidence': 95})

    # Prefix-based heuristics / 基于前缀的判断
    if hs.startswith('*'):
        results.append({'algorithm': 'MySQL5*', 'confidence': 85})

    if hs.startswith('$2b$') or hs.startswith('$2a$') or hs.startswith('$2y$'):
        results.append({'algorithm': 'bcrypt', 'confidence': 98})

    if hs.startswith('$argon2i$') or hs.startswith('$argon2d$') or hs.startswith('$argon2id$'):
        results.append({'algorithm': 'Argon2', 'confidence': 98})

    if hs.startswith('$5$'):
        results.append({'algorithm': 'SHA256-crypt', 'confidence': 90})

    if hs.startswith('$6$'):
        results.append({'algorithm': 'SHA512-crypt', 'confidence': 90})

    if hs.startswith('{SSHA}'):
        results.append({'algorithm': 'SSHA (LDAP)', 'confidence': 95})

    if hs.startswith('{MD5}'):
        results.append({'algorithm': 'MD5 (LDAP)', 'confidence': 90})

    if hs.startswith('{SHA}'):
        results.append({'algorithm': 'SHA1 (LDAP)', 'confidence': 90})

    # Deduplicate by algorithm name, keep highest confidence / 去重保留最高置信度
    seen = {}
    for r in results:
        algo = r['algorithm']
        if algo not in seen or r['confidence'] > seen[algo]['confidence']:
            seen[algo] = r

    # Sort by confidence descending / 按置信度降序排序
    final = sorted(seen.values(), key=lambda x: x['confidence'], reverse=True)
    return final


# ============================================================================
# HASH COMPUTATION / 哈希计算
# ============================================================================

def hash_string(text: str, algorithm: str = 'sha256') -> str:
    """计算字符串哈希 / Compute hash of a string

    Supported algorithms: md5, sha1, sha224, sha256, sha384, sha512, ntlm
    """
    if algorithm.lower() == 'ntlm':
        return hashlib.new('md4', text.encode('utf-16-le')).hexdigest().upper()
    h = hashlib.new(algorithm.lower())
    h.update(text.encode())
    return h.hexdigest()


# ============================================================================
# DICTIONARY ATTACK ENGINE / 字典攻击引擎
# ============================================================================

def auto_detect_hash_algorithm(hash_value: str) -> str:
    """根据哈希值特征自动检测算法 / Auto-detect hash algorithm from hash value"""
    hs = hash_value.strip()
    length = len(hs)

    # Check prefix-based algorithms first / 优先检查前缀型算法
    if hs.startswith('$2b$') or hs.startswith('$2a$') or hs.startswith('$2y$'):
        return 'bcrypt'
    if hs.startswith('$argon2'):
        return 'argon2'
    if hs.startswith('{SSHA}'):
        return 'ssha'
    if hs.startswith('$6$'):
        return 'sha512_crypt'
    if hs.startswith('$5$'):
        return 'sha256_crypt'
    if hs.startswith('*'):
        return 'mysql5'
    if hs.startswith('{MD5}'):
        return 'md5'

    # Check hex strings by length / 按长度判断十六进制字符串
    if hs.isupper() and len(hs) == 32 and all(c in '0123456789ABCDEF' for c in hs):
        return 'ntlm'

    hex_pattern = re.match(r'^[a-fA-F0-9]+$', hs)
    if not hex_pattern:
        return 'unknown'

    length_map = {
        32: 'md5',
        40: 'sha1',
        56: 'sha224',
        64: 'sha256',
        96: 'sha384',
        128: 'sha512',
    }
    return length_map.get(length, 'unknown')


def dictionary_attack(hash_value: str, wordlist_path: str,
                      algorithm: Optional[str] = None,
                      threads: int = 4,
                      verbose: bool = True) -> Optional[str]:
    """字典攻击：从字典文件逐行读取并比对哈希 / Dictionary attack engine

    Args:
        hash_value: Target hash value to crack / 目标哈希值
        wordlist_path: Path to wordlist file / 字典文件路径
        algorithm: Hash algorithm (auto-detect if None) / 哈希算法（None=自动检测）
        threads: Number of parallel threads / 并行线程数
        verbose: Print progress / 是否打印进度

    Returns:
        Found plaintext password, or None if not found / 找到的明文密码，未找到返回None
    """
    if not os.path.exists(wordlist_path):
        print(f"[!] 字典文件不存在 / Wordlist not found: {wordlist_path}")
        return None

    # Detect algorithm / 检测算法
    if algorithm is None or algorithm == 'auto':
        algorithm = auto_detect_hash_algorithm(hash_value)
        if verbose:
            print(f"[*] 自动检测算法 / Auto-detected algorithm: {algorithm}")

    if algorithm == 'unknown':
        print(f"[!] 无法识别哈希类型 / Cannot identify hash type: {hash_value[:20]}...")
        return None

    # Read all words from file / 读取字典文件
    with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
        passwords = [line.rstrip('\n\r') for line in f]

    total = len(passwords)
    if verbose:
        print(f"[*] 字典大小 / Wordlist size: {total} 条")
        print(f"[*] 目标哈希 / Target hash: {hash_value}")
        print(f"[*] 算法 / Algorithm: {algorithm}")
        print(f"[*] 线程数 / Threads: {threads}")
        print(f"[*] 开始攻击 / Starting attack...\n")

    found = None
    lock = threading.Lock()
    counter = 0
    start_time = time.time()

    def try_password(password: str) -> Optional[str]:
        nonlocal counter
        try:
            computed = hash_string(password, algorithm).upper()
            if computed == hash_value.upper():
                return password
        except Exception:
            pass

        with lock:
            counter += 1
            if verbose and counter % 1000 == 0:
                elapsed = time.time() - start_time
                rate = counter / elapsed if elapsed > 0 else 0
                pct = (counter / total) * 100
                print(f"[*] 进度 / Progress: {counter}/{total} ({pct:.1f}%) | "
                      f"速度 / Rate: {rate:.0f} 词/秒 | 耗时 / Elapsed: {elapsed:.1f}s")
        return None

    # Thread pool execution / 线程池执行
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(try_password, pwd): pwd for pwd in passwords}

        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                found = result
                # Cancel remaining tasks / 取消剩余任务
                for f in futures:
                    f.cancel()
                break

    elapsed = time.time() - start_time
    if verbose:
        if found:
            print(f"\n[+] 成功破解 / CRACKED! 密码 / Password: {found}")
            print(f"[+] 耗时 / Time: {elapsed:.2f}s")
        else:
            print(f"\n[-] 未找到匹配密码 / No match found")
            print(f"[-] 共尝试 / Total attempts: {counter} | 耗时 / Time: {elapsed:.2f}s")

    return found


# ============================================================================
# WORDLIST GENERATOR / 字典生成器
# ============================================================================

def generate_wordlist(pattern: str, output_file: str, use_rules: bool = False,
                      selected_rules: Optional[List[str]] = None):
    """基于模式和规则生成字典 / Generate wordlist from pattern and rules

    Args:
        pattern: Base word / 基础词
        output_file: Output file path / 输出文件路径
        use_rules: Apply hashcat-style mutation rules / 应用变形规则
        selected_rules: Specific rules to apply (None = all) / 指定规则
    """
    words = set()

    if use_rules:
        # Use hashcat-style rule engine / 使用规则引擎
        mutations = apply_rules(pattern, selected_rules)
        words.update(mutations)
    else:
        # Original behavior: basic variations / 原始行为：基础变形
        words.add(pattern)

        # Common suffixes / 常见后缀
        for suffix in ['123', '1234', '123!', '!', '@', '#', '2024', '2025', '2026']:
            words.add(pattern + suffix)

        # Capitalize / 首字母大写
        words.add(pattern.capitalize())
        words.add(pattern.upper())

        # Common leet substitutions / 常见 Leet 替换
        leet_map = {
            'a': ['@', '4'], 'e': ['3'], 'i': ['1', '!'],
            'o': ['0'], 's': ['5', '$'], 't': ['7'],
        }
        for old_chars, replacements in leet_map.items():
            if old_chars in pattern:
                for new_char in replacements:
                    words.add(pattern.replace(old_chars, new_char))

    # Write to file / 写入文件
    with open(output_file, 'w', encoding='utf-8') as f:
        for w in sorted(words):
            f.write(w + '\n')

    print(f"[*] 已生成 {len(words)} 个词到 / Generated {len(words)} words to: {output_file}")


# ============================================================================
# CLI OUTPUT FORMATTER / 命令行输出格式化
# ============================================================================

def format_output(data, use_json: bool = False, title: str = ""):
    """格式化输出（文本或 JSON）/ Format output as text or JSON"""
    if use_json:
        return json.dumps(data, ensure_ascii=False, indent=2)
    else:
        return None  # Caller renders text


# ============================================================================
# MAIN CLI / 主命令行入口
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description='Password Cracking & Strength Analysis Tools / 密码破解与强度分析工具集',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例 / Examples:
  python password_toolkit.py analyze -p "MyP@ssw0rd!"
  python password_toolkit.py analyze -p "MyP@ssw0rd!" --json
  python password_toolkit.py hash -p "admin" -a md5
  python password_toolkit.py hash -p "admin" -a md5 --json
  python password_toolkit.py wordlist -w "hello" -o wordlist.txt
  python password_toolkit.py wordlist -w "hello" -o wordlist.txt --rules
  python password_toolkit.py wordlist -w "hello" -o wordlist.txt --rules --rule reverse --rule leet_basic
  python password_toolkit.py crack -i "5d41402abc4b2a76b9719d911017c592" -d rockyou.txt -a md5 -t 8
  python password_toolkit.py crack -i "5d41402abc4b2a76b9719d911017c592" -d rockyou.txt -t 8
  python password_toolkit.py identify "5d41402abc4b2a76b9719d911017c592"
  python password_toolkit.py identify "5d41402abc4b2a76b9719d911017c592" --json
  python password_toolkit.py policy -p "MyP@ssw0rd!"
  python password_toolkit.py policy -p "MyP@ssw0rd!" --json
  python password_toolkit.py policy -p "weak" --min-length 8 --json
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令 / Sub-commands')

    # === analyze / 密码分析 ===
    analyze_parser = subparsers.add_parser('analyze', help='分析密码强度 / Analyze password strength')
    analyze_parser.add_argument('-p', '--password', required=True, help='待分析的密码 / Password to analyze')
    analyze_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')

    # === hash / 哈希计算 ===
    hash_parser = subparsers.add_parser('hash', help='计算密码哈希 / Compute password hash')
    hash_parser.add_argument('-p', '--password', required=True, help='输入密码 / Input password')
    hash_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')
    hash_parser.add_argument('-a', '--algorithm', default='sha256',
                             choices=['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'ntlm'],
                             help='哈希算法 / Hash algorithm (默认/Default: sha256)')

    # === wordlist / 字典生成 ===
    wordlist_parser = subparsers.add_parser('wordlist', help='生成密码字典 / Generate password wordlist')
    wordlist_parser.add_argument('-w', '--word', required=True, help='基础词 / Base word')
    wordlist_parser.add_argument('-o', '--output', default='wordlist.txt', help='输出文件 / Output file')
    wordlist_parser.add_argument('--rules', action='store_true',
                                 help='应用 Hashcat 风格变形规则 / Apply hashcat-style mutation rules')
    wordlist_parser.add_argument('--rule', dest='selected_rules', action='append',
                                 help='指定规则名称（可重复）/ Specific rule name (repeatable)')
    wordlist_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')

    # === crack / 字典攻击 ===
    crack_parser = subparsers.add_parser('crack', help='字典攻击 / Dictionary attack')
    crack_parser.add_argument('-i', '--hash', required=True, help='目标哈希值 / Target hash value')
    crack_parser.add_argument('-d', '--wordlist', required=True, help='字典文件路径 / Wordlist file path')
    crack_parser.add_argument('-a', '--algorithm', default=None,
                              help='哈希算法（自动检测则留空）/ Hash algorithm (leave empty for auto-detect)')
    crack_parser.add_argument('-t', '--threads', type=int, default=4,
                              help='并行线程数 / Number of threads (默认/Default: 4)')
    crack_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')

    # === identify / 哈希识别 ===
    identify_parser = subparsers.add_parser('identify', help='识别哈希算法类型 / Identify hash algorithm type')
    identify_parser.add_argument('hash', help='哈希值 / Hash value to identify')
    identify_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')

    # === policy / 密码策略检查 ===
    policy_parser = subparsers.add_parser('policy', help='检查密码策略合规性 / Check password policy compliance')
    policy_parser.add_argument('-p', '--password', required=True, help='待检查的密码 / Password to check')
    policy_parser.add_argument('--min-length', type=int, default=8,
                               help='最小长度要求 / Minimum length (默认/Default: 8)')
    policy_parser.add_argument('--min-length-strict', type=int, default=12,
                               help='严格最小长度 / Strict minimum length (默认/Default: 12)')
    policy_parser.add_argument('--no-upper', dest='require_upper', action='store_false',
                               help='不要求大写字母 / Don\'t require uppercase')
    policy_parser.add_argument('--no-lower', dest='require_lower', action='store_false',
                               help='不要求小写字母 / Don\'t require lowercase')
    policy_parser.add_argument('--no-digit', dest='require_digit', action='store_false',
                               help='不要求数字 / Don\'t require digit')
    policy_parser.add_argument('--no-special', dest='require_special', action='store_false',
                               help='不要求特殊字符 / Don\'t require special char')
    policy_parser.add_argument('--json', action='store_true', dest='use_json', help='输出 JSON 格式 / Output in JSON format')

    # Parse known args first to support --json both before and after subcommand
    try:
        args = parser.parse_args()
    except SystemExit:
        sys.exit(1)

    # Get use_json from namespace — works whether --json was on parser or subparser
    use_json = getattr(args, 'use_json', False)

    if args.command == 'analyze':
        result = PasswordStrengthChecker.analyze(args.password)
        if use_json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"\n{'='*50}")
            print(f"  密码强度分析报告 / Password Strength Analysis")
            print(f"{'='*50}")
            print(f"  密码长度 / Length:       {result['length']}")
            print(f"  信息熵 / Entropy:         {result['entropy']} bits")
            print(f"  字符类型 / Char types:    {result['char_types']} "
                  f"(小写/Lower:{result['has_lower']} 大写/Upper:{result['has_upper']} "
                  f"数字/Digit:{result['has_digit']} 特殊/Special:{result['has_special']})")
            print(f"  常见密码 / Common:        {'是/Yes ⚠️' if result['is_common'] else '否/No'}")
            print(f"  键盘序列 / Keyboard:      {'是/Yes ⚠️' if result['is_keyboard'] else '否/No'}")
            print(f"  连续字符 / Sequential:     {'是/Yes ⚠️' if result['is_sequential'] else '否/No'}")
            print(f"  暴力破解 / Brute-force:   约/About {result['crack_time']}")
            print(f"  安全评分 / Score:          {result['score']}/100")
            print(f"  安全等级 / Level:          {result['level']}")
            print(f"{'='*50}\n")

    elif args.command == 'hash':
        result = hash_string(args.password, args.algorithm)
        additional = {}
        try:
            additional['sha1_double'] = hashlib.sha1(hashlib.sha1(args.password.encode()).digest()).hexdigest()
        except Exception:
            pass
        try:
            additional['ntlm'] = hashlib.new('md4', args.password.encode('utf-16-le')).hexdigest()
        except Exception:
            pass

        if use_json:
            output = {
                'algorithm': args.algorithm.upper(),
                'hash': result,
                'additional': additional,
            }
            print(json.dumps(output, ensure_ascii=False, indent=2))
        else:
            print(f"\n  [{args.algorithm.upper()}] {result}\n")
            if 'sha1_double' in additional:
                print(f"  [MySQL5]  {additional['sha1_double']}")
            if 'ntlm' in additional:
                print(f"  [NTLM]    {additional['ntlm']}")
            print()

    elif args.command == 'wordlist':
        generate_wordlist(
            pattern=args.word,
            output_file=args.output,
            use_rules=args.rules,
            selected_rules=args.selected_rules,
        )

    elif args.command == 'crack':
        algo = args.algorithm if args.algorithm else 'auto'
        if use_json:
            # For JSON mode, capture output silently and return result
            result = dictionary_attack(
                hash_value=args.hash,
                wordlist_path=args.wordlist,
                algorithm=algo,
                threads=args.threads,
                verbose=False,
            )
            output = {
                'cracked': result is not None,
                'password': result,
                'hash': args.hash,
                'algorithm': algo,
                'wordlist': args.wordlist,
            }
            print(json.dumps(output, ensure_ascii=False, indent=2))
        else:
            dictionary_attack(
                hash_value=args.hash,
                wordlist_path=args.wordlist,
                algorithm=algo,
                threads=args.threads,
                verbose=True,
            )

    elif args.command == 'identify':
        results = identify_hash(args.hash)
        if use_json:
            print(json.dumps(results, ensure_ascii=False, indent=2))
        else:
            print(f"\n{'='*50}")
            print(f"  哈希类型识别 / Hash Identification")
            print(f"{'='*50}")
            print(f"  哈希值 / Hash: {args.hash}")
            print(f"  长度 / Length:  {len(args.hash)}")
            print(f"{'='*50}")
            if results:
                print(f"  {'算法 / Algorithm':<20} {'置信度 / Confidence':<15}")
                print(f"  {'-'*35}")
                for r in results:
                    bar = '█' * (r['confidence'] // 10) + '░' * (10 - r['confidence'] // 10)
                    print(f"  {r['algorithm']:<20} {r['confidence']:<5}% {bar}")
            else:
                print(f"  未识别 / Unknown hash type")
            print(f"{'='*50}\n")

    elif args.command == 'policy':
        result = PasswordPolicyChecker.check(
            password=args.password,
            min_length=args.min_length,
            min_length_strict=args.min_length_strict,
            require_upper=args.require_upper,
            require_lower=args.require_lower,
            require_digit=args.require_digit,
            require_special=args.require_special,
        )
        if use_json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            status = "✅ 通过 / PASS" if result['passed'] else "❌ 未通过 / FAIL"
            print(f"\n{'='*50}")
            print(f"  密码策略合规检查 / Policy Compliance Check")
            print(f"{'='*50}")
            print(f"  密码 / Password:  {'*' * len(args.password)}")
            print(f"  结果 / Result:     {status}")
            print(f"  评分 / Score:      {result['score']}/10")
            if result['violations']:
                print(f"  违规项 / Violations ({result['violation_count']}):")
                for v in result['violations']:
                    print(f"    ❌ {v}")
            print(f"{'='*50}\n")

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
