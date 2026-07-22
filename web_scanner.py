#!/usr/bin/env python3
"""
Web Security Scanner - Web 安全扫描器
支持:
  - SQL 注入检测 (GET/POST)
  - XSS 跨站脚本检测 (GET/POST)
  - JSON 注入检测
  - 目录/文件暴力发现
  - 敏感信息泄露检测
  - CMS 指纹识别
  - WAF 检测
  - 结构化 JSON/文本输出
"""

import requests
import argparse
import sys
import re
import time
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, quote
from typing import List, Dict, Set, Optional, Any

# 尝试导入 BeautifulSoup (可选)
try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False


# ============================================================
# CMS 指纹签名数据库
# ============================================================
CMS_FINGERPRINTS: Dict[str, Dict[str, Any]] = {
    'WordPress': {
        'urls': ['/wp-admin/', '/wp-content/', '/wp-includes/', '/wp-json/',
                 '/xmlrpc.php', '/wp-login.php', '/wp-load.php'],
        'body': [r'wp-content', r'wp-includes', r'WordPress', r'wp-json',
                 r'generator\s*=\s*"WordPress'],
        'headers': [('x-powered-by', r'WordPress'), ('link', r'wp-json')],
        'cookies': ['wordpress_', 'wp-settings-'],
    },
    'Drupal': {
        'urls': ['/sites/default/', '/core/misc/drupal.js', '/CHANGELOG.txt',
                 '/user/login', '/node/', '/misc/drupal.js'],
        'body': [r'Drupal\.settings', r'Drupal\.ajax', r'Drupal\.Core',
                 r'generator\s*=\s*"Drupal', r'core\/misc\/drupal\.js'],
        'headers': [('x-drupal', r'.*'), ('x-generator', r'Drupal')],
        'cookies': ['Drupal.'],
    },
    'Joomla': {
        'urls': ['/administrator/', '/components/com_content/',
                 '/templates/', '/modules/', '/index.php?option=com_'],
        'body': [r'Joomla!', r'joomla\.', r'com_content', r'com_modules',
                 r'generator\s*=\s*"Joomla'],
        'headers': [('x-content-encoded-by', r'Joomla'),
                    ('x-generator', r'Joomla')],
        'cookies': [],
    },
    'Apache Tomcat': {
        'urls': ['/manager/html', '/manager/status', '/examples/'],
        'body': [r'Apache Tomcat', r'Tomcat Manager', r'Catalina'],
        'headers': [('server', r'Apache-Coyote|Tomcat'),
                    ('x-powered-by', r'Tomcat')],
        'cookies': ['JSESSIONID'],
    },
    'Jenkins': {
        'urls': ['/login', '/login?from=%2F', '/api/json', '/script'],
        'body': [r'Jenkins', r'hudson', r'Jenkins CI',
                 r'\\/plugin\\/', r'\\/static\\/\\d+\\//'],
        'headers': [('x-jenkins', r'.*'), ('x-hudson', r'.*')],
        'cookies': ['JSESSIONID.\S*jenkins'],
    },
    'Django': {
        'urls': ['/admin/', '/admin/login/', '/static/admin/'],
        'body': [r'csrfmiddlewaretoken', r'django\.csrf', r'__admin_icons__',
                 r'Django', r'var django ='],
        'headers': [('server', r'WSGIServer|Django|gunicorn'),
                    ('x-frame-options', r'DENY|SAMEORIGIN')],
        'cookies': ['csrftoken', 'sessionid'],
    },
    'Laravel': {
        'urls': ['/artisan', '/storage/', '/public/storage/'],
        'body': [r'Laravel', r'Powered by Laravel', r'csrf-token',
                 r'__CREATED_BY_LARAVEL__'],
        'headers': [('x-powered-by', r'Laravel'),
                    ('set-cookie', r'laravel_session'),
                    ('set-cookie', r'XSRF-TOKEN')],
        'cookies': ['laravel_session', 'XSRF-TOKEN'],
    },
    'Spring Boot': {
        'urls': ['/actuator/health', '/actuator/info', '/actuator/',
                 '/error', '/swagger-ui.html', '/api/swagger-ui.html'],
        'body': [r'Whitelabel Error Page', r'Spring Boot', r'Spring',
                 r'_csrf', r'org\.springframework'],
        'headers': [('server', r'Spring'), ('x-application-context', r'.*')],
        'cookies': [],
    },
    'Nginx': {
        'urls': [],
        'body': [r'nginx/'],
        'headers': [('server', r'nginx')],
        'cookies': [],
    },
    'Apache HTTP Server': {
        'urls': ['/server-status', '/server-info', '/icons/README'],
        'body': [r'Apache/'],
        'headers': [('server', r'Apache(?!Tomcat)(?!-Coyote)'),
                    ('x-powered-by', r'PHP/\S+')],
        'cookies': [],
    },
    'Microsoft IIS': {
        'urls': ['/iisstart.htm', '/aspnet_client/'],
        'body': [r'IIS', r'ASP\.NET'],
        'headers': [('server', r'Microsoft-IIS'),
                    ('x-powered-by', r'ASP\.NET'),
                    ('x-aspnet-version', r'.*')],
        'cookies': ['ASP.NET_SessionId'],
    },
    'GitLab': {
        'urls': ['/explore', '/users/sign_in', '/help', '/api/v4/'],
        'body': [r'GitLab', r'gitlab', r'register_divider',
                 r'new_session_form'],
        'headers': [('set-cookie', r'_gitlab_session')],
        'cookies': ['_gitlab_session'],
    },
}

# ============================================================
# WAF 签名数据库
# ============================================================
WAF_SIGNATURES: Dict[str, Dict[str, Any]] = {
    'CloudFlare': {
        'headers': [('cf-ray', r'.*'), ('server', r'cloudflare')],
        'body': [r'Attention Required!.*Cloudflare', r'cf-error-details'],
        'status_malicious': [403, 503],
    },
    'AWS WAF (Amazon)': {
        'headers': [('x-amzn-requestid', r'.*'), ('x-amzn-errortype', r'.*')],
        'body': [r'Request blocked', r'403 Forbidden.*AWS'],
        'status_malicious': [403],
    },
    'ModSecurity': {
        'headers': [('x-mod-security', r'.*'), ('x-sucuri-id', r'.*')],
        'body': [r'ModSecurity', r'Not Acceptable',
                 r'This error was generated by Mod_Security'],
        'status_malicious': [403, 406, 500],
    },
    'F5 BIG-IP ASM': {
        'headers': [('set-cookie', r'BigIP|TS\w{4,}'),
                     ('x-asm-version', r'.*'),
                     ('x-wa-version', r'.*')],
        'body': [r'The requested URL was rejected',
                 r'Support ID.*TS|F5'],
        'status_malicious': [403],
    },
    'FortiWeb': {
        'headers': [('set-cookie', r'FortiWeb'), ('x-fortiweb-id', r'.*')],
        'body': [r'FortiWeb', r'fortiweb.*blocked'],
        'status_malicious': [403, 406],
    },
    'Imperva (Incapsula)': {
        'headers': [('x-cdn', r'Incapsula'), ('x-iinfo', r'.*'),
                    ('set-cookie', r'incap_ses|visid_incap')],
        'body': [r'Incapsula', r'Imperva', r'_Incapsula_Resource'],
        'status_malicious': [403, 509],
    },
    'Sucuri': {
        'headers': [('x-sucuri-cache', r'.*'), ('x-sucuri-id', r'.*'),
                    ('x-sucuri-block', r'.*')],
        'body': [r'Sucuri.*Firewall', r'cloudproxy@sucuri\.net'],
        'status_malicious': [403],
    },
    'Akamai': {
        'headers': [('server', r'akamaiGHost|AkamaiGHost'),
                    ('x-akamai-*', r'.*')],
        'body': [r'Akamai.*blocked', r'Reference.*#\d+.*Akamai'],
        'status_malicious': [403],
    },
    'Barracuda': {
        'headers': [('set-cookie', r'barra_counter_session'),
                    ('x-bw-tag', r'.*')],
        'body': [r'Barracuda.*Blocked', r'BLOCKED.*Barracuda'],
        'status_malicious': [403],
    },
}

# ============================================================
# SQL 注入载荷
# ============================================================
SQLI_PAYLOADS = [
    # 错误型
    "'", '"', '`',
    "1' OR '1'='1", "1\" OR \"1\"=\"1",
    "1' OR 1=1--", "1\" OR 1=1--",
    "1' AND 1=1--", "1' AND 1=0--",
    # Union 型
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL,NULL,NULL--",
    # 数据库指纹
    "' OR 1=1 --", "' OR 'a'='a' --",
    # 堆叠查询
    "'; SELECT SLEEP(5)--",
    "'; WAITFOR DELAY '0:0:5'--",
    # 布尔盲注
    "1' AND '1'='1", "1' AND '1'='2",
    # 盲注 sleep
    "' OR SLEEP(5)--", "\" OR SLEEP(5)--",
    "' OR pg_sleep(5)--", "\" OR pg_sleep(5)--",
]

# SQL 错误特征
SQLI_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"MySQLSyntaxErrorException",
    r"valid MySQL result", r"PostgreSQL.*ERROR", r"Warning.*\Wpg_\S+",
    r"Oracle error", r"ORA-\d{5}", r"Microsoft OLE DB.*SQL Server",
    r"Unclosed quotation mark", r"SQLite/JDBCDriver", r"SQLite\.Exception",
    r"System\.Data\.SqlClient\.SqlException", r"Unclosed quotation mark after",
    r"'(''|')' is not recognized", r"near \"\S+\": syntax error",
    r"column .* does not exist", r"ADODB\.Field error",
    r"Microsoft JET Database Engine error", r"odbc_exec\(\)",
    r"DB2 SQL error", r"Dynamic SQL Error",
    r"Syntax error.*string", r"Syntax error.*in query expression",
    r"Division by zero.*SQL", r"Data type mismatch",
]


# ============================================================
# XSS 检测载荷
# ============================================================
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror='alert(1)'>",
    "<svg onload='alert(1)'>",
    "javascript:alert(1)",
    "'><script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "';alert(1);//",
    "<body onload=alert(1)>",
    "<input autofocus onfocus=alert(1)>",
    "<details open ontoggle=alert(1)>",
    "<script>prompt(1)</script>",
    "<script>confirm(1)</script>",
    "<marquee onstart=alert(1)>",
    "<div/onmouseover='alert(1)'>test</div>",
]

# ============================================================
# JSON 注入载荷
# ============================================================
JSON_INJECTION_PAYLOADS = [
    # JSON 注入 / NoSQL 注入
    '{"$ne": null}', '{"$gt": ""}', '{"$where": "1==1"}',
    '{"username": {"$ne": null}, "password": {"$ne": null}}',
    '{"$or": []}', '{"$where": "sleep(5000)"}',
    # JSON 原型污染
    '{"__proto__": {"admin": true}}',
    '{"constructor": {"prototype": {"admin": true}}}',
    # SQL 注入 via JSON
    '{"query": "1\' OR 1=1--"}',
    '{"query": "1\" OR 1=1--"}',
]

# ============================================================
# 常见目录/路径 (扩展)
# ============================================================
COMMON_PATHS = [
    # --- 基础路径 ---
    'admin/', 'login/', 'wp-admin/', 'phpmyadmin/', '.git/HEAD',
    '.env', '.git/config', 'backup/', 'backups/', '.svn/entries',
    'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'config.php',
    'admin.php', 'wp-config.php', '.DS_Store', 'phpinfo.php',
    'info.php', 'test.php', 'debug/', '.well-known/security.txt',
    '.htaccess', 'server-status', 'server-info',
    'api/', 'api/v1/', 'swagger/', 'swagger-ui.html',
    'actuator/health', 'actuator/info', 'api-docs', 'v2/api-docs',
    '.gitignore', 'README.md', 'CHANGELOG.md', 'package.json',
    'composer.json', 'Gemfile', 'Dockerfile', 'docker-compose.yml',
    'web.config', 'WEB-INF/web.xml', 'META-INF/MANIFEST.MF',
    'console/', 'manager/html', 'jmx-console/', 'invoker/JMXInvokerServlet',

    # --- 备份文件 ---
    'config.php.bak', 'config.php~', 'config.php.save', 'config.php.old',
    'config.php.swp', 'config.php.tar.gz', 'config.php.zip',
    'config.php.sql', 'index.php.bak', 'index.php~', 'index.php.old',
    'index.php.save', 'index.php.swp', 'db.sql', 'database.sql',
    'wp-config.php.bak', 'wp-config.php~', 'wp-config.php.old',
    'wp-config.php.save', 'wp-config.php.swp', 'backup.sql', 'dump.sql',

    # --- 配置文件泄露 ---
    'config.yml', 'config.yaml', 'config.json', 'config.xml',
    'settings.py', 'settings.py.bak', 'application.properties',
    'application.yml', 'application.yaml', 'application.json',
    'log4j.properties', 'log4j2.xml', 'logging.properties',
    'database.yml', 'database.yaml', 'database.json',
    'credentials.json', 'credentials.xml', 'aws.yml', 'aws.json',
    '.npmrc', '.dockercfg', 'docker-config.json',

    # --- 版本控制 ---
    '.git/logs/HEAD', '.git/refs/heads/master',
    '.svn/entries', '.svn/wc.db',
    '.hg/store', '.hg/dirstate',
    '.git/config', '.git/HEAD', '.git/index',
    'CVS/Entries', 'CVS/Root',

    # --- 云元数据 ---
    'latest/meta-data/', 'metadata/instance',
    'computeMetadata/v1/', 'metadata/v1/',
    '2018-10-01/meta-data/', '2016-09-02/meta-data/',

    # --- 管理后台 ---
    'cpanel/', 'webmail/', 'phpMyAdmin/', 'pma/', 'adminer.php',
    'administrator/', 'manager/', 'management/',
    'panel/', 'dashboard/', 'cms/', 'backend/',
    'user/login', 'user/register', 'password/reset',
    'admin/panel/', 'admin/dashboard/', 'admin/login/',

    # --- API 文档 ---
    'swagger-resources', 'swagger.json', 'swagger.yaml',
    'openapi.json', 'openapi.yaml',
    'graphql', 'graphiql', 'graphql/console/',
    'api/docs', 'api/swagger', 'api/graphql',
    'v3/api-docs', 'v2/api-docs/swagger.json',
    'api/swagger.json', 'api/openapi.json',

    # --- 调试端点 ---
    'debug/default', 'debug/', 'debug/console',
    'actuator/env', 'actuator/mappings', 'actuator/heapdump',
    'actuator/threaddump', 'actuator/dump', 'actuator/beans',
    'actuator/configprops', 'actuator/metrics', 'actuator/prometheus',
    'actuator/logfile', 'actuator/loggers',
    '.env.bak', '.env.prod', '.env.dev', '.env.local',

    # --- Shell / Webshell ---
    'cmd.aspx', 'shell.aspx', 'cmd.php', 'b374k.php', 'c99.php',
    'r57.php', 'webshell.php', 'shell.php', 'shell.jsp',
    'cmd.jsp', 'cmd.asp', 'shell.asp', 'backdoor.php',
    'uploads/shell.php', 'images/shell.php',
    'admin/cmd.php', 'admin/shell.php',
]


class WebSecurityScanner:
    """Web 安全扫描引擎"""

    def __init__(self, base_url: str, timeout: int = 10,
                 threads: int = 10, verbose: bool = False):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers['User-Agent'] = (
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
            'AppleWebKit/537.36 (KHTML, like Gecko) '
            'Chrome/120.0.0.0 Safari/537.36'
        )
        self.session.headers['Accept'] = (
            'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        )
        self.session.headers['Accept-Language'] = 'zh-CN,zh;q=0.9,en;q=0.8'
        self.findings: List[Dict] = []

    # -----------------------------------------------------------------
    # 工具方法
    # -----------------------------------------------------------------

    def log(self, level: str, msg: str):
        """输出带前缀的日志"""
        prefix = {'info': '[*]', 'found': '[+]', 'error': '[!]', 'debug': '[D]'}
        print(f"  {prefix.get(level, '[*]')} {msg}")

    def _finding(self, type_: str, severity: str, description: str,
                 evidence: str = '', remediation: str = '',
                 **extra) -> Dict:
        """创建一个标准化的发现记录"""
        return {
            'type': type_,
            'severity': severity,
            'description': description,
            'evidence': evidence,
            'remediation': remediation,
            **extra,
        }

    def _get(self, url: str, params: dict = None) -> Optional[requests.Response]:
        """发送 GET 请求，返回 Response 或 None"""
        try:
            return self.session.get(url, params=params,
                                    timeout=self.timeout,
                                    allow_redirects=True,
                                    verify=False)
        except requests.RequestException as e:
            if self.verbose:
                self.log('debug', f"请求失败 {url}: {e}")
            return None

    def _post(self, url: str, data: dict = None,
              json_data: Any = None) -> Optional[requests.Response]:
        """发送 POST 请求，返回 Response 或 None"""
        try:
            return self.session.post(url, data=data, json=json_data,
                                     timeout=self.timeout,
                                     allow_redirects=False,
                                     verify=False)
        except requests.RequestException as e:
            if self.verbose:
                self.log('debug', f"POST 请求失败 {url}: {e}")
            return None

    def _extract_forms(self, url: str) -> List[Dict]:
        """从页面中提取 HTML 表单 (优先 BeautifulSoup, 回退正则)

        返回: [{'action': str, 'method': str, 'inputs': [{'name': str, 'type': str}, ...]}, ...]
        """
        forms = []
        resp = self._get(url)
        if not resp or not resp.text:
            return forms

        html = resp.text

        if BS4_AVAILABLE:
            try:
                soup = BeautifulSoup(html, 'html.parser')
                for form_tag in soup.find_all('form'):
                    action = form_tag.get('action', url)
                    method = form_tag.get('method', 'get').lower()
                    inputs = []
                    for inp in form_tag.find_all(['input', 'textarea', 'select']):
                        name = inp.get('name')
                        if name:
                            inputs.append({
                                'name': name,
                                'type': inp.get('type', 'text'),
                            })
                    forms.append({
                        'action': urljoin(url, action),
                        'method': method,
                        'inputs': inputs,
                    })
                return forms
            except Exception:
                pass  # 回退到正则

        # 正则回退方案
        form_pattern = re.compile(
            r'<form[^>]*?action=["\']([^"\']*)["\']?[^>]*>(.*?)</form>',
            re.IGNORECASE | re.DOTALL
        )
        input_pattern = re.compile(
            r'<input[^>]*?name=["\']([^"\']*)["\'][^>]*>',
            re.IGNORECASE
        )

        for match in form_pattern.finditer(html):
            action = match.group(1).strip()
            if not action:
                action = url
            else:
                action = urljoin(url, action)
            inner = match.group(2)
            inputs = []
            for inp_match in input_pattern.finditer(inner):
                name = inp_match.group(1)
                inputs.append({'name': name, 'type': 'text'})
            forms.append({
                'action': action,
                'method': 'post',
                'inputs': inputs,
            })

        return forms

    # -----------------------------------------------------------------
    # SQL 注入检测 (GET)
    # -----------------------------------------------------------------

    def scan_sqli_url(self, url: str) -> List[Dict]:
        """检测 URL 参数中的 SQL 注入"""
        results = []
        parsed = urlparse(url)
        if not parsed.query:
            return results

        params = parse_qs(parsed.query, keep_blank_values=True)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        for param_name in params:
            for payload in SQLI_PAYLOADS[:8]:  # 限制载荷数量
                test_params = {k: v[0] for k, v in params.items()}
                test_params[param_name] = payload
                test_url = f"{base_url}?{urlencode(test_params)}"

                resp = self._get(test_url)
                if not resp:
                    continue

                content = resp.text[:5000]
                for pattern in SQLI_ERROR_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        results.append(self._finding(
                            type_='SQL Injection (Error-Based / GET)',
                            severity='critical',
                            description=f"URL 参数 {param_name} 存在错误型 SQL 注入漏洞",
                            evidence=f"匹配错误模式: {pattern} | Payload: {payload} | URL: {test_url}",
                            remediation='使用参数化查询(Prepared Statement)或ORM框架; '
                                        '对用户输入进行严格过滤与白名单校验',
                            param=param_name, payload=payload, url=test_url,
                        ))
                        break

                # 时间盲注检测 (响应时间异常)
                resp_time = resp.elapsed.total_seconds()
                if resp_time > 4.5 and any(kw in payload.lower() for kw in ('sleep', 'delay', 'waitfor')):
                    results.append(self._finding(
                        type_='SQL Injection (Time-Based Blind / GET)',
                        severity='critical',
                        description=f"URL 参数 {param_name} 存在时间型盲 SQL 注入漏洞",
                        evidence=f"响应时间: {resp_time:.2f}s | Payload: {payload} | URL: {test_url}",
                        remediation='使用参数化查询; 设置合理的数据库连接超时; 部署 WAF 防护',
                        param=param_name, payload=payload, url=test_url,
                    ))

        return results

    # -----------------------------------------------------------------
    # SQL 注入检测 (POST)
    # -----------------------------------------------------------------

    def scan_sqli_post(self, url: str) -> List[Dict]:
        """通过自动发现 HTML 表单, 检测 POST SQL 注入

        自动从目标页面提取表单, 对每个文本/搜索类输入框注入 SQL 载荷进行测试。
        """
        results = []
        forms = self._extract_forms(url)
        if not forms:
            return results

        if self.verbose:
            self.log('debug', f"发现 {len(forms)} 个表单用于 POST SQLi 检测")

        for form in forms:
            if form['method'] != 'post':
                continue
            action_url = form['action']
            text_inputs = [inp for inp in form['inputs']
                          if inp['type'] in ('text', 'search', 'email',
                                             'password', 'url', 'number', '')]
            if not text_inputs:
                continue

            for inp in text_inputs:
                for payload in SQLI_PAYLOADS[:6]:
                    test_data = {}
                    for other in form['inputs']:
                        test_data[other['name']] = 'test'
                    test_data[inp['name']] = payload

                    resp = self._post(action_url, data=test_data)
                    if not resp:
                        continue

                    content = resp.text[:5000]
                    for pattern in SQLI_ERROR_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            results.append(self._finding(
                                type_='SQL Injection (Error-Based / POST)',
                                severity='critical',
                                description=f"表单字段 {inp['name']} 存在 POST SQL 注入漏洞",
                                evidence=f"匹配错误模式: {pattern} | Payload: {payload} | 表单: {action_url}",
                                remediation='使用参数化查询; 对 POST 数据同样进行输入过滤',
                                param=inp['name'], payload=payload, url=action_url,
                            ))
                            break

                    # 时间盲注
                    resp_time = resp.elapsed.total_seconds()
                    if resp_time > 4.5 and any(kw in payload.lower() for kw in ('sleep', 'delay')):
                        results.append(self._finding(
                            type_='SQL Injection (Time-Based Blind / POST)',
                            severity='critical',
                            description=f"表单字段 {inp['name']} 存在 POST 时间型盲 SQL 注入",
                            evidence=f"响应时间: {resp_time:.2f}s | Payload: {payload}",
                            remediation='使用参数化查询; 部署 WAF 防护',
                            param=inp['name'], payload=payload, url=action_url,
                        ))

        return results

    # -----------------------------------------------------------------
    # XSS 检测 (GET)
    # -----------------------------------------------------------------

    def scan_xss(self, url: str) -> List[Dict]:
        """检测 XSS 跨站脚本 (GET 参数)"""
        results = []
        parsed = urlparse(url)
        if not parsed.query:
            return results

        params = parse_qs(parsed.query, keep_blank_values=True)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        for param_name in params:
            for payload in XSS_PAYLOADS[:5]:
                test_params = {k: v[0] for k, v in params.items()}
                test_params[param_name] = payload
                test_url = f"{base_url}?{urlencode(test_params)}"

                resp = self._get(test_url)
                if not resp:
                    continue

                # 检查载荷是否被反射
                if payload in resp.text:
                    # 进一步检查是否被转义
                    escaped = (payload.replace('<', '&lt;').replace('>', '&gt;')
                                        .replace('"', '&quot;').replace("'", '&#x27;'))
                    if escaped not in resp.text and payload in resp.text:
                        results.append(self._finding(
                            type_='XSS (Reflected / GET)',
                            severity='high',
                            description=f"URL 参数 {param_name} 存在反射型 XSS 漏洞",
                            evidence=f"Payload 未经转义反射: {payload} | URL: {test_url}",
                            remediation='对输出进行 HTML 实体编码; 使用 Content-Security-Policy 头; '
                                        '对用户输入进行白名单过滤',
                            param=param_name, payload=payload, url=test_url,
                        ))

        return results

    # -----------------------------------------------------------------
    # XSS 检测 (POST)
    # -----------------------------------------------------------------

    def scan_xss_post(self, url: str) -> List[Dict]:
        """通过自动发现 HTML 表单, 检测 POST XSS"""
        results = []
        forms = self._extract_forms(url)
        if not forms:
            return results

        if self.verbose:
            self.log('debug', f"发现 {len(forms)} 个表单用于 POST XSS 检测")

        for form in forms:
            if form['method'] != 'post':
                continue
            action_url = form['action']
            text_inputs = [inp for inp in form['inputs']
                          if inp['type'] in ('text', 'search', 'email',
                                             'password', 'url', 'number', '')]
            if not text_inputs:
                continue

            for inp in text_inputs:
                for payload in XSS_PAYLOADS[:5]:
                    test_data = {}
                    for other in form['inputs']:
                        test_data[other['name']] = 'test'
                    test_data[inp['name']] = payload

                    resp = self._post(action_url, data=test_data)
                    if not resp:
                        continue

                    if payload in resp.text:
                        escaped = (payload.replace('<', '&lt;').replace('>', '&gt;')
                                            .replace('"', '&quot;').replace("'", '&#x27;'))
                        if escaped not in resp.text and payload in resp.text:
                            results.append(self._finding(
                                type_='XSS (Reflected / POST)',
                                severity='high',
                                description=f"表单字段 {inp['name']} 存在反射型 XSS 漏洞",
                                evidence=f"Payload 未经转义反射: {payload} | 表单: {action_url}",
                                remediation='对输出进行 HTML 实体编码; 使用 CSP 头; 输入白名单校验',
                                param=inp['name'], payload=payload, url=action_url,
                            ))

        return results

    # -----------------------------------------------------------------
    # JSON 注入检测
    # -----------------------------------------------------------------

    def scan_json_injection(self, url: str) -> List[Dict]:
        """检测 JSON API 端点是否存在注入漏洞 (NoSQL/SQL/原型污染)

        尝试向目标 URL 发送 JSON Payload, 检测异常响应。
        """
        results = []
        # 先探测是否支持 JSON
        probe_resp = self._post(url, json_data={"test": "ping"})
        if not probe_resp:
            return results

        # 检查响应头是否包含 application/json
        ct = probe_resp.headers.get('Content-Type', '')
        if 'json' not in ct.lower() and probe_resp.status_code >= 400:
            # 可能不是 JSON 端点, 但仍尝试
            pass

        for payload in JSON_INJECTION_PAYLOADS:
            # 尝试作为 JSON body 发送
            try:
                parsed_payload = json.loads(payload)
            except json.JSONDecodeError:
                # 有些 payload 不是合法 JSON (如字符串), 尝试直接发送
                parsed_payload = payload

            resp = self._post(url, json_data=parsed_payload)
            if not resp:
                continue

            resp_time = resp.elapsed.total_seconds()
            content = resp.text[:3000]

            # 检测 SQL 错误特征
            for pattern in SQLI_ERROR_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    results.append(self._finding(
                        type_='JSON Injection (SQL via JSON)',
                        severity='critical',
                        description=f"JSON 端点存在 SQL 注入漏洞 (通过 JSON body)",
                        evidence=f"匹配错误模式: {pattern} | Payload: {payload}",
                        remediation='使用参数化查询; JSON 数据同样需要输入过滤与校验',
                        payload=payload, url=url,
                    ))
                    break

            # 检测时间盲注
            if resp_time > 4.5 and any(kw in payload.lower() for kw in ('sleep', 'delay')):
                results.append(self._finding(
                    type_='JSON Injection (Time-Based)',
                    severity='critical',
                    description=f"JSON 端点存在时间型盲注",
                    evidence=f"响应时间: {resp_time:.2f}s | Payload: {payload}",
                    remediation='使用参数化查询; 限制数据库操作超时',
                    payload=payload, url=url,
                ))

            # 检测异常状态码 + 错误信息
            if resp.status_code == 500 and any(err in content.lower()
                                               for err in ('error', 'exception', 'stacktrace', 'traceback')):
                results.append(self._finding(
                    type_='JSON Injection (Server Error)',
                    severity='high',
                    description=f"JSON 端点 Payload 导致服务器内部错误",
                    evidence=f"HTTP {resp.status_code} | Payload: {payload} | Body: {content[:300]}",
                    remediation='实现全局异常处理; 不要向客户端泄露堆栈信息',
                    payload=payload, url=url,
                ))

        return results

    # -----------------------------------------------------------------
    # 目录/文件暴力发现
    # -----------------------------------------------------------------

    def scan_directory(self) -> List[Dict]:
        """目录/文件暴力发现"""
        results = []

        def check_path(path: str):
            url = urljoin(self.base_url + '/', path)
            try:
                resp = self.session.head(url, timeout=self.timeout,
                                         allow_redirects=False, verify=False)
                status = resp.status_code
                if status in (200, 301, 302, 403, 401):
                    sev = 'info'
                    if status == 200 and any(path.lower().endswith(ext)
                                             for ext in ('.php', '.aspx', '.asp', '.jsp', '.do')):
                        sev = 'medium'
                    if any(kw in path.lower() for kw in ('shell', 'cmd', 'backdoor', 'b374k', 'c99', 'r57')):
                        sev = 'critical'
                    if status == 403:
                        sev = 'low'
                    return self._finding(
                        type_='Directory Discovery',
                        severity=sev,
                        description=f"发现可访问路径: {path} (HTTP {status})",
                        evidence=f"HTTP {status} | Content-Type: {resp.headers.get('Content-Type', 'N/A')}",
                        remediation='移除不必要的公开文件/目录; '
                                    '对敏感目录配置访问认证; '
                                    '若为 webshell 则立即清理并排查入侵',
                        path=path, url=url, status_code=status,
                    )
            except requests.RequestException:
                pass
            return None

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check_path, p): p for p in COMMON_PATHS}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)

        return results

    # -----------------------------------------------------------------
    # 敏感信息泄露检测
    # -----------------------------------------------------------------

    def scan_sensitive_info(self) -> List[Dict]:
        """检测敏感信息泄露 (robots.txt, .git, .env, 等)"""
        results = []

        # 检测 robots.txt 中的敏感路径
        robots_url = urljoin(self.base_url, '/robots.txt')
        resp = self._get(robots_url)
        if resp and resp.status_code == 200:
            disallowed = re.findall(r'Disallow:\s*(/\S*)', resp.text)
            for path in disallowed[:10]:
                results.append(self._finding(
                    type_='Sensitive Info (robots.txt)',
                    severity='info',
                    description=f"robots.txt 中暴露了路径: {path}",
                    evidence=f"robots.txt Disallow: {path}",
                    remediation='敏感路径不应出现在 robots.txt 中; '
                                '使用认证机制而非 rely on robots.txt 隐藏',
                    path=path,
                ))

        # 检测 .git 泄露
        git_url = urljoin(self.base_url, '/.git/HEAD')
        resp = self._get(git_url)
        if resp and resp.status_code == 200 and 'ref:' in resp.text[:50]:
            results.append(self._finding(
                type_='Sensitive Info (.git exposed)',
                severity='critical',
                description='Git 版本控制目录暴露, 可能泄露全部源代码',
                evidence='.git/HEAD 可访问 | 内容: ' + resp.text[:100].strip(),
                remediation='禁止公开访问 .git 目录; '
                            '在 Web 服务器配置中添加拦截规则; '
                            '移除生产环境中的 .git 文件夹',
                path='/.git/',
            ))

        # 检测 .env 文件泄露
        env_url = urljoin(self.base_url, '/.env')
        resp = self._get(env_url)
        if resp and resp.status_code == 200:
            if any(kw in resp.text[:500].upper() for kw in ('DB_', 'APP_KEY', 'SECRET', 'PASSWORD', 'API_KEY', 'TOKEN')):
                results.append(self._finding(
                    type_='Sensitive Info (.env exposed)',
                    severity='critical',
                    description='.env 环境变量文件泄露, 包含敏感配置信息',
                    evidence='.env 文件包含密钥/密码等敏感信息',
                    remediation='禁止公开访问 .env 文件; '
                                '使用环境变量而非文件传递配置; '
                                '立即轮换泄露的密钥和密码',
                    path='/.env',
                ))

        # 检测 phpinfo()
        phpinfo_url = urljoin(self.base_url, '/phpinfo.php')
        resp = self._get(phpinfo_url)
        if resp and resp.status_code == 200 and 'PHP Version' in resp.text[:500]:
            results.append(self._finding(
                type_='Sensitive Info (phpinfo)',
                severity='high',
                description='phpinfo() 页面暴露了 PHP 环境配置详情',
                evidence='检测到 phpinfo.php 可访问',
                remediation='删除生产环境中的 phpinfo.php 文件',
                path='/phpinfo.php',
            ))

        # 检测信息性响应头泄露
        info_url = urljoin(self.base_url, '/')
        resp = self._get(info_url)
        if resp:
            server = resp.headers.get('Server', '')
            x_powered = resp.headers.get('X-Powered-By', '')
            if server and server not in ('cloudflare',):
                results.append(self._finding(
                    type_='Sensitive Info (Server Header)',
                    severity='low',
                    description=f"服务器响应头泄露了版本信息: {server}",
                    evidence=f"Server: {server}",
                    remediation='配置 Web 服务器隐藏版本号; '
                                '设置 server_tokens off (Nginx) 或 ServerTokens Prod (Apache)',
                ))

        return results

    # -----------------------------------------------------------------
    # CMS 指纹识别
    # -----------------------------------------------------------------

    def cms_fingerprint(self) -> List[Dict]:
        """CMS/Web 框架指纹识别

        通过对目标 URL 发起探测请求, 检查响应体/响应头/特殊路径,
        与 CMS_FINGERPRINTS 签名库进行匹配, 判断底层 CMS 或框架。
        """
        results = []
        candidates: Dict[str, float] = {}  # cms_name -> score

        for cms_name, signatures in CMS_FINGERPRINTS.items():
            score = 0.0

            # 1) 检测特殊 URL 路径
            for path in signatures['urls']:
                test_url = urljoin(self.base_url, path)
                resp = self._get(test_url)
                if resp and resp.status_code in (200, 301, 302, 401, 403):
                    score += 0.3
                    if self.verbose:
                        self.log('debug', f"  {cms_name}: 路径 {path} -> HTTP {resp.status_code}")

            # 2) 获取首页内容进行 body 匹配
            index_resp = self._get(self.base_url)
            if index_resp:
                body = index_resp.text
                for pattern in signatures['body']:
                    if re.search(pattern, body, re.IGNORECASE):
                        score += 0.5
                        if self.verbose:
                            self.log('debug', f"  {cms_name}: body 匹配 {pattern}")

                # 3) 检测响应头
                for header, pattern in signatures['headers']:
                    value = index_resp.headers.get(header, '')
                    if value and re.search(pattern, value, re.IGNORECASE):
                        score += 0.4
                        if self.verbose:
                            self.log('debug', f"  {cms_name}: header {header} 匹配 {pattern}")

                # 4) 检测 Cookies
                for cookie_pattern in signatures['cookies']:
                    for cookie in self.session.cookies:
                        if re.search(cookie_pattern, cookie.name, re.IGNORECASE):
                            score += 0.3

            if score >= 0.5:
                candidates[cms_name] = round(score, 1)

        if candidates:
            # 按得分排序
            sorted_candidates = sorted(candidates.items(), key=lambda x: -x[1])
            for name, score in sorted_candidates:
                confidence = 'high' if score >= 1.5 else 'medium' if score >= 0.8 else 'low'
                results.append(self._finding(
                    type_='CMS Fingerprinting',
                    severity='info',
                    description=f"检测到 CMS/框架: {name} (置信度: {confidence}, 得分: {score})",
                    evidence=f"匹配到 {name} 的 {int(score / 0.3)} 个特征签名",
                    remediation='隐藏 CMS 版本号; 移除 generator meta 标签; '
                                '修改默认路径和管理入口名称',
                    cms_name=name, confidence=confidence, score=score,
                ))
        else:
            results.append(self._finding(
                type_='CMS Fingerprinting',
                severity='info',
                description='未能识别出已知 CMS 或 Web 框架',
                evidence='无签名匹配',
                remediation='N/A',
                cms_name='Unknown', confidence='none', score=0.0,
            ))

        return results

    # -----------------------------------------------------------------
    # WAF 检测
    # -----------------------------------------------------------------

    def detect_waf(self) -> Dict:
        """WAF (Web 应用防火墙) 检测

        步骤:
          1. 发送良性请求, 记录响应基线
          2. 发送恶意请求 (SQLi + XSS), 对比响应
          3. 根据状态码、响应头、响应体特征判断 WAF 类型

        返回: {detected: bool, waf_name: str | None, confidence: str, evidence: str}
        """
        result = {
            'detected': False,
            'waf_name': None,
            'confidence': 'none',
            'evidence': [],
        }

        # 1. 良性请求
        benign_resp = self._get(self.base_url)
        if not benign_resp:
            result['evidence'].append('无法获取目标响应')
            return result

        baseline_status = benign_resp.status_code
        baseline_body_len = len(benign_resp.text) if benign_resp.text else 0
        baseline_headers = benign_resp.headers

        # 2. 恶意请求 (SQLi)
        malicious_payloads = [
            {"sql": "' OR 1=1--"},
            {"sql": "' UNION SELECT NULL--"},
            {"sql": "<script>alert(1)</script>"},
        ]

        for mp in malicious_payloads:
            try:
                test_params = {'q': mp['sql']}
                # 尝试将 payload 放入 URL 参数或 POST body
                mal_resp_get = self._get(self.base_url, params=test_params)
                if mal_resp_get:
                    self._analyze_waf_response(mal_resp_get, baseline_status,
                                                baseline_body_len, result)

                mal_resp_post = self._post(self.base_url, data=test_params)
                if mal_resp_post:
                    self._analyze_waf_response(mal_resp_post, baseline_status,
                                                baseline_body_len, result)
            except Exception:
                continue

        # 3. 综合判断 — 按 WAF 签名逐项打分
        evidence_set = set(result['evidence'])
        waf_candidates: Dict[str, float] = {}

        for waf_name, sig in WAF_SIGNATURES.items():
            score = 0.0

            # 检查响应头
            for header, pattern in sig['headers']:
                hdr_val = baseline_headers.get(header, '')
                if hdr_val and re.search(pattern, hdr_val, re.IGNORECASE):
                    score += 2.0
                    evidence_set.add(f"响应头 {header} 匹配 {waf_name}")

            # 检查 body 特征（首页）
            if benign_resp.text:
                for body_pat in sig['body']:
                    if re.search(body_pat, benign_resp.text, re.IGNORECASE):
                        score += 1.5
                        evidence_set.add(f"响应体匹配 {waf_name}: {body_pat}")

            # 检查拦截状态码
            for sc in result.get('_status_codes', []):
                if sc in sig.get('status_malicious', []):
                    score += 1.0

            if score >= 0.5:
                waf_candidates[waf_name] = round(score, 1)

        if waf_candidates:
            best = max(waf_candidates, key=waf_candidates.get)
            best_score = waf_candidates[best]
            result['detected'] = True
            result['waf_name'] = best
            if best_score >= 3:
                result['confidence'] = 'high'
            elif best_score >= 1.5:
                result['confidence'] = 'medium'
            else:
                result['confidence'] = 'low'

        result['evidence'] = list(evidence_set) if evidence_set else ['未检测到 WAF 特征']
        # 清理内部字段
        result.pop('_status_codes', None)
        return result

    def _analyze_waf_response(self, resp: requests.Response,
                               baseline_status: int, baseline_len: int,
                               result: Dict):
        """分析恶意请求的响应, 填充 WAF 检测结果"""
        if resp.status_code != baseline_status and resp.status_code in (403, 406, 429, 503, 500):
            result.setdefault('_status_codes', []).append(resp.status_code)
            result['evidence'].append(f"状态码从 {baseline_status} 变为 {resp.status_code} (可能被 WAF 拦截)")

        # 检查常见 WAF 拦截页面关键词
        waf_body_keywords = [
            'blocked', 'denied', 'rejected', 'forbidden',
            'waf', 'firewall', 'security', 'malicious',
            'illegal', 'attack detected', 'suspicious',
            'access denied', 'request forbidden',
        ]
        if resp.text:
            body_lower = resp.text.lower()
            for kw in waf_body_keywords:
                if kw in body_lower:
                    result['evidence'].append(f"响应体包含 WAF 关键词: '{kw}'")
                    break

    # -----------------------------------------------------------------
    # 完整扫描编排
    # -----------------------------------------------------------------

    def _run_scan_phase(self, title: str, scan_func, *args,
                        skip_flag: bool = False, **kwargs) -> List[Dict]:
        """运行一个扫描阶段并显示结果"""
        if skip_flag:
            self.log('info', f"{title} 已跳过")
            return []
        print(f"\n  [{title}]")
        results = scan_func(*args, **kwargs)
        self.findings.extend(results)
        for f in results:
            sev_icon = {'critical': '[!!]', 'high': '[!]', 'medium': '[-]',
                        'low': '[*]', 'info': '[+]'}
            icon = sev_icon.get(f.get('severity', 'info'), '[*]')
            self.log('found', f"{icon} [{f['severity'].upper()}] {f['type']} | {f.get('description', '')[:100]}")
        if not results:
            self.log('info', f"未发现相关问题")
        return results

    def full_scan(self, url: str, no_sqli: bool = False, no_xss: bool = False,
                  no_dir: bool = False, dir_only: bool = False,
                  cms_only: bool = False, waf_only: bool = False,
                  full: bool = False) -> Dict:
        """执行完整扫描, 支持子模块开关"""
        print(f"\n{'='*65}")
        print(f"  Web 安全扫描报告")
        print(f"  目标: {self.base_url}")
        print(f"{'='*65}")

        if cms_only:
            self._run_scan_phase('CMS 指纹识别', self.cms_fingerprint)
        elif waf_only:
            print(f"\n  [WAF 检测]")
            waf_result = self.detect_waf()
            if waf_result['detected']:
                self.log('found', f"[+] WAF 检测: {waf_result['waf_name']} (置信度: {waf_result['confidence']})")
                for ev in waf_result.get('evidence', []):
                    self.log('found', f"    -> {ev}")
            else:
                self.log('info', '未检测到 WAF')
            # 作为 finding 存储
            self.findings.append(self._finding(
                type_='WAF Detection',
                severity='info',
                description=f"WAF 检测结果: {waf_result.get('waf_name', '未检测到')}",
                evidence=json.dumps(waf_result.get('evidence', []), ensure_ascii=False),
                remediation='此信息用于了解目标防护情况; 攻击需规避 WAF 规则',
                waf_result=waf_result,
            ))
        elif dir_only:
            print(f"\n  [目录发现模式]")
            results = self.scan_directory()
            self.findings.extend(results)
            for r in results:
                sev_icon = {'critical': '[!!]', 'high': '[!]', 'medium': '[-]',
                            'low': '[*]', 'info': '[+]'}
                icon = sev_icon.get(r.get('severity', 'info'), '[*]')
                self.log('found', f"{icon} [{r['severity'].upper()}] HTTP {r.get('status_code', '?')} | {r.get('path', '')}")
            self.log('info', f"共发现 {len(results)} 个路径")
        elif full:
            # 全面扫描: 所有模块
            self._run_scan_phase('SQL 注入检测 (GET)', self.scan_sqli_url, url,
                                skip_flag=no_sqli)
            self._run_scan_phase('SQL 注入检测 (POST)', self.scan_sqli_post, url,
                                skip_flag=no_sqli)
            self._run_scan_phase('XSS 检测 (GET)', self.scan_xss, url,
                                skip_flag=no_xss)
            self._run_scan_phase('XSS 检测 (POST)', self.scan_xss_post, url,
                                skip_flag=no_xss)
            self._run_scan_phase('JSON 注入检测', self.scan_json_injection, url,
                                skip_flag=no_sqli)
            self._run_scan_phase('目录/文件发现', self.scan_directory,
                                skip_flag=no_dir)
            self._run_scan_phase('敏感信息泄露检测', self.scan_sensitive_info)
            self._run_scan_phase('CMS 指纹识别', self.cms_fingerprint)

            print(f"\n  [WAF 检测]")
            waf_result = self.detect_waf()
            if waf_result['detected']:
                self.log('found', f"[+] WAF: {waf_result['waf_name']} (置信度: {waf_result['confidence']})")
                for ev in waf_result.get('evidence', []):
                    self.log('found', f"    -> {ev}")
            else:
                self.log('info', '未检测到 WAF')
            self.findings.append(self._finding(
                type_='WAF Detection',
                severity='info',
                description=f"WAF 检测结果: {waf_result.get('waf_name', '未检测到')}",
                evidence=json.dumps(waf_result.get('evidence', []), ensure_ascii=False),
                remediation='此信息用于了解目标防护情况',
                waf_result=waf_result,
            ))
        else:
            # 默认扫描 (兼容旧行为): SQLi GET + XSS GET + 目录 + 敏感信息
            self._run_scan_phase('SQL 注入检测 (GET)', self.scan_sqli_url, url,
                                skip_flag=no_sqli)
            self._run_scan_phase('XSS 检测 (GET)', self.scan_xss, url,
                                skip_flag=no_xss)
            self._run_scan_phase('目录发现', self.scan_directory,
                                skip_flag=no_dir)
            self._run_scan_phase('敏感信息泄露检测', self.scan_sensitive_info)

        # 摘要
        print(f"\n{'='*65}")
        sev_counts = {}
        vuln_types = {}
        for f in self.findings:
            t = f['type']
            s = f.get('severity', 'info')
            sev_counts[s] = sev_counts.get(s, 0) + 1
            vuln_types[t] = vuln_types.get(t, 0) + 1
        print(f"  总发现: {len(self.findings)} 项")
        for sev in ('critical', 'high', 'medium', 'low', 'info'):
            if sev_counts.get(sev):
                print(f"    [{sev.upper():8}] {sev_counts[sev]} 项")
        if len(vuln_types) <= 10:
            for t, c in sorted(vuln_types.items(), key=lambda x: -x[1]):
                print(f"      {t}: {c}")
        print(f"{'='*65}\n")

        return {
            'url': self.base_url,
            'findings': self.findings,
            'total': len(self.findings),
            'severity_summary': sev_counts,
        }

    # -----------------------------------------------------------------
    # 结果格式化
    # -----------------------------------------------------------------

    def format_report_text(self, report: Dict) -> str:
        """格式化为可读文本报告"""
        lines = []
        lines.append("=" * 65)
        lines.append(f"  Web Security Scanner - 扫描报告")
        lines.append(f"  目标: {report['url']}")
        lines.append(f"  总发现: {report['total']} 项")
        lines.append("=" * 65)

        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        sorted_findings = sorted(
            report.get('findings', []),
            key=lambda x: (severity_order.get(x.get('severity', 'info'), 99), x['type'])
        )

        for i, f in enumerate(sorted_findings, 1):
            lines.append(f"\n  [{i}] {f['type']}")
            lines.append(f"      严重程度: {f.get('severity', 'N/A').upper()}")
            lines.append(f"      描述: {f.get('description', 'N/A')}")
            if f.get('evidence'):
                evidence = f['evidence']
                if isinstance(evidence, list):
                    evidence = '; '.join(evidence)
                lines.append(f"      证据: {evidence[:200]}")
            if f.get('remediation'):
                lines.append(f"      修复建议: {f['remediation'][:200]}")

        lines.append("\n" + "=" * 65)
        lines.append("  扫描完成")
        lines.append("=" * 65)
        return '\n'.join(lines)

    def format_report_json(self, report: Dict) -> str:
        """格式化为 JSON 字符串"""
        return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def main():
    """命令行入口"""
    parser = argparse.ArgumentParser(
        description='Web Security Scanner - Web 安全扫描器',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python web_scanner.py http://example.com/page?id=1
  python web_scanner.py http://example.com --full
  python web_scanner.py http://example.com --cms-only --json
  python web_scanner.py http://example.com --waf-only --format json
  python web_scanner.py http://example.com --no-sqli --no-xss --dir-only
  python web_scanner.py http://target.com --output report.json
        """
    )
    parser.add_argument('url', help='目标 URL (含参数时自动检测 GET 注入)')
    parser.add_argument('-T', '--timeout', type=int, default=10, help='请求超时 (秒)')
    parser.add_argument('-t', '--threads', type=int, default=10, help='并发线程数')
    parser.add_argument('-v', '--verbose', action='store_true', help='详细输出')
    parser.add_argument('-o', '--output', help='输出文件路径 (.txt 或 .json)')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                        help='输出格式 (默认 text)')
    parser.add_argument('--json', action='store_true', help='JSON 输出 (等价于 --format json)')

    # 扫描模块开关
    parser.add_argument('--no-sqli', action='store_true', help='跳过 SQL 注入检测')
    parser.add_argument('--no-xss', action='store_true', help='跳过 XSS 检测')
    parser.add_argument('--no-dir', action='store_true', help='跳过目录发现')
    parser.add_argument('--dir-only', action='store_true', help='仅目录发现')
    parser.add_argument('--cms-only', action='store_true', help='仅 CMS 指纹识别')
    parser.add_argument('--waf-only', action='store_true', help='仅 WAF 检测')
    parser.add_argument('--full', action='store_true', help='全面扫描 (所有模块)')

    args = parser.parse_args()

    # 禁用 SSL 警告
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # 确定输出格式
    output_format = 'json' if args.json else args.format

    scanner = WebSecurityScanner(args.url, args.timeout, args.threads, args.verbose)

    report = scanner.full_scan(
        args.url,
        no_sqli=args.no_sqli,
        no_xss=args.no_xss,
        no_dir=args.no_dir,
        dir_only=args.dir_only,
        cms_only=args.cms_only,
        waf_only=args.waf_only,
        full=args.full,
    )

    # 输出
    if output_format == 'json':
        output = scanner.format_report_json(report)
    else:
        output = scanner.format_report_text(report)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        print(f"[*] 报告已保存到: {args.output}")
    else:
        if output_format == 'json':
            print(output)


if __name__ == '__main__':
    main()
