# Cybersecurity Script 🔐

网络安全实验脚本集 — Python 实现的安全工具集合，涵盖扫描、分析、检测、取证等场景。

## 工具列表

| 脚本 | 功能 | 新增功能 | 依赖 |
|------|------|----------|------|
| `port_scanner.py` | TCP/UDP 端口扫描器 | 服务版本探测、OS指纹、漏洞关联、JSON输出 | 无 |
| `packet_sniffer.py` | 网络数据包嗅探与分析 | pcap写入、HTTP/DNS深度解析、异常检测 | scapy |
| `password_toolkit.py` | 密码强度/哈希/字典生成/破解 | 字典攻击、Hashcat规则引擎、哈希识别、策略检查 | 无 |
| `web_scanner.py` | Web 安全扫描 (SQLi/XSS/目录/信息泄露) | POST注入、JSON注入、CMS指纹、WAF检测 | requests |
| `file_integrity.py` | 文件完整性监控与篡改检测 | 实时watch模式、YARA扫描、变更通知 | 无 |
| `log_analyzer.py` | 日志分析与威胁检测 (Web/SSH) | 实时tail、黑名单IP、GeoIP、异常聚合、CSV导出 | 无 |
| `network_utils.py` | 网络工具集 (DNS/SSL/HTTP头/ARP/Whois) | 子域名枚举、CDN检测、Whois、自定义DNS | 无 |

## 快速开始

```bash
# 安装依赖
pip install -r requirements.txt

# TCP/UDP 端口扫描 + 服务识别
python port_scanner.py 192.168.1.1 --top-ports 100 --version-detect
python port_scanner.py 192.168.1.1 --udp -p 53,161,500

# Web 安全扫描 (全面模式)
python web_scanner.py https://example.com --full
python web_scanner.py https://example.com --cms-only
python web_scanner.py https://example.com --waf-only

# 日志威胁分析 + 实时跟踪
python log_analyzer.py -f access.log --blacklist threat_intel.txt
python log_analyzer.py -f access.log -F          # tail -f 模式
python log_analyzer.py -f access.log --json --csv findings.csv

# 密码攻击
python password_toolkit.py crack -H "5d41402abc4b2a76b9719d911017c592" -w rockyou.txt
python password_toolkit.py identify -H "$2a$10$..."
python password_toolkit.py wordlist -w "companyname" --rules -o dict.txt

# SSL 证书检查
python network_utils.py ssl -h example.com
python network_utils.py whois -d example.com
python network_utils.py subdomain -d example.com
python network_utils.py cdn -d example.com

# 文件完整性 + YARA 扫描
python file_integrity.py baseline -d /var/www -o baseline.json --yara-rules rules/
python file_integrity.py watch -d /var/www -b baseline.json --interval 30 --on-change "echo ALERT!"
```

## 环境要求

- Python 3.10+
- 部分功能需要管理员/root 权限（抓包、ARP 检测、OS 指纹）
- Linux/macOS/Windows 全平台支持

## ⚠️ 免责声明

本工具集仅用于**合法的网络安全实验、授权渗透测试和安全教育**。
禁止在未获得明确授权的情况下对非自有系统使用本工具。
使用者需自行承担所有法律责任。
