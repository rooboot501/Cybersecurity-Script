# Cybersecurity Script 🔐

网络安全实验脚本集 — Python 实现的安全工具集合，涵盖扫描、分析、检测、取证等场景。

## 工具列表

| 脚本 | 功能 | 依赖 |
|------|------|------|
| `port_scanner.py` | 多线程 TCP 端口扫描器 | 无 |
| `packet_sniffer.py` | 网络数据包嗅探与分析 | scapy |
| `password_toolkit.py` | 密码强度评估 / 哈希计算 / 字典生成 | 无 |
| `web_scanner.py` | Web 安全扫描 (SQLi/XSS/目录发现/信息泄露) | requests |
| `file_integrity.py` | 文件完整性监控与篡改检测 | 无 |
| `log_analyzer.py` | 日志分析与威胁检测 (Web/SSH) | 无 |
| `network_utils.py` | 网络工具集 (DNS/SSL/HTTP头/ARP检测) | 无 |

## 快速开始

```bash
# 安装依赖
pip install -r requirements.txt

# TCP 端口扫描
python port_scanner.py 192.168.1.1 -p 1-1024 -t 50

# Web 安全扫描
python web_scanner.py https://example.com

# 文件完整性基线
python file_integrity.py baseline -d /path/to/monitor -o baseline.json

# 校验文件变更
python file_integrity.py check -d /path/to/monitor -b baseline.json

# 日志威胁分析
python log_analyzer.py -f access.log --ssh auth.log

# 密码强度评估
python password_toolkit.py analyze -p "MyP@ssw0rd!"

# SSL 证书检查
python network_utils.py ssl -h example.com

# HTTP 安全头分析
python network_utils.py headers -u https://example.com

# ARP 欺骗检测
python network_utils.py arp-detect
```

## 环境要求

- Python 3.10+
- 部分功能需要管理员/root 权限（抓包、ARP 检测）
- Linux/macOS/Windows 全平台支持

## ⚠️ 免责声明

本工具集仅用于**合法的网络安全实验、授权渗透测试和安全教育**。
禁止在未获得明确授权的情况下对非自有系统使用本工具。
使用者需自行承担所有法律责任。
