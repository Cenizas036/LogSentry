# 📋 LogSentry — Log Analyzer & Anomaly Detection

![Python](https://img.shields.io/badge/Python-3.10+-blue) ![License](https://img.shields.io/badge/License-MIT-green)

> **Fusion: Linux + ML + Observability**

Real-time log aggregation, ML anomaly detection, and alerting for Linux systems.

## ✨ Features
- Multi-source ingestion (syslog, journald, files, Docker)
- ML anomaly detection (Isolation Forest, statistical)
- Pattern matching with Grok/regex
- Cross-source correlation
- Real-time dashboard
- Security analytics (failed logins, privilege escalation)

## 🚀 Quick Start
```bash
pip install -r requirements.txt
python -m src.main watch /var/log/syslog --pattern "error|fail|critical"
python -m src.main analyze /var/log/auth.log --detect-anomalies
python -m src.main dashboard --port 9001
```
