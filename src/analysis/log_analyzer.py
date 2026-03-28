"""
LogSentry — Log Analyzer & Anomaly Detection
Multi-format log parser, anomaly detection, and security analytics.
"""

import re
import time
import logging
import math
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from datetime import datetime

logger = logging.getLogger("LogSentry")


@dataclass
class LogEntry:
    timestamp: float
    source: str
    level: str
    message: str
    raw: str
    metadata: dict = field(default_factory=dict)


class LogParser:
    """Multi-format log parser with Grok-like patterns."""

    GROK_PATTERNS = {
        "syslog": r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.+)$',
        "apache": r'^(\S+)\s+\S+\s+\S+\s+\[(.+?)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)',
        "nginx": r'^(\S+)\s+-\s+\S+\s+\[(.+?)\]\s+"(.+?)"\s+(\d+)\s+(\d+)',
        "json": r'^\{.+\}$',
        "auth": r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+:\s+(.*(?:Failed|Accepted|Invalid).*)$',
    }

    def parse(self, line: str, source: str = "unknown") -> Optional[LogEntry]:
        """Parse a log line using auto-detected format."""
        line = line.strip()
        if not line:
            return None

        # Try JSON first
        if line.startswith("{"):
            return self._parse_json(line, source)

        # Try known patterns
        for fmt, pattern in self.GROK_PATTERNS.items():
            match = re.match(pattern, line)
            if match:
                return self._build_entry(match, fmt, line, source)

        # Fallback: basic parsing
        level = self._detect_level(line)
        return LogEntry(timestamp=time.time(), source=source, level=level, message=line, raw=line)

    def _parse_json(self, line: str, source: str) -> Optional[LogEntry]:
        import json as _json
        try:
            data = _json.loads(line)
            return LogEntry(
                timestamp=data.get("timestamp", time.time()),
                source=source,
                level=data.get("level", "info"),
                message=data.get("message", data.get("msg", str(data))),
                raw=line,
                metadata=data,
            )
        except _json.JSONDecodeError:
            return None

    def _build_entry(self, match, fmt: str, raw: str, source: str) -> LogEntry:
        groups = match.groups()
        level = self._detect_level(raw)
        msg = groups[-1] if groups else raw
        return LogEntry(timestamp=time.time(), source=source, level=level, message=msg, raw=raw)

    @staticmethod
    def _detect_level(text: str) -> str:
        t = text.lower()
        if any(w in t for w in ["error", "err", "fatal", "critical", "crit"]):
            return "error"
        if any(w in t for w in ["warn", "warning"]):
            return "warning"
        if any(w in t for w in ["debug", "trace"]):
            return "debug"
        return "info"


class LogAnomalyDetector:
    """ML-based log anomaly detection."""

    def __init__(self, window_minutes: int = 5):
        self.window = window_minutes * 60
        self.error_history: deque = deque(maxlen=1000)
        self.rate_history: deque = deque(maxlen=100)
        self.known_patterns: Counter = Counter()
        self.new_pattern_threshold = 3

    def check(self, entry: LogEntry) -> list[dict]:
        """Check a log entry for anomalies."""
        alerts = []
        now = entry.timestamp

        # Track error rate
        if entry.level in ("error", "critical"):
            self.error_history.append(now)

        # Error rate spike detection
        recent = sum(1 for t in self.error_history if now - t < self.window)
        self.rate_history.append(recent)

        if len(self.rate_history) > 10:
            mean = sum(self.rate_history) / len(self.rate_history)
            if recent > mean * 3 and recent > 5:
                alerts.append({
                    "type": "error_rate_spike",
                    "severity": "critical",
                    "message": f"Error rate spike: {recent} errors in {self.window//60}min (normal: ~{mean:.0f})",
                })

        # New error pattern detection
        pattern = self._normalize_pattern(entry.message)
        self.known_patterns[pattern] += 1
        if self.known_patterns[pattern] <= self.new_pattern_threshold and entry.level == "error":
            alerts.append({
                "type": "new_error_pattern",
                "severity": "warning",
                "message": f"New error pattern detected: {entry.message[:100]}",
            })

        return alerts

    def _normalize_pattern(self, message: str) -> str:
        """Normalize log message to a pattern by replacing variables."""
        pattern = re.sub(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', '<IP>', message)
        pattern = re.sub(r'\b\d+\b', '<NUM>', pattern)
        pattern = re.sub(r'[0-9a-f]{8,}', '<HEX>', pattern)
        pattern = re.sub(r'\b\w+@\w+\.\w+\b', '<EMAIL>', pattern)
        return pattern[:80]


class SecurityAnalyzer:
    """Detects security-relevant log events."""

    SSH_FAIL_PATTERN = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+)')
    SSH_SUCCESS_PATTERN = re.compile(r'Accepted (?:password|publickey) for (\S+) from (\S+)')
    SUDO_PATTERN = re.compile(r'sudo:\s+(\S+)\s+:.*COMMAND=(.+)')
    PRIV_ESC_PATTERN = re.compile(r'su\[.*\]:\s+.*session opened for user (\S+)')

    def __init__(self):
        self.failed_logins: dict[str, list] = {}  # IP -> timestamps
        self.brute_force_threshold = 5

    def analyze(self, entry: LogEntry) -> list[dict]:
        """Analyze log entry for security events."""
        alerts = []

        # SSH failed login
        match = self.SSH_FAIL_PATTERN.search(entry.message)
        if match:
            user, ip = match.group(1), match.group(2)
            if ip not in self.failed_logins:
                self.failed_logins[ip] = []
            self.failed_logins[ip].append(entry.timestamp)
            recent = [t for t in self.failed_logins[ip] if entry.timestamp - t < 300]
            self.failed_logins[ip] = recent
            if len(recent) >= self.brute_force_threshold:
                alerts.append({
                    "type": "brute_force",
                    "severity": "critical",
                    "message": f"Brute force attack from {ip}: {len(recent)} failed logins in 5 min (user: {user})",
                    "source_ip": ip,
                })

        # Sudo usage
        match = self.SUDO_PATTERN.search(entry.message)
        if match:
            user, command = match.group(1), match.group(2)
            dangerous = ["rm -rf", "chmod 777", "passwd", "useradd", "usermod"]
            if any(d in command for d in dangerous):
                alerts.append({
                    "type": "suspicious_sudo",
                    "severity": "warning",
                    "message": f"Suspicious sudo by {user}: {command[:80]}",
                })

        return alerts


class FileWatcher:
    """Watch log files for new entries using polling."""

    def __init__(self, path: str, parser: Optional[LogParser] = None):
        self.path = Path(path)
        self.parser = parser or LogParser()
        self._position = 0
        self._inode = 0

    def read_new(self) -> list[LogEntry]:
        """Read new log entries since last check."""
        if not self.path.exists():
            return []

        entries = []
        try:
            stat = self.path.stat()
            if stat.st_ino != self._inode:
                self._position = 0
                self._inode = stat.st_ino

            with open(self.path, encoding="utf-8", errors="replace") as f:
                f.seek(self._position)
                for line in f:
                    entry = self.parser.parse(line, source=str(self.path))
                    if entry:
                        entries.append(entry)
                self._position = f.tell()
        except Exception as e:
            logger.error(f"Error reading {self.path}: {e}")

        return entries
