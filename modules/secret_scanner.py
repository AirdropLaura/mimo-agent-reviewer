"""Secret Scanner — Detect hardcoded secrets, API keys, and credentials."""

import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class SecretFinding:
    """A detected secret in source code."""
    file: str
    line: int
    type: str
    value_preview: str  # First/last chars only, never full secret
    confidence: float
    description: str


class SecretScanner:
    """Detects hardcoded secrets using regex patterns and entropy analysis."""

    # High-confidence patterns (specific formats)
    HIGH_CONFIDENCE_PATTERNS = {
        "aws_access_key": r"AKIA[0-9A-Z]{16}",
        "aws_secret_key": r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}",
        "github_token": r"ghp_[A-Za-z0-9]{36}",
        "github_oauth": r"gho_[A-Za-z0-9]{36}",
        "gitlab_token": r"glpat-[A-Za-z0-9\-]{20,}",
        "slack_token": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}",
        "stripe_key": r"sk_(live|test)_[A-Za-z0-9]{24,}",
        "openai_key": r"sk-[A-Za-z0-9]{48,}",
        "private_key_pem": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
        "jwt_token": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "google_api_key": r"AIza[0-9A-Za-z\-_]{35}",
        "firebase_key": r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}",
        "telegram_bot_token": r"[0-9]{8,10}:[A-Za-z0-9_-]{35}",
        "discord_token": r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}",
    }

    # Medium-confidence patterns (generic)
    MEDIUM_CONFIDENCE_PATTERNS = {
        "generic_api_key": r"(?i)(api[_-]?key|apikey)\s*[=:]\s*[\"'][A-Za-z0-9]{16,}[\"']",
        "generic_secret": r"(?i)(secret|password|passwd|pwd)\s*[=:]\s*[\"'][^\"']{8,}[\"']",
        "generic_token": r"(?i)(token|auth_token|access_token)\s*[=:]\s*[\"'][A-Za-z0-9._-]{16,}[\"']",
        "connection_string": r"(?i)(mongodb|postgres|mysql|redis)://[^\s\"']+:[^\s\"']+@",
    }

    # False positive patterns to exclude
    EXCLUSIONS = [
        r"(?i)(example|sample|placeholder|your[_-]?|xxx|test|dummy|fake)",
        r"(?i)<[A-Z_]+>",  # Template variables like <API_KEY>
        r"\$\{",  # Environment variable references
        r"process\.env",
        r"os\.environ",
        r"os\.getenv",
    ]

    def scan_content(self, content: str, file_path: str) -> list[SecretFinding]:
        """Scan file content for hardcoded secrets."""
        findings = []
        lines = content.split("\n")

        for line_num, line in enumerate(lines, 1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue

            # Check exclusions
            if any(re.search(exc, line) for exc in self.EXCLUSIONS):
                continue

            # High confidence patterns
            for secret_type, pattern in self.HIGH_CONFIDENCE_PATTERNS.items():
                match = re.search(pattern, line)
                if match:
                    value = match.group(0)
                    findings.append(SecretFinding(
                        file=file_path,
                        line=line_num,
                        type=secret_type,
                        value_preview=f"{value[:4]}...{value[-4:]}",
                        confidence=0.95,
                        description=f"Hardcoded {secret_type.replace('_', ' ')} detected",
                    ))

            # Medium confidence patterns
            for secret_type, pattern in self.MEDIUM_CONFIDENCE_PATTERNS.items():
                match = re.search(pattern, line)
                if match:
                    value = match.group(0)
                    findings.append(SecretFinding(
                        file=file_path,
                        line=line_num,
                        type=secret_type,
                        value_preview=f"{value[:8]}...",
                        confidence=0.7,
                        description=f"Possible {secret_type.replace('_', ' ')} detected",
                    ))

        return findings

    def scan_entropy(self, content: str, file_path: str, threshold: float = 4.5) -> list[SecretFinding]:
        """Detect high-entropy strings that might be secrets."""
        import math
        findings = []
        lines = content.split("\n")

        for line_num, line in enumerate(lines, 1):
            # Find quoted strings
            strings = re.findall(r'["\']([A-Za-z0-9+/=_-]{20,})["\']', line)
            for s in strings:
                entropy = self._shannon_entropy(s)
                if entropy >= threshold:
                    findings.append(SecretFinding(
                        file=file_path,
                        line=line_num,
                        type="high_entropy_string",
                        value_preview=f"{s[:4]}...{s[-4:]}",
                        confidence=0.5,
                        description=f"High-entropy string (entropy={entropy:.2f}) may be a secret",
                    ))

        return findings

    @staticmethod
    def _shannon_entropy(data: str) -> float:
        """Calculate Shannon entropy of a string."""
        import math
        if not data:
            return 0.0
        freq = {}
        for char in data:
            freq[char] = freq.get(char, 0) + 1
        length = len(data)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())
