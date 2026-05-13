"""Pattern Matcher — Semantic and regex-based vulnerability pattern detection."""

import re
from typing import Optional


class PatternMatcher:
    """Advanced pattern matching for vulnerability detection."""

    # Solidity-specific patterns (Web3)
    SOLIDITY_PATTERNS = {
        "reentrancy": [
            r"\.call\{value:",
            r"\.call\.value\(",
            r"\.send\(",
            r"\.transfer\(",
        ],
        "unchecked_return": [
            r"\.call\(",
            r"\.delegatecall\(",
            r"\.staticcall\(",
        ],
        "tx_origin": [
            r"tx\.origin",
        ],
        "selfdestruct": [
            r"selfdestruct\(",
            r"suicide\(",
        ],
        "unprotected_function": [
            r"function\s+\w+\s*\([^)]*\)\s*(public|external)\s*(?!.*onlyOwner)(?!.*require)",
        ],
        "integer_overflow": [
            r"(?<!unchecked\s*\{[^}]*)\+\+",
            r"\+=\s*\d+",
        ],
        "flash_loan_vulnerable": [
            r"getReserves\(\)",
            r"balanceOf\(address\(this\)\)",
        ],
        "missing_zero_check": [
            r"function\s+\w+\s*\([^)]*address\s+\w+[^)]*\)\s*(public|external)",
        ],
    }

    # JavaScript/TypeScript patterns
    JS_PATTERNS = {
        "prototype_pollution": [
            r"Object\.assign\(\s*\{\}",
            r"\[key\]\s*=",
            r"__proto__",
        ],
        "eval_usage": [
            r"\beval\s*\(",
            r"new\s+Function\s*\(",
            r"setTimeout\s*\(\s*[\"']",
        ],
        "insecure_random": [
            r"Math\.random\(\)",
        ],
        "open_redirect": [
            r"window\.location\s*=\s*.*(?:req|params|query)",
            r"res\.redirect\(.*(?:req|params|query)",
        ],
    }

    def match_solidity(self, content: str, file_path: str) -> list[dict]:
        """Match Solidity-specific vulnerability patterns."""
        return self._match_patterns(content, file_path, self.SOLIDITY_PATTERNS, "solidity")

    def match_javascript(self, content: str, file_path: str) -> list[dict]:
        """Match JavaScript/TypeScript vulnerability patterns."""
        return self._match_patterns(content, file_path, self.JS_PATTERNS, "javascript")

    def match_all(self, content: str, file_path: str, language: str) -> list[dict]:
        """Match patterns based on detected language."""
        if language in ("sol", "solidity"):
            return self.match_solidity(content, file_path)
        elif language in ("js", "ts", "javascript", "typescript"):
            return self.match_javascript(content, file_path)
        return []

    def _match_patterns(
        self, content: str, file_path: str, patterns: dict, language: str
    ) -> list[dict]:
        """Generic pattern matching engine."""
        findings = []
        lines = content.split("\n")

        for vuln_type, regexes in patterns.items():
            for pattern in regexes:
                for line_num, line in enumerate(lines, 1):
                    if re.search(pattern, line):
                        findings.append({
                            "type": vuln_type,
                            "severity": self._get_severity(vuln_type),
                            "file": file_path,
                            "line": line_num,
                            "code": line.strip()[:120],
                            "description": f"[{language}] Potential {vuln_type.replace('_', ' ')}",
                            "confidence": 0.65,
                            "source": "pattern_matcher",
                        })
                        break  # One finding per pattern per file

        return findings

    @staticmethod
    def _get_severity(vuln_type: str) -> str:
        """Map vulnerability type to severity."""
        critical = {"reentrancy", "flash_loan_vulnerable", "eval_usage", "selfdestruct"}
        high = {"unchecked_return", "tx_origin", "prototype_pollution", "unprotected_function"}
        medium = {"integer_overflow", "missing_zero_check", "open_redirect", "insecure_random"}

        if vuln_type in critical:
            return "critical"
        elif vuln_type in high:
            return "high"
        elif vuln_type in medium:
            return "medium"
        return "low"
