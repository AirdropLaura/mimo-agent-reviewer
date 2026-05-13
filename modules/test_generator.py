"""Test Generator — Auto-generate regression tests for vulnerabilities."""

import re
from typing import Optional


class TestGenerator:
    """Generates regression tests to verify vulnerability fixes."""

    TEMPLATES = {
        "python": {
            "header": '''"""Auto-generated regression tests by MiMo Agent Reviewer."""
import pytest
''',
            "sql_injection": '''
def test_no_sql_injection_{name}():
    """Verify SQL injection is prevented in {file}:{line}."""
    malicious_inputs = [
        "'; DROP TABLE users; --",
        "1 OR 1=1",
        "1; SELECT * FROM passwords",
        "' UNION SELECT username, password FROM users --",
    ]
    for payload in malicious_inputs:
        # Should use parameterized queries, not string formatting
        result = {function}(payload)
        assert "DROP" not in str(result)
        assert "UNION" not in str(result)
''',
            "xss": '''
def test_no_xss_{name}():
    """Verify XSS is prevented in {file}:{line}."""
    malicious_inputs = [
        "<script>alert('xss')</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
        "<svg onload=alert(1)>",
    ]
    for payload in malicious_inputs:
        result = {function}(payload)
        assert "<script>" not in result
        assert "onerror" not in result
        assert "javascript:" not in result
''',
            "hardcoded_secret": '''
def test_no_hardcoded_secrets_{name}():
    """Verify no hardcoded secrets in {file}."""
    import re
    with open("{file}") as f:
        content = f.read()
    
    secret_patterns = [
        r"(?i)(api[_-]?key|secret|password|token)\\s*[=:]\\s*[\\"\'][A-Za-z0-9+/=_-]{{16,}}[\\"\']",
        r"sk-[a-zA-Z0-9]{{48,}}",
        r"ghp_[a-zA-Z0-9]{{36}}",
    ]
    for pattern in secret_patterns:
        matches = re.findall(pattern, content)
        assert not matches, f"Hardcoded secret found: {{matches[0][:20]}}..."
''',
        },
        "javascript": {
            "header": '''// Auto-generated regression tests by MiMo Agent Reviewer
const {{ describe, it, expect }} = require("@jest/globals");
''',
            "xss": '''
describe("XSS Prevention - {file}", () => {{
  it("should sanitize user input at line {line}", () => {{
    const maliciousInputs = [
      "<script>alert('xss')</script>",
      "<img src=x onerror=alert(1)>",
      "javascript:alert(1)",
    ];
    maliciousInputs.forEach((payload) => {{
      const result = {function}(payload);
      expect(result).not.toContain("<script>");
      expect(result).not.toContain("onerror");
    }});
  }});
}});
''',
        },
    }

    def generate_test_file(self, findings: list[dict], language: str = "python") -> str:
        """Generate a complete test file for all findings."""
        lang_templates = self.TEMPLATES.get(language, self.TEMPLATES["python"])
        lines = [lang_templates["header"]]

        for i, finding in enumerate(findings):
            vuln_type = finding.get("type", "unknown")
            template = lang_templates.get(vuln_type)
            if template:
                test_code = template.format(
                    name=f"{i}_{self._sanitize_name(finding.get('file', 'unknown'))}",
                    file=finding.get("file", "unknown"),
                    line=finding.get("line", 0),
                    function="target_function",  # Placeholder
                )
                lines.append(test_code)

        return "\n".join(lines)

    @staticmethod
    def _sanitize_name(name: str) -> str:
        """Convert a file path to a valid test name."""
        return re.sub(r"[^a-zA-Z0-9]", "_", name).strip("_")[:30]
