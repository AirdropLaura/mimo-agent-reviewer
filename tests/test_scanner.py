"""Tests for Scanner Agent."""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock

from agents.scanner import ScannerAgent


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.chat = AsyncMock(return_value="NO_FINDINGS")
    return client


@pytest.fixture
def scanner(mock_client):
    config = {
        "modules": ["hardcoded_secret", "sql_injection", "xss", "ssrf"],
        "parallel": True,
        "max_workers": 2,
    }
    return ScannerAgent(mock_client, config)


class TestScannerAgent:
    """Test suite for the Scanner Agent."""

    def test_detect_hardcoded_secret(self, scanner):
        """Should detect hardcoded API keys."""
        chunks = [{
            "path": "config.py",
            "content": 'API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"',
            "language": "py",
            "size": 60,
        }]
        findings = asyncio.run(scanner.scan(chunks))
        assert len(findings) > 0
        assert any(f["type"] == "hardcoded_secret" for f in findings)

    def test_detect_sql_injection(self, scanner):
        """Should detect SQL injection via f-string."""
        chunks = [{
            "path": "db.py",
            "content": 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
            "language": "py",
            "size": 70,
        }]
        findings = asyncio.run(scanner.scan(chunks))
        assert len(findings) > 0
        assert any(f["type"] == "sql_injection" for f in findings)

    def test_detect_xss(self, scanner):
        """Should detect XSS via innerHTML."""
        chunks = [{
            "path": "app.js",
            "content": 'document.getElementById("output").innerHTML = userInput;',
            "language": "js",
            "size": 60,
        }]
        findings = asyncio.run(scanner.scan(chunks))
        assert len(findings) > 0
        assert any(f["type"] == "xss" for f in findings)

    def test_no_false_positive_on_clean_code(self, scanner):
        """Should not flag clean code."""
        chunks = [{
            "path": "clean.py",
            "content": '''import os

def get_user(user_id: int):
    """Get user by ID safely."""
    return db.query(User).filter(User.id == user_id).first()
''',
            "language": "py",
            "size": 120,
        }]
        findings = asyncio.run(scanner.scan(chunks))
        # Should have no high-confidence pattern matches
        pattern_findings = [f for f in findings if f.get("source") == "pattern_match"]
        assert len(pattern_findings) == 0

    def test_severity_mapping(self, scanner):
        """Should correctly map vulnerability types to severity."""
        assert scanner._get_severity("hardcoded_secret") == "critical"
        assert scanner._get_severity("sql_injection") == "critical"
        assert scanner._get_severity("xss") == "high"
        assert scanner._get_severity("race_condition") == "medium"
