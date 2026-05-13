"""Tests for Consensus Engine."""

import pytest
from agents.consensus import ConsensusEngine


@pytest.fixture
def engine():
    return ConsensusEngine({
        "min_agreement": 2,
        "confidence_threshold": 0.75,
        "dedup_similarity": 0.85,
    })


class TestConsensusEngine:
    """Test suite for the Consensus Engine."""

    def test_deduplication(self, engine):
        """Should remove duplicate findings."""
        findings = [
            {"file": "app.py", "line": 10, "type": "xss", "severity": "high",
             "description": "XSS via innerHTML", "confidence": 0.8, "source": "scanner"},
            {"file": "app.py", "line": 10, "type": "xss", "severity": "high",
             "description": "XSS via innerHTML", "confidence": 0.7, "source": "reviewer"},
        ]
        result = engine.validate(findings)
        # Should deduplicate to 1 finding (keeping higher confidence)
        assert len(result) == 1
        assert result[0]["confidence"] >= 0.8

    def test_confidence_filter(self, engine):
        """Should filter low-confidence findings."""
        findings = [
            {"file": "a.py", "line": 1, "type": "xss", "severity": "medium",
             "description": "Maybe XSS", "confidence": 0.3, "source": "scanner"},
            {"file": "b.py", "line": 5, "type": "sqli", "severity": "critical",
             "description": "SQL injection", "confidence": 0.9, "source": "scanner"},
        ]
        result = engine.validate(findings)
        # Low confidence medium should be filtered, critical always kept
        assert len(result) >= 1
        assert any(f["type"] == "sqli" for f in result)

    def test_critical_always_kept(self, engine):
        """Should always keep critical findings regardless of confidence."""
        findings = [
            {"file": "x.py", "line": 1, "type": "rce", "severity": "critical",
             "description": "Remote code execution", "confidence": 0.5, "source": "scanner"},
        ]
        result = engine.validate(findings)
        assert len(result) == 1

    def test_multi_source_boost(self, engine):
        """Should boost confidence when multiple sources agree."""
        findings = [
            {"file": "app.py", "line": 10, "type": "xss", "severity": "high",
             "description": "XSS found", "confidence": 0.6, "source": "scanner"},
            {"file": "app.py", "line": 12, "type": "xss", "severity": "high",
             "description": "XSS detected", "confidence": 0.6, "source": "reviewer"},
        ]
        result = engine.validate(findings)
        # Both should have boosted confidence
        for f in result:
            assert f.get("confidence", 0) > 0.6

    def test_severity_sorting(self, engine):
        """Should sort by severity (critical first)."""
        findings = [
            {"file": "a.py", "line": 1, "type": "style", "severity": "low",
             "description": "Style issue", "confidence": 0.9, "source": "reviewer"},
            {"file": "b.py", "line": 2, "type": "sqli", "severity": "critical",
             "description": "SQL injection", "confidence": 0.9, "source": "scanner"},
            {"file": "c.py", "line": 3, "type": "xss", "severity": "high",
             "description": "XSS", "confidence": 0.9, "source": "scanner"},
        ]
        result = engine.validate(findings)
        severities = [f["severity"] for f in result]
        assert severities.index("critical") < severities.index("high")
