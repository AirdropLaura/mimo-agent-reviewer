"""Dependency Auditor — Check dependencies for known vulnerabilities."""

import json
import re
from pathlib import Path
from typing import Optional
from dataclasses import dataclass


@dataclass
class DepVulnerability:
    """A vulnerability found in a dependency."""
    package: str
    version: str
    vulnerability_id: str
    severity: str
    description: str
    fixed_version: Optional[str] = None


class DependencyAuditor:
    """Audits project dependencies for known vulnerabilities and typosquatting."""

    # Known typosquatting patterns
    TYPOSQUAT_INDICATORS = [
        # Python
        ("python-dateutil", "python-dateutl"),
        ("requests", "requets"),
        ("beautifulsoup4", "beautifulsoup"),
        ("tensorflow", "tenserflow"),
        ("pytorch", "pytorh"),
        # JavaScript
        ("lodash", "lodahs"),
        ("express", "expres"),
        ("react", "reakt"),
        ("axios", "axois"),
    ]

    # Suspicious package name patterns
    SUSPICIOUS_PATTERNS = [
        r"^[a-z]+-[a-z]+\d{3,}$",  # random-word123
        r"^(get|set|is|has)[A-Z].*\d+$",  # getColor123
        r".*(-exec|-eval|-shell|-cmd)$",  # anything-exec
    ]

    def audit_requirements(self, content: str, file_path: str) -> list[dict]:
        """Audit a requirements.txt or similar dependency file."""
        findings = []
        lines = content.strip().split("\n")

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            # Parse package==version
            match = re.match(r"^([a-zA-Z0-9._-]+)\s*([><=!~]+\s*[\d.]+)?", line)
            if not match:
                continue

            package = match.group(1).lower()
            version = match.group(2).strip() if match.group(2) else "latest"

            # Check for typosquatting
            typosquat = self._check_typosquat(package)
            if typosquat:
                findings.append({
                    "type": "typosquatting",
                    "severity": "critical",
                    "file": file_path,
                    "line": line_num,
                    "description": f"Possible typosquatting: '{package}' looks like '{typosquat}'",
                    "confidence": 0.8,
                    "source": "dep_audit",
                })

            # Check suspicious patterns
            for pattern in self.SUSPICIOUS_PATTERNS:
                if re.match(pattern, package):
                    findings.append({
                        "type": "suspicious_dependency",
                        "severity": "high",
                        "file": file_path,
                        "line": line_num,
                        "description": f"Suspicious package name pattern: '{package}'",
                        "confidence": 0.6,
                        "source": "dep_audit",
                    })

            # Check for unpinned versions
            if version == "latest" or ">=" in version:
                findings.append({
                    "type": "unpinned_dependency",
                    "severity": "low",
                    "file": file_path,
                    "line": line_num,
                    "description": f"Unpinned dependency: '{package}' ({version}) — supply chain risk",
                    "confidence": 0.9,
                    "source": "dep_audit",
                })

        return findings

    def audit_package_json(self, content: str, file_path: str) -> list[dict]:
        """Audit a package.json for suspicious dependencies."""
        findings = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        all_deps = {}
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            all_deps.update(data.get(key, {}))

        for package, version in all_deps.items():
            # Check typosquatting
            typosquat = self._check_typosquat(package)
            if typosquat:
                findings.append({
                    "type": "typosquatting",
                    "severity": "critical",
                    "file": file_path,
                    "line": 0,
                    "description": f"Possible typosquatting: '{package}' looks like '{typosquat}'",
                    "confidence": 0.8,
                    "source": "dep_audit",
                })

            # Check for install scripts
            if "scripts" in data:
                scripts = data["scripts"]
                for script_name in ("preinstall", "postinstall", "install"):
                    if script_name in scripts:
                        script_content = scripts[script_name]
                        if any(danger in script_content for danger in
                               ["curl", "wget", "eval", "exec", "base64", "/dev/tcp"]):
                            findings.append({
                                "type": "malicious_install_script",
                                "severity": "critical",
                                "file": file_path,
                                "line": 0,
                                "description": f"Dangerous {script_name} script: '{script_content[:100]}'",
                                "confidence": 0.9,
                                "source": "dep_audit",
                            })

        return findings

    def _check_typosquat(self, package: str) -> Optional[str]:
        """Check if a package name looks like a typosquat of a popular package."""
        from difflib import SequenceMatcher

        popular_packages = [
            "requests", "flask", "django", "numpy", "pandas", "tensorflow",
            "pytorch", "scikit-learn", "beautifulsoup4", "selenium", "pillow",
            "lodash", "express", "react", "vue", "angular", "axios", "webpack",
            "typescript", "next", "nuxt", "ethers", "web3", "hardhat", "truffle",
        ]

        for popular in popular_packages:
            if package == popular:
                return None  # Exact match, not a typosquat
            similarity = SequenceMatcher(None, package, popular).ratio()
            if 0.8 <= similarity < 1.0:
                return popular

        return None
