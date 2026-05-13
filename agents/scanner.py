"""Scanner Agent — Static analysis and vulnerability detection."""

import asyncio
import re
from typing import Optional

from models.mimo_client import MiMoClient
from models.prompt_templates import SCANNER_SYSTEM_PROMPT, SCANNER_ANALYSIS_PROMPT


class ScannerAgent:
    """Scans code for vulnerabilities using pattern matching + LLM reasoning."""

    PATTERNS = {
        "hardcoded_secret": [
            r"(?i)(api[_-]?key|secret|password|token|private[_-]?key)\s*[=:]\s*[\"'][A-Za-z0-9+/=_-]{16,}[\"']",
            r"(?i)(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|glpat-[a-zA-Z0-9-]{20})",
        ],
        "sql_injection": [
            r"(?i)(execute|cursor\.execute|query)\s*\(\s*f[\"']",
            r"(?i)\+\s*[\"']\s*(SELECT|INSERT|UPDATE|DELETE|DROP)",
            r"(?i)\.format\(.*\).*(?:SELECT|INSERT|UPDATE|DELETE)",
        ],
        "xss": [
            r"(?i)innerHTML\s*=",
            r"(?i)document\.write\(",
            r"(?i)\$\(.*\)\.html\(",
            r"(?i)dangerouslySetInnerHTML",
        ],
        "ssrf": [
            r"(?i)requests\.(get|post|put|delete)\(.*\+",
            r"(?i)fetch\(.*\+",
            r"(?i)urllib\.request\.urlopen\(.*\+",
        ],
        "path_traversal": [
            r"(?i)open\(.*\+.*\)",
            r"\.\./",
            r"(?i)os\.path\.join\(.*request",
        ],
        "insecure_crypto": [
            r"(?i)(md5|sha1)\(",
            r"(?i)DES\.|Blowfish",
            r"(?i)random\.(random|randint|choice)\(",
        ],
        "race_condition": [
            r"(?i)time\.sleep.*check",
            r"(?i)if.*exists.*open",
        ],
    }

    def __init__(self, client: MiMoClient, config: dict):
        self.client = client
        self.config = config
        self.modules = config.get("modules", list(self.PATTERNS.keys()))
        self.parallel = config.get("parallel", True)
        self.max_workers = config.get("max_workers", 4)

    async def scan(self, chunks: list[dict]) -> list[dict]:
        """Scan all code chunks for vulnerabilities."""
        findings = []

        if self.parallel:
            semaphore = asyncio.Semaphore(self.max_workers)
            tasks = [self._scan_chunk(chunk, semaphore) for chunk in chunks]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, list):
                    findings.extend(result)
        else:
            for chunk in chunks:
                result = await self._scan_chunk(chunk)
                findings.extend(result)

        return findings

    async def _scan_chunk(self, chunk: dict, semaphore=None) -> list[dict]:
        """Scan a single code chunk."""
        if semaphore:
            async with semaphore:
                return await self._analyze_chunk(chunk)
        return await self._analyze_chunk(chunk)

    async def _analyze_chunk(self, chunk: dict) -> list[dict]:
        """Run pattern matching + LLM analysis on a chunk."""
        findings = []

        # Phase 1: Regex pattern matching (fast, no API calls)
        for vuln_type, patterns in self.PATTERNS.items():
            if vuln_type not in self.modules:
                continue
            for pattern in patterns:
                for i, line in enumerate(chunk["content"].split("\n"), 1):
                    if re.search(pattern, line):
                        findings.append({
                            "type": vuln_type,
                            "severity": self._get_severity(vuln_type),
                            "file": chunk["path"],
                            "line": i,
                            "code": line.strip(),
                            "description": f"Potential {vuln_type.replace('_', ' ')} detected",
                            "confidence": 0.7,
                            "source": "pattern_match",
                        })

        # Phase 2: LLM-powered deep analysis
        if chunk["size"] < 10000:
            llm_findings = await self._llm_analysis(chunk)
            findings.extend(llm_findings)

        return findings

    async def _llm_analysis(self, chunk: dict) -> list[dict]:
        """Use MiMo for deep vulnerability analysis."""
        try:
            prompt = SCANNER_ANALYSIS_PROMPT.format(
                language=chunk["language"],
                file_path=chunk["path"],
                code=chunk["content"][:8000],
            )

            response = await self.client.chat(
                system=SCANNER_SYSTEM_PROMPT,
                user=prompt,
                temperature=0.1,
            )

            return self._parse_llm_findings(response, chunk["path"])
        except Exception:
            return []

    def _parse_llm_findings(self, response: str, file_path: str) -> list[dict]:
        """Parse LLM response into structured findings."""
        findings = []
        lines = response.strip().split("\n")
        current_finding = {}

        for line in lines:
            if line.startswith("FINDING:"):
                if current_finding:
                    current_finding["file"] = file_path
                    current_finding["source"] = "llm_analysis"
                    findings.append(current_finding)
                current_finding = {"description": line[8:].strip()}
            elif line.startswith("SEVERITY:"):
                current_finding["severity"] = line[9:].strip().lower()
            elif line.startswith("LINE:"):
                try:
                    current_finding["line"] = int(line[5:].strip())
                except ValueError:
                    current_finding["line"] = 0
            elif line.startswith("CONFIDENCE:"):
                try:
                    current_finding["confidence"] = float(line[11:].strip())
                except ValueError:
                    current_finding["confidence"] = 0.5
            elif line.startswith("TYPE:"):
                current_finding["type"] = line[5:].strip()

        if current_finding and "description" in current_finding:
            current_finding["file"] = file_path
            current_finding["source"] = "llm_analysis"
            findings.append(current_finding)

        return findings

    @staticmethod
    def _get_severity(vuln_type: str) -> str:
        """Map vulnerability type to severity level."""
        severity_map = {
            "hardcoded_secret": "critical",
            "sql_injection": "critical",
            "ssrf": "high",
            "xss": "high",
            "path_traversal": "high",
            "race_condition": "medium",
            "insecure_crypto": "medium",
        }
        return severity_map.get(vuln_type, "medium")
