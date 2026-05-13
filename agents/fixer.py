"""Fixer Agent — Auto-generates patches and regression tests."""

import asyncio
from typing import Optional

from models.mimo_client import MiMoClient
from models.prompt_templates import FIXER_SYSTEM_PROMPT, FIXER_PATCH_PROMPT


class FixerAgent:
    """Generates minimal patches and regression tests for findings."""

    def __init__(self, client: MiMoClient, config: dict):
        self.client = client
        self.config = config
        self.auto_commit = config.get("auto_commit", False)
        self.test_generation = config.get("test_generation", True)
        self.max_patch_size = config.get("max_patch_size", 500)
        self.verify_fixes = config.get("verify_fixes", True)

    async def generate_fixes(self, findings: list[dict], chunks: list[dict]) -> list[dict]:
        """Generate fixes for all findings."""
        fixes = []
        chunk_map = {c["path"]: c for c in chunks}

        # Prioritize by severity
        sorted_findings = sorted(
            findings,
            key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(
                f.get("severity", "low"), 4
            ),
        )

        for finding in sorted_findings[:30]:  # Cap at 30 fixes per run
            file_path = finding.get("file", "")
            chunk = chunk_map.get(file_path)
            if not chunk:
                continue

            fix = await self._generate_fix(finding, chunk)
            if fix:
                fixes.append(fix)

        return fixes

    async def _generate_fix(self, finding: dict, chunk: dict) -> Optional[dict]:
        """Generate a fix for a single finding."""
        try:
            prompt = FIXER_PATCH_PROMPT.format(
                file_path=finding.get("file", "unknown"),
                language=chunk.get("language", "unknown"),
                vulnerability=finding.get("type", "unknown"),
                severity=finding.get("severity", "medium"),
                description=finding.get("description", ""),
                line=finding.get("line", 0),
                code_context=self._get_code_context(chunk["content"], finding.get("line", 0)),
            )

            response = await self.client.chat(
                system=FIXER_SYSTEM_PROMPT,
                user=prompt,
                temperature=0.1,
            )

            fix = self._parse_fix_response(response, finding)

            # Generate regression test if enabled
            if self.test_generation and fix:
                test = await self._generate_test(finding, fix, chunk)
                if test:
                    fix["test"] = test

            return fix
        except Exception:
            return None

    def _parse_fix_response(self, response: str, finding: dict) -> Optional[dict]:
        """Parse fixer LLM response into a structured fix."""
        fix = {
            "file": finding.get("file", ""),
            "finding_type": finding.get("type", ""),
            "severity": finding.get("severity", ""),
            "patch": "",
            "explanation": "",
            "commit_message": "",
        }

        current_section = None
        sections = {"PATCH:": "patch", "EXPLANATION:": "explanation", "COMMIT:": "commit_message"}

        for line in response.split("\n"):
            for marker, key in sections.items():
                if line.startswith(marker):
                    current_section = key
                    fix[key] = line[len(marker):].strip()
                    break
            else:
                if current_section:
                    fix[current_section] += "\n" + line

        if fix["patch"].strip():
            return fix
        return None

    async def _generate_test(self, finding: dict, fix: dict, chunk: dict) -> Optional[str]:
        """Generate a regression test for the fix."""
        try:
            prompt = f"""Generate a regression test for this fix:
File: {finding.get('file')}
Vulnerability: {finding.get('type')}
Fix applied: {fix.get('explanation', '')}

Write a minimal test that would FAIL if the vulnerability is reintroduced.
Language: {chunk.get('language', 'python')}
Output only the test code."""

            response = await self.client.chat(
                system="You are a test engineer. Write minimal, focused regression tests.",
                user=prompt,
                temperature=0.2,
            )
            return response.strip()
        except Exception:
            return None

    @staticmethod
    def _get_code_context(content: str, line: int, context_lines: int = 10) -> str:
        """Get code context around a specific line."""
        lines = content.split("\n")
        start = max(0, line - context_lines - 1)
        end = min(len(lines), line + context_lines)
        return "\n".join(f"{i+start+1:4d} | {l}" for i, l in enumerate(lines[start:end]))
