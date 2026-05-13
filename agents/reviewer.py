"""Reviewer Agent — Deep code review with chain-of-thought reasoning."""

import asyncio
from typing import Optional

from models.mimo_client import MiMoClient
from models.prompt_templates import REVIEWER_SYSTEM_PROMPT, REVIEWER_ANALYSIS_PROMPT


class ReviewerAgent:
    """Performs deep code review using LLM chain-of-thought reasoning."""

    def __init__(self, client: MiMoClient, config: dict):
        self.client = client
        self.config = config
        self.depth = config.get("depth", "deep")
        self.context_window = config.get("context_window", 32000)
        self.chain_of_thought = config.get("chain_of_thought", True)
        self.focus_areas = config.get("focus_areas", [
            "security", "performance", "architecture", "best_practices"
        ])

    async def review(self, chunks: list[dict], context: list[dict] = None) -> list[dict]:
        """Review all code chunks with deep analysis."""
        findings = []
        scanner_context = self._summarize_scanner_findings(context or [])

        # Batch chunks based on depth setting
        batch_size = {"deep": 1, "standard": 3, "quick": 5}.get(self.depth, 1)

        for i in range(0, len(chunks), batch_size):
            batch = chunks[i:i + batch_size]
            batch_findings = await self._review_batch(batch, scanner_context)
            findings.extend(batch_findings)

        return findings

    async def _review_batch(self, batch: list[dict], scanner_context: str) -> list[dict]:
        """Review a batch of code chunks."""
        combined_code = "\n\n".join([
            f"--- {chunk['path']} ({chunk['language']}) ---\n{chunk['content'][:4000]}"
            for chunk in batch
        ])

        prompt = REVIEWER_ANALYSIS_PROMPT.format(
            code=combined_code[:self.context_window],
            focus_areas=", ".join(self.focus_areas),
            scanner_context=scanner_context,
            depth=self.depth,
        )

        try:
            response = await self.client.chat(
                system=REVIEWER_SYSTEM_PROMPT,
                user=prompt,
                temperature=0.2,
            )
            return self._parse_review_findings(response, batch)
        except Exception:
            return []

    def _parse_review_findings(self, response: str, batch: list[dict]) -> list[dict]:
        """Parse reviewer LLM response into findings."""
        findings = []
        lines = response.strip().split("\n")
        current = {}

        for line in lines:
            if line.startswith("ISSUE:"):
                if current and "description" in current:
                    findings.append(current)
                current = {
                    "description": line[6:].strip(),
                    "source": "reviewer_agent",
                    "file": batch[0]["path"] if batch else "unknown",
                }
            elif line.startswith("SEVERITY:"):
                current["severity"] = line[9:].strip().lower()
            elif line.startswith("CATEGORY:"):
                current["type"] = line[9:].strip().lower().replace(" ", "_")
            elif line.startswith("LINE:"):
                try:
                    current["line"] = int(line[5:].strip())
                except ValueError:
                    current["line"] = 0
            elif line.startswith("SUGGESTION:"):
                current["suggestion"] = line[11:].strip()
            elif line.startswith("CONFIDENCE:"):
                try:
                    current["confidence"] = float(line[11:].strip())
                except ValueError:
                    current["confidence"] = 0.6

        if current and "description" in current:
            findings.append(current)

        return findings

    @staticmethod
    def _summarize_scanner_findings(findings: list[dict]) -> str:
        """Summarize scanner findings as context for reviewer."""
        if not findings:
            return "No prior scanner findings."

        summary_lines = [f"Scanner found {len(findings)} issues:"]
        for f in findings[:20]:
            summary_lines.append(
                f"  - [{f.get('severity', '?')}] {f.get('type', '?')} in {f.get('file', '?')}:{f.get('line', '?')}"
            )
        return "\n".join(summary_lines)
