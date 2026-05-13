"""Consensus Engine — Cross-validates findings and reduces false positives."""

from collections import defaultdict
from difflib import SequenceMatcher


class ConsensusEngine:
    """Cross-validates findings from multiple agents to reduce false positives."""

    def __init__(self, config: dict):
        self.min_agreement = config.get("min_agreement", 2)
        self.confidence_threshold = config.get("confidence_threshold", 0.75)
        self.dedup_similarity = config.get("dedup_similarity", 0.85)

    def validate(self, findings: list[dict]) -> list[dict]:
        """Validate findings through consensus and deduplication."""
        # Step 1: Deduplicate similar findings
        deduped = self._deduplicate(findings)

        # Step 2: Boost confidence for findings confirmed by multiple sources
        boosted = self._boost_multi_source(deduped)

        # Step 3: Filter by confidence threshold
        validated = [
            f for f in boosted
            if f.get("confidence", 0) >= self.confidence_threshold
            or f.get("severity") in ("critical", "high")  # Always keep critical/high
        ]

        # Step 4: Sort by severity then confidence
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        validated.sort(key=lambda f: (
            severity_order.get(f.get("severity", "info"), 4),
            -f.get("confidence", 0),
        ))

        return validated

    def _deduplicate(self, findings: list[dict]) -> list[dict]:
        """Remove duplicate/near-duplicate findings."""
        if not findings:
            return []

        unique = []
        for finding in findings:
            is_dup = False
            for existing in unique:
                if self._is_similar(finding, existing):
                    # Keep the one with higher confidence
                    if finding.get("confidence", 0) > existing.get("confidence", 0):
                        unique.remove(existing)
                        unique.append(finding)
                    is_dup = True
                    break
            if not is_dup:
                unique.append(finding)

        return unique

    def _is_similar(self, a: dict, b: dict) -> bool:
        """Check if two findings are similar enough to be duplicates."""
        # Same file + same line = likely duplicate
        if a.get("file") == b.get("file") and a.get("line") == b.get("line"):
            return True

        # Same file + same type + similar description
        if a.get("file") == b.get("file") and a.get("type") == b.get("type"):
            desc_a = a.get("description", "")
            desc_b = b.get("description", "")
            similarity = SequenceMatcher(None, desc_a, desc_b).ratio()
            if similarity >= self.dedup_similarity:
                return True

        return False

    def _boost_multi_source(self, findings: list[dict]) -> list[dict]:
        """Boost confidence for findings confirmed by multiple sources."""
        # Group by file + approximate location
        groups = defaultdict(list)
        for f in findings:
            key = (f.get("file", ""), f.get("type", ""), f.get("line", 0) // 5)
            groups[key].append(f)

        boosted = []
        for key, group in groups.items():
            if len(group) >= self.min_agreement:
                # Multiple agents agree — boost confidence
                for f in group:
                    f["confidence"] = min(1.0, f.get("confidence", 0.5) + 0.2)
                    f["multi_source_confirmed"] = True
            boosted.extend(group)

        return boosted
