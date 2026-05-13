# Agent Prompt Engineering

## Design Principles

1. **Structured Output** — All agents use strict output formats for reliable parsing
2. **Minimal Temperature** — Low temperature (0.1-0.2) for consistent, deterministic results
3. **Context Injection** — Scanner findings are injected into Reviewer context
4. **Graceful Degradation** — If LLM fails, fall back to pattern-matching results

## Prompt Architecture

### Scanner Agent

The Scanner uses a two-phase approach:
- **Phase 1 (Fast):** Regex pattern matching — zero API calls, instant results
- **Phase 2 (Deep):** LLM analysis for complex vulnerabilities that regex can't catch

The LLM prompt is designed to:
- Focus on exploitable vulnerabilities (not style issues)
- Report exact line numbers
- Rate confidence honestly
- Minimize false positives

### Reviewer Agent

The Reviewer uses chain-of-thought prompting:
1. Understand the code's purpose
2. Trace data flow
3. Identify potential issues
4. Cross-reference with scanner findings
5. Provide actionable suggestions

Depth levels:
- **Deep:** One file at a time, full analysis
- **Standard:** 3 files per batch
- **Quick:** 5 files per batch, surface-level

### Fixer Agent

The Fixer generates:
1. Minimal unified diff patches
2. Clear explanations of why the fix works
3. Conventional commit messages
4. Regression tests (optional)

Key constraint: fixes must be MINIMAL — don't refactor unrelated code.

## Token Optimization

- Truncate code to 8K chars for scanner (most vulns are in first few hundred lines)
- Use context_window setting to cap reviewer input
- Batch small files together to reduce API calls
- Cache AST results to avoid re-parsing
