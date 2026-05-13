# MiMo Agent Reviewer — Architecture

## System Design

### Multi-Agent Collaboration Model

The system uses a **hierarchical multi-agent architecture** where a central Orchestrator decomposes tasks and routes them to specialized agents. Each agent operates independently but shares context through a structured message-passing protocol.

```
                    ┌─────────────────┐
                    │   USER INPUT    │
                    │  (repo URL or   │
                    │   local path)   │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │  ORCHESTRATOR   │
                    │                 │
                    │ • Parse input   │
                    │ • Clone repo    │
                    │ • Decompose AST │
                    │ • Route tasks   │
                    │ • Aggregate     │
                    └──┬─────┬─────┬──┘
                       │     │     │
          ┌────────────┘     │     └────────────┐
          │                  │                  │
  ┌───────▼───────┐ ┌───────▼───────┐ ┌───────▼───────┐
  │    SCANNER    │ │   REVIEWER    │ │     FIXER     │
  │               │ │               │ │               │
  │ Pattern Match │ │ Chain-of-     │ │ Patch Gen     │
  │ + LLM Deep   │ │ Thought       │ │ + Test Gen    │
  │ Analysis      │ │ Analysis      │ │ + Verify      │
  └───────┬───────┘ └───────┬───────┘ └───────┬───────┘
          │                  │                  │
          └──────────┬───────┘──────────────────┘
                     │
            ┌────────▼────────┐
            │    CONSENSUS    │
            │                 │
            │ • Deduplicate   │
            │ • Cross-validate│
            │ • Boost/filter  │
            │ • Rank          │
            └────────┬────────┘
                     │
            ┌────────▼────────┐
            │    REPORTER     │
            │                 │
            │ • Markdown      │
            │ • SARIF         │
            │ • JSON          │
            └─────────────────┘
```

### Data Flow

1. **Input** → Repository URL or local path
2. **Clone** → Shallow clone (depth=1) for remote repos
3. **Decompose** → AST parsing, file discovery, chunk creation
4. **Parallel Scan** → Scanner runs regex + LLM on all chunks concurrently
5. **Deep Review** → Reviewer gets scanner context, applies CoT reasoning
6. **Fix Generation** → Fixer creates patches for confirmed findings
7. **Consensus** → Cross-validate, deduplicate, boost multi-source findings
8. **Report** → Structured output in chosen format

### Agent Communication Protocol

Agents communicate through structured dictionaries (findings):

```python
{
    "type": "sql_injection",        # Vulnerability category
    "severity": "critical",         # critical|high|medium|low
    "file": "app/db.py",           # Relative file path
    "line": 42,                     # Line number
    "code": "cursor.execute(f\"..\")",  # Code snippet
    "description": "SQL injection via f-string interpolation",
    "confidence": 0.92,             # 0.0 - 1.0
    "source": "scanner",            # Which agent found it
    "suggestion": "Use parameterized queries",  # Fix suggestion
}
```

### MiMo Model Integration

The system uses MiMo's strengths:

- **128K context window** — Can analyze entire files without chunking
- **Chain-of-thought** — Deep reasoning about complex vulnerability chains
- **Multi-turn** — Agents can ask follow-up questions about code context
- **Low latency** — Fast enough for CI/CD integration

### Consensus Algorithm

```
For each finding F:
  1. Group by (file, type, line ÷ 5)  # Approximate location grouping
  2. If group.size >= min_agreement:
     - Boost confidence by +0.2
     - Mark as multi_source_confirmed
  3. Filter: keep if confidence >= threshold OR severity in (critical, high)
  4. Sort by (severity_rank, -confidence)
```

This ensures:
- Critical findings are NEVER filtered out
- Multi-agent agreement increases confidence
- Low-confidence findings from single sources are pruned
