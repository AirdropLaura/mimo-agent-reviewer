#!/usr/bin/env python3
"""MiMo Agent Reviewer — Multi-Agent Code Review System"""

import argparse
import asyncio
import os
import sys
import yaml
from pathlib import Path

from agents.orchestrator import Orchestrator
from models.mimo_client import MiMoClient


def load_config(config_path: str = "config.yaml") -> dict:
    """Load configuration from YAML file."""
    path = Path(config_path)
    if not path.exists():
        print(f"[!] Config not found: {config_path}, using defaults")
        return get_default_config()
    with open(path) as f:
        return yaml.safe_load(f)


def get_default_config() -> dict:
    """Return default configuration."""
    return {
        "model": {
            "primary": "mimo-2.5-large",
            "fallback": "mimo-2.5-small",
            "base_url": os.getenv("MIMO_BASE_URL", "https://api.xiaomimimo.com/v1"),
            "api_key": os.getenv("MIMO_API_KEY", ""),
        },
        "agents": {
            "scanner": {
                "modules": ["sql_injection", "xss", "ssrf", "secrets", "crypto", "deps", "race_condition"],
                "parallel": True,
                "max_workers": 4,
            },
            "reviewer": {
                "depth": "deep",
                "context_window": 32000,
                "chain_of_thought": True,
            },
            "fixer": {
                "auto_commit": False,
                "test_generation": True,
                "max_patch_size": 500,
            },
        },
        "consensus": {
            "min_agreement": 2,
            "confidence_threshold": 0.75,
        },
        "output": {
            "format": "markdown",
            "severity_filter": "medium",
        },
    }


async def run_review(args: argparse.Namespace, config: dict):
    """Execute the multi-agent review pipeline."""
    client = MiMoClient(
        api_key=config["model"]["api_key"],
        base_url=config["model"]["base_url"],
        model=config["model"]["primary"],
    )

    orchestrator = Orchestrator(client=client, config=config)

    # Determine target
    if args.repo:
        print(f"[*] Cloning repository: {args.repo}")
        target_path = await orchestrator.clone_repo(args.repo, branch=args.branch)
    elif args.path:
        target_path = Path(args.path).resolve()
        if not target_path.exists():
            print(f"[!] Path not found: {args.path}")
            sys.exit(1)
    else:
        print("[!] Specify --repo or --path")
        sys.exit(1)

    print(f"[*] Target: {target_path}")
    print(f"[*] Model: {config['model']['primary']}")
    print(f"[*] Agents: {args.agents or 'all'}")
    print()

    # Select agents
    active_agents = args.agents.split(",") if args.agents else ["scanner", "reviewer", "fixer"]

    # Run pipeline
    results = await orchestrator.run_pipeline(
        target_path=target_path,
        agents=active_agents,
        severity_filter=config["output"]["severity_filter"],
    )

    # Generate report
    report = orchestrator.generate_report(results, format=config["output"]["format"])

    # Output
    output_path = Path(args.output) if args.output else Path("review_report.md")
    output_path.write_text(report)
    print(f"\n[✓] Report saved: {output_path}")
    print(f"[✓] Findings: {results['total_findings']} ({results['critical']} critical, {results['high']} high)")

    return results


def main():
    parser = argparse.ArgumentParser(
        description="MiMo Agent Reviewer — Multi-Agent Code Review System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--repo", help="GitHub repository URL to review")
    parser.add_argument("--path", help="Local directory path to review")
    parser.add_argument("--branch", default="main", help="Branch to review (default: main)")
    parser.add_argument("--agents", help="Comma-separated agents: scanner,reviewer,fixer")
    parser.add_argument("--output", help="Output report path (default: review_report.md)")
    parser.add_argument("--config", default="config.yaml", help="Config file path")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")

    args = parser.parse_args()
    config = load_config(args.config)

    # Override API key from env if not in config
    if not config["model"]["api_key"]:
        config["model"]["api_key"] = os.getenv("MIMO_API_KEY", "")

    if not config["model"]["api_key"]:
        print("[!] Warning: MIMO_API_KEY not set. Set it in .env or environment.")

    asyncio.run(run_review(args, config))


if __name__ == "__main__":
    main()
