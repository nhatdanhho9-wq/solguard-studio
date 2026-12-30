#!/usr/bin/env python3
"""SolGuard Studio v2.0 — Opt-In Local GPU AI Triage Client (Zero External Deps).

Communicates with the local NVIDIA RTX 3060 FastAPI service (`http://127.0.0.1:8100` by default
via the dedicated gpu-node tunnel) at $0 API cost. Cleanly separated from the deterministic
static engine so static audits remain 100% deterministic and offline-safe.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

DEFAULT_GPU_TRIAGE_URL = os.environ.get("SOLGUARD_GPU_TRIAGE_URL", "http://127.0.0.1:8100")


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 45.0,
) -> Dict[str, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def get_triage_health(base_url: str = DEFAULT_GPU_TRIAGE_URL, timeout: float = 4.0) -> Dict[str, Any]:
    """Probe the opt-in local GPU triage service health without raising on offline node."""
    url = base_url.rstrip("/") + "/health"
    try:
        data = _http_json("GET", url, timeout=timeout)
        data.setdefault("reachable", True)
        data.setdefault("endpoint", base_url)
        return data
    except Exception as exc:
        return {
            "status": "offline",
            "ready": False,
            "reachable": False,
            "endpoint": base_url,
            "error": f"{type(exc).__name__}: {exc}",
            "layer": "opt-in-local-gpu-ai-triage",
            "deterministic_engine_untouched": True,
            "cost_usd": 0.0,
        }


def extract_source_context(source: str, line: int, radius: int = 12) -> str:
    """Slice a compact +/- radius line window around a finding for LLM context."""
    if not source:
        return ""
    lines = source.splitlines()
    if not lines:
        return ""
    start = max(0, line - 1 - radius)
    end = min(len(lines), line - 1 + radius + 1)
    return "\n".join(f"{i + 1:4d} | {lines[i]}" for i in range(start, end))


def triage_finding(
    finding: Dict[str, Any],
    source: str = "",
    base_url: str = DEFAULT_GPU_TRIAGE_URL,
    timeout: float = 60.0,
    max_new_tokens: int = 384,
) -> Dict[str, Any]:
    """Send ONE deterministic finding to the opt-in local RTX 3060 AI Triage service."""
    line = max(1, int(finding.get("line") or 1))
    payload = {
        "rule_id": str(finding.get("rule_id", "SOL-000")),
        "severity": str(finding.get("severity", "HIGH")),
        "title": str(finding.get("title", "SolGuard Finding")),
        "file": str(finding.get("file", "lib.rs")),
        "line": line,
        "snippet": str(finding.get("snippet", "")),
        "root_cause": str(finding.get("root_cause", "")),
        "fix": str(finding.get("fix", "")),
        "source_context": extract_source_context(source, line),
        "max_new_tokens": max_new_tokens,
    }
    url = base_url.rstrip("/") + "/triage"
    try:
        return _http_json("POST", url, payload=payload, timeout=timeout)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {
            "ok": False,
            "status_code": exc.code,
            "error": body or str(exc),
            "layer": "opt-in-local-gpu-ai-triage",
            "deterministic_engine_untouched": True,
            "cost_usd": 0.0,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "layer": "opt-in-local-gpu-ai-triage",
            "deterministic_engine_untouched": True,
            "cost_usd": 0.0,
        }


def triage_report(
    report: Dict[str, Any],
    files_map: Optional[Dict[str, str]] = None,
    max_findings: int = 3,
    base_url: str = DEFAULT_GPU_TRIAGE_URL,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    """Triage the top-N highest-severity findings in a deterministic audit report."""
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings = sorted(
        list(report.get("findings", [])),
        key=lambda f: (sev_order.get(str(f.get("severity", "LOW")).upper(), 9), int(f.get("line") or 1)),
    )[: max(1, min(5, max_findings))]
    if not findings:
        return {
            "ok": True,
            "count": 0,
            "results": [],
            "layer": "opt-in-local-gpu-ai-triage",
            "deterministic_engine_untouched": True,
            "cost_usd": 0.0,
        }
    fmap = files_map or {}
    payload = {
        "findings": [
            {
                "rule_id": str(f.get("rule_id", "SOL-000")),
                "severity": str(f.get("severity", "HIGH")),
                "title": str(f.get("title", "SolGuard Finding")),
                "file": str(f.get("file", "lib.rs")),
                "line": max(1, int(f.get("line") or 1)),
                "snippet": str(f.get("snippet", "")),
                "root_cause": str(f.get("root_cause", "")),
                "fix": str(f.get("fix", "")),
                "source_context": extract_source_context(fmap.get(str(f.get("file", "")), ""), int(f.get("line") or 1)),
            }
            for f in findings
        ]
    }
    url = base_url.rstrip("/") + "/explain-batch"
    try:
        return _http_json("POST", url, payload=payload, timeout=timeout)
    except Exception as exc:
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "layer": "opt-in-local-gpu-ai-triage",
            "deterministic_engine_untouched": True,
            "cost_usd": 0.0,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard Local GPU AI Triage CLI ($0 API cost).")
    parser.add_argument("--url", default=DEFAULT_GPU_TRIAGE_URL, help="GPU triage endpoint URL.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("health", help="Check local RTX 3060 triage service health.")
    p_tri = sub.add_parser("triage", help="Triage findings from a SolGuard JSON report.")
    p_tri.add_argument("report_json", help="Path to SolGuard JSON output file.")
    p_tri.add_argument("--max", type=int, default=3, help="Max findings to triage (1-5).")
    args = parser.parse_args(argv)

    if args.cmd == "health":
        res = get_triage_health(args.url)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ready") else 1

    with open(args.report_json, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    res = triage_report(report, max_findings=args.max, base_url=args.url)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
