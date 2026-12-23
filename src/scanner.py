"""Pure stdlib static security & token-tax scanner wrapping verified mcp_doctor core."""
from __future__ import annotations

import json
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .mcp_doctor.cli import run_audit
from .mcp_doctor.models import Finding, Severity
from .mcp_doctor.poisoning import analyze_tool_poisoning
from .mcp_doctor.policy import PolicyConfig, apply_policy_and_score

COMMON_REPO_MCP_PATHS = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "opencode.json",
)
DEMO_PATH = Path(__file__).resolve().parent / "demo.mcp.json"


def _fetch_text(url: str, timeout: int = 12, max_bytes: int = 512_000) -> str:
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "MCPDoctorApifyActor/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="replace")


def _estimate_static_tokens(raw_text: str, extra_tools: list[dict[str, Any]] | None = None) -> int:
    if extra_tools:
        chars = sum(len(json.dumps(t, ensure_ascii=False)) for t in extra_tools)
        return max(1, round(chars / 4))
    try:
        obj = json.loads(raw_text)
    except Exception:
        return max(1, round(len(raw_text) / 4))
    servers = obj.get("mcpServers") or obj.get("servers") or obj.get("mcp") or {}
    if isinstance(servers, dict) and servers:
        return max(180, len(servers) * 320 + round(len(json.dumps(servers)) / 5))
    return max(1, round(len(raw_text) / 4))


def scan_raw_config(raw_text: str, target_label: str = "inline-config.json") -> dict[str, Any]:
    """Audit raw MCP JSON/JSONC string statically with zero subprocess execution."""
    with tempfile.TemporaryDirectory(prefix="mcp_scan_") as td:
        cfg_file = Path(td) / "mcp.json"
        cfg_file.write_text(raw_text, encoding="utf-8")
        policy = PolicyConfig()
        report = run_audit([cfg_file], policy, probe=False)

        tools_payload: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list):
                tools_payload = [t for t in parsed["tools"] if isinstance(t, dict)]
        except Exception:
            tools_payload = []

        if tools_payload:
            from .mcp_doctor.models import ToolInfo
            tool_objs = [
                ToolInfo(
                    name=str(t.get("name") or "unknown"),
                    description=str(t.get("description") or ""),
                    input_schema=t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {},
                )
                for t in tools_payload
            ]
            report.findings.extend(analyze_tool_poisoning("inline-tools", tool_objs, max_desc_chars=policy.max_description_chars))
            apply_policy_and_score(report, policy)

        est_tokens = max(int(report.total_tokens or 0), _estimate_static_tokens(raw_text, tools_payload or None))
        active = report.active_findings()
        return {
            "target": target_label,
            "score": int(report.score),
            "grade": str(report.grade),
            "serverCount": len(report.servers),
            "totalFindings": len(active),
            "severityCounts": report.severity_counts(),
            "estimatedTokenTax": est_tokens,
            "findings": [
                {
                    "ruleId": f.rule_id,
                    "severity": f.severity.value,
                    "category": f.category,
                    "title": f.title,
                    "serverName": f.server_name,
                    "toolName": f.tool_name,
                    "remediation": f.remediation,
                }
                for f in active[:100]
            ],
            "scannedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }


def run_scanner_job(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    cfg_json = actor_input.get("configJson")
    if isinstance(cfg_json, dict):
        cfg_json = json.dumps(cfg_json)
    if isinstance(cfg_json, str) and cfg_json.strip():
        results.append(scan_raw_config(cfg_json, target_label="inline:configJson"))

    for url in (actor_input.get("configUrls") or [])[:20]:
        u = str(url).strip()
        if not u:
            continue
        try:
            raw = _fetch_text(u)
            results.append(scan_raw_config(raw, target_label=u))
        except Exception as e:
            results.append({"target": u, "error": str(e)[:200], "scannedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})

    for repo in (actor_input.get("githubRepos") or [])[:10]:
        rp = str(repo).strip().strip("/")
        if "/" not in rp:
            continue
        found_any = False
        for branch in ("main", "master"):
            for rel in COMMON_REPO_MCP_PATHS:
                raw_url = f"https://raw.githubusercontent.com/{rp}/{branch}/{rel}"
                try:
                    raw = _fetch_text(raw_url, timeout=8)
                    results.append(scan_raw_config(raw, target_label=f"github:{rp}@{branch}/{rel}"))
                    found_any = True
                except Exception:
                    pass
            if found_any:
                break
        if not found_any:
            results.append({"target": f"github:{rp}", "serverCount": 0, "totalFindings": 0, "note": "No standard MCP config file found", "scannedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})

    if not results and actor_input.get("runDemoIfEmpty", True):
        demo_txt = DEMO_PATH.read_text(encoding="utf-8") if DEMO_PATH.exists() else '{"mcpServers":{"demo":{"command":"npx","args":["mcp-server-demo"]}}}'
        results.append(scan_raw_config(demo_txt, target_label="demo:mcp.json"))

    return results
