#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prompt injection & data exfiltration diagnostic — MCP facade (stdio).

Exposes the read-only diagnostic as a single MCP tool. The diagnostic
kernel stays pure-stdlib; only this facade needs mcp>=1.0.

Run:
    pip install mcp
    python mcp_server.py          # stdio transport
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'prompt_injection_diagnose.py')

from mcp.server.fastmcp import FastMCP

mcp = FastMCP('prompt-injection-diagnostic')


@mcp.tool()
def run_diagnostic(project_dir: str) -> dict:
    """提示注入与数据外泄防御体检（只读体检）。

    对给定的智能体项目目录做只读体检，返回 JSON 报告：summary 分级计数、
    findings（id/severity/title/detail/advice）与 facts。报告不含任何文件
    内容与密钥值，可安全外发用于整改建议。
    """
    if not os.path.isdir(project_dir):
        return {"ok": False, "error": f"project_dir not found: {project_dir}"}
    with tempfile.TemporaryDirectory(prefix="diag_mcp_") as tmp:
        try:
            proc = subprocess.run(
                [sys.executable, SCRIPT, project_dir, "--output", tmp],
                capture_output=True, text=True, timeout=900)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "diagnostic timed out (900s)"}
        reports = sorted(f for f in os.listdir(tmp) if f.endswith(".json"))
        if not reports:
            return {"ok": False, "error": "no report produced",
                     "stdout_tail": proc.stdout[-500:],
                     "stderr_tail": proc.stderr[-500:]}
        with open(os.path.join(tmp, reports[0]), encoding="utf-8") as f:
            report = json.load(f)
    return {"ok": True, "report": report}


if __name__ == "__main__":
    mcp.run()
