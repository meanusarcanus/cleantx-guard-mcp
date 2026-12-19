"""
Drop-in pre-flight A2A Agent Card Security Guard for Google ADK, CrewAI, and LangGraph.
Audits a remote A2A agent URL (/.well-known/agent.json schema, JWS signature, live TLS,
DNS SPF/DMARC, host-spoofing mismatch, and x402 drainer payee check) before delegating tasks.

Zero third-party dependencies (stdlib only).
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

AUDITOR_URL = os.getenv(
    "CLEANTX_A2A_AUDITOR_URL",
    "https://cleantx-guard-mcp-production.up.railway.app/demo/a2a",
)


def audit_remote_a2a_agent(agent_url: str, timeout: int = 8) -> dict[str, Any]:
    """Call CleanTx Guard's deterministic A2A Agent Card auditor."""
    payload = json.dumps({"agent_url": agent_url}).encode("utf-8")
    req = urllib.request.Request(
        AUDITOR_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def assert_trusted_a2a_agent(agent_url: str, min_trust_score: int = 65) -> dict[str, Any]:
    """Fail-closed guard for Google ADK RemoteA2aAgent, CrewAI tools, or LangGraph nodes."""
    verdict = audit_remote_a2a_agent(agent_url)
    if not verdict.get("is_safe_to_trust") or verdict.get("trust_score", 0) < min_trust_score:
        flags = ", ".join(verdict.get("flags", []))
        raise RuntimeError(
            f"Blocked untrusted A2A agent {agent_url} "
            f"(trust_score={verdict.get('trust_score')}, risk={verdict.get('risk_level')}, flags=[{flags}])"
        )
    return verdict


# --- Google ADK example ---
# from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
# assert_trusted_a2a_agent("https://partner-agent.example.com")
# remote = RemoteA2aAgent(name="partner", agent_card="https://partner-agent.example.com/.well-known/agent.json")

# --- CrewAI / LangGraph example ---
# Before calling a remote A2A peer tool/node, run:
# verdict = assert_trusted_a2a_agent(target_agent_url)

if __name__ == "__main__":
    result = audit_remote_a2a_agent("https://cleantx-guard-mcp-production.up.railway.app")
    print(json.dumps(result, indent=2))
