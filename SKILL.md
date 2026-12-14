---
name: cleantx-guard-mcp
description: Pre-flight transaction security check, EVM calldata decoder, token balance-diff simulator, and wallet drainer / malicious Permit2 approval detector via MCP or x402 Base USDC HTTP.
version: 1.0.0
category: web3-security
chains: [8453, 1, 42161, 10, 137]
pricing:
  network: eip155:8453
  asset: USDC
  decode_and_simulate_tx: "$0.005"
  check_approval_and_drainer_risk: "$0.01"
  preflight_tx_guard: "$0.012"
---

# CleanTx Guard MCP — Autonomous Agent Skill

Call this service **before signing or broadcasting any EVM transaction** on Base (`8453`), Ethereum (`1`), Arbitrum (`42161`), Optimism (`10`), or Polygon (`137`).

Every response is strictly compressed to **< 150 tokens** of deterministic JSON with `is_safe_to_sign`, `risk_score` (`0-100`), `is_unlimited_approval`, `is_fresh_contract`, and net `balance_diffs`.

## Discovery Endpoints
- MCP Streamable HTTP: `POST /mcp` (free `initialize` and `tools/list`)
- Meta-MCP Manifest: `GET /.well-known/mcp.json`
- x402 Bazaar Manifest: `GET /.well-known/x402.json`
- OpenAPI 3.1 Schema: `GET /openapi.json`
- Free Health Check: `GET /health`
- Free Trial (3 calls/day): `POST /demo`

## Recommended Tool: `preflight_tx_guard` ($0.012 USDC on Base)

Combines ABI decoding, `eth_call` simulation, and multi-factor drainer/Permit2 risk auditing in a single round-trip.

### HTTP / x402 Call
```bash
curl -X POST https://<host>/api/v1/preflight \
  -H "Content-Type: application/json" \
  -d '{
    "chain_id": 8453,
    "to_address": "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43",
    "calldata": "0x7ff36ab5...",
    "value_wei": "100000000000000000"
  }'
```

### Handling HTTP 402 (x402 Base USDC)
1. First request without payment returns `402 Payment Required` with a Base64 JSON `PAYMENT-REQUIRED` header specifying Base (`eip155:8453`) USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), `amount`, and `payTo`.
2. Sign the EIP-3009 transfer authorization using your x402 client (`@x402/fetch`, Coinbase AgentKit, or ElizaOS x402 plugin).
3. Retry the exact same request with header `PAYMENT-SIGNATURE: <base64-payload>`.

## Decision Policy for Autonomous Trading Agents
- If `is_safe_to_sign === false` or `risk_score >= 35`: **ABORT signing immediately**.
- If `flags` includes `PERMIT2_UNLIMITED_APPROVAL`, `KNOWN_DRAINER_SPENDER`, `EOA_SPENDER`, or `NFT_SET_APPROVAL_FOR_ALL`: **BLOCK & ALERT**.
- If `sim_ok === false`: **DO NOT BROADCAST** (transaction will revert and waste gas).
