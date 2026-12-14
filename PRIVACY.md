# Privacy Policy — CleanTx Guard MCP

**Effective Date:** December 14, 2026  
**Operator:** D!g!tal Factory (`meanusarcanus`)  
**Contact:** `meanusarcanus@gmail.com`

## 1. Overview
CleanTx Guard MCP is a stateless Web3 pre-flight transaction security server that decodes EVM calldata, simulates token balance changes, and audits smart contract approval/drainer risks across Base, Ethereum, Arbitrum, Optimism, and Polygon.

## 2. Data We Process
- **Public On-Chain & Transaction Inputs:** Target contract addresses, sender addresses, raw transaction calldata, chain IDs, and transaction hashes submitted to our endpoints (`/mcp`, `/api/v1/*`, `/demo`).
- **Rate-Limiting Metadata (`/demo` only):** Client IP address or optional `X-Wallet-Address` header is stored transiently in memory (up to 24 hours) solely to enforce the free daily demo quota.
- **No Private Keys or PII:** CleanTx Guard MCP **never** requests, receives, or stores wallet private keys, seed phrases, or personally identifiable information (PII).

## 3. Data Retention & Caching
- **Stateless Execution:** Transaction simulation requests and risk audit outputs are processed in memory and are **not** persisted to a database.
- **Public Contract Metadata Cache:** Publicly available smart contract ABIs, Sourcify verification flags, and proxy/age metadata are cached for up to 24 hours to minimize RPC latency.

## 4. Third-Party Infrastructure
To fulfill requests, public blockchain data may be queried from:
- Public EVM RPC nodes (e.g., Base, PublicNode, LlamaRPC, dRPC) and Sourcify / OpenChain 4byte signature databases.
- Hosting & billing providers: Railway (standalone x402 endpoint), x402 Base USDC payment facilitator (`x402.org`), and Apify (Standby MCP / Pay-Per-Event runtime).

## 5. Contact
For privacy or security inquiries, contact `meanusarcanus@gmail.com` or open an issue at https://github.com/meanusarcanus/cleantx-guard-mcp.
