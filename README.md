# CleanTx Guard MCP

**Unified EVM Calldata Decoder, Balance-Diff Simulator & Wallet Drainer Pre-Flight Security MCP Server.**

CleanTx Guard MCP bundles three high-utility Web3 security tools into a single stateless Hono + Streamable HTTP MCP server with **dual-rail monetization**:

- **Channel A — Autonomous Agents (`x402` Base USDC):** Native HTTP `402 Payment Required` micropayments on Base (`eip155:8453`) with Coinbase Agentic Market / Bazaar discovery manifests (`/.well-known/x402.json`, `/.well-known/mcp.json`, `/SKILL.md`).
- **Channel B — Solo Builders & Workflow Platforms (Apify Standby PPE):** Automatic Apify Server Actor Pay-Per-Event (`Actor.charge`) mode when `APIFY_IS_AT_HOME=1`, plus OpenAPI 3.1 schema for n8n, Make, Claude, and Cursor.

---

## Tools & Pricing

| Tool / Endpoint | x402 Price (Base USDC) | Apify PPE Event | Purpose |
| :--- | :---: | :--- | :--- |
| `decode_and_simulate_tx` (`POST /api/v1/decode`) | `$0.005` | `tx_decode_call` | Sourcify + 4byte ABI decode & `eth_call` net balance-diff simulation |
| `check_approval_and_drainer_risk` (`POST /api/v1/risk-audit`) | `$0.01` | `tx_risk_audit_call` | Permit2, unlimited ERC-20 approve, `setApprovalForAll`, proxy, age & verification audit |
| `preflight_tx_guard` (`POST /api/v1/preflight`) | `$0.012` | `tx_guard_call` | Bundled 1-call decode + simulation + risk audit (< 150 tokens JSON) |
| `POST /demo` & `GET /health` | **Free** | **Free** | 3 free calls/day per IP or wallet to verify schema & latency |

Supported EVM chains out of the box (with $0 public RPC fallbacks): **Base (`8453`)**, **Ethereum (`1`)**, **Arbitrum (`42161`)**, **Optimism (`10`)**, **Polygon (`137`)**.

---

## Quick Start

```bash
npm install
cp .env.example .env
npm run dev
```

Run the automated verification suite:

```bash
npm test
```

---

## Integration Snippets

### 1. Claude Desktop / Cursor (`mcpServers`)

```json
{
  "mcpServers": {
    "cleantx-guard": {
      "url": "https://your-cleantx-guard-host/mcp"
    }
  }
}
```

### 2. Coinbase AgentKit / x402 Client (`@x402/fetch`)

```ts
import { wrapFetchWithPayment } from '@x402/fetch';

const paidFetch = wrapFetchWithPayment(fetch, walletClient);

const res = await paidFetch('https://your-cleantx-guard-host/api/v1/preflight', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    chain_id: 8453,
    to_address: '0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43',
    calldata: '0x7ff36ab5...',
    value_wei: '100000000000000000',
  }),
});
const guard = await res.json();
if (!guard.is_safe_to_sign) throw new Error(`Blocked: ${guard.flags.join(', ')}`);
```

### 3. ElizaOS Character Plugin Config

```json
{
  "plugins": ["@elizaos/plugin-mcp"],
  "settings": {
    "mcp": {
      "servers": {
        "cleantx-guard": {
          "type": "streamable-http",
          "url": "https://your-cleantx-guard-host/mcp"
        }
      }
    }
  }
}
```

### 4. n8n / Make HTTP Node (Apify Standby or x402)

- **Method:** `POST`
- **URL:** `https://<actor-standby-url>.apify.actor/api/v1/preflight`
- **Header:** `Authorization: Bearer <APIFY_API_TOKEN>`
- **Body (JSON):**
  ```json
  {
    "chain_id": 8453,
    "to_address": "{{$json.to}}",
    "calldata": "{{$json.data}}",
    "value_wei": "{{$json.value}}"
  }
  ```

---

## Deployment

### Deploy to Apify Store (Channel B — Standby MCP + PPE)

```bash
npm install -g apify-cli
apify login
apify push
```

Then enable **Standby Mode** and import `.actor/ppe_event_config.json` in Apify Console → Publication → Monetization (Pay-Per-Event).

### Deploy to Railway / Fly.io (Channel A — x402 Base USDC)

Set environment variables:
- `X402_PAY_TO_ADDRESS=0xYourBaseUSDCWallet`
- `PUBLIC_BASE_URL=https://your-domain.com`
- `X402_ENABLED=true`

Deploy directly with the included `Dockerfile`:
```bash
fly launch --dockerfile Dockerfile
```

### Deploy to Cloudflare Workers

`src/server.ts` exports the Hono app as `export default app`, compatible with `wrangler` (`nodejs_compat` flag enabled).
