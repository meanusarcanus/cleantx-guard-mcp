import { BASE_USDC_ADDRESS, loadConfig, PRICING } from '../config.js';

export function buildMcpManifest() {
  const cfg = loadConfig();
  return {
    name: 'cleantx-guard-mcp',
    displayName: 'CleanTx Guard MCP',
    version: '1.0.0',
    description:
      'Pre-flight transaction security check, EVM calldata decoder, token balance-diff simulator, and wallet drainer / malicious Permit2 approval detector across Base, Ethereum, Arbitrum, Optimism, and Polygon.',
    homepage: cfg.publicBaseUrl,
    mcp: {
      transport: 'streamable-http',
      endpoint: `${cfg.publicBaseUrl}/mcp`,
    },
    authentication: {
      modes: ['x402-base-usdc', 'apify-ppe', 'free-demo'],
      x402Manifest: `${cfg.publicBaseUrl}/.well-known/x402.json`,
      demoEndpoint: `${cfg.publicBaseUrl}/demo`,
    },
    tools: [
      {
        name: 'preflight_tx_guard',
        description:
          'One-shot pre-flight transaction security check: decode EVM calldata before signing, simulate token balance change, and detect wallet drainer or malicious Permit2 approvals in under 150 tokens.',
        price_usd: PRICING.preflight.priceUsd,
      },
      {
        name: 'decode_and_simulate_tx',
        description:
          'Decode EVM calldata or transaction hash via Sourcify/4byte and simulate exact net ERC-20/native token balance change.',
        price_usd: PRICING.decode.priceUsd,
      },
      {
        name: 'check_approval_and_drainer_risk',
        description:
          'Detect wallet drainer and malicious Permit2, ERC-20 unlimited approve, or NFT setApprovalForAll traps with contract age, proxy, and bytecode verification audit.',
        price_usd: PRICING.riskAudit.priceUsd,
      },
    ],
    sla: {
      target_latency_ms: 250,
      max_output_tokens: 150,
      supported_chains: [8453, 1, 42161, 10, 137],
    },
  };
}

export function buildX402Manifest() {
  const cfg = loadConfig();
  return {
    x402Version: 2,
    service: {
      name: 'CleanTx Guard MCP',
      description:
        'Autonomous Web3 pre-flight transaction security check, EVM calldata decoder, balance-diff simulator, and Permit2/drainer risk auditor.',
      category: 'web3-security',
      tags: [
        'pre-flight transaction security check',
        'decode EVM calldata before signing',
        'detect wallet drainer and malicious Permit2 approval',
        'simulate token balance change',
        'base',
        'ethereum',
        'mcp',
      ],
      skillUrl: `${cfg.publicBaseUrl}/SKILL.md`,
      mcpEndpoint: `${cfg.publicBaseUrl}/mcp`,
      openapiUrl: `${cfg.publicBaseUrl}/openapi.json`,
      slaLatencyMs: 250,
    },
    payment: {
      network: cfg.x402Network,
      asset: BASE_USDC_ADDRESS,
      assetSymbol: 'USDC',
      decimals: 6,
      payTo: cfg.x402PayToAddress,
      facilitator: cfg.x402FacilitatorUrl,
    },
    routes: [
      {
        method: 'POST',
        path: '/api/v1/preflight',
        tool: 'preflight_tx_guard',
        priceUsd: PRICING.preflight.priceUsd,
        amountAtomic: PRICING.preflight.atomicUsdc,
        description: PRICING.preflight.description,
        exampleInput: {
          chain_id: 8453,
          to_address: '0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43',
          calldata: '0x7ff36ab5...',
          value_wei: '100000000000000000',
        },
        exampleOutput: {
          chain_id: 8453,
          is_safe_to_sign: true,
          risk_score: 0,
          risk_level: 'LOW',
          action: 'swapExactETHForTokens',
          protocol: 'Aerodrome Router',
          sim_ok: true,
          balance_diffs: [
            { asset: 'ETH', delta: '-0.1' },
            { asset: 'USDC', delta: '>=+250' },
          ],
          is_unlimited_approval: false,
          is_fresh_contract: false,
          flags: [],
          latency_ms: 42,
        },
      },
      {
        method: 'POST',
        path: '/api/v1/decode',
        tool: 'decode_and_simulate_tx',
        priceUsd: PRICING.decode.priceUsd,
        amountAtomic: PRICING.decode.atomicUsdc,
        description: PRICING.decode.description,
      },
      {
        method: 'POST',
        path: '/api/v1/risk-audit',
        tool: 'check_approval_and_drainer_risk',
        priceUsd: PRICING.riskAudit.priceUsd,
        amountAtomic: PRICING.riskAudit.atomicUsdc,
        description: PRICING.riskAudit.description,
      },
    ],
    freeEndpoints: [
      { method: 'GET', path: '/health', description: 'Service health and mode check' },
      {
        method: 'POST',
        path: '/demo',
        description: `Free rate-limited pre-flight trial (${cfg.freeDailyLimit} calls/IP/day)`,
      },
    ],
  };
}
