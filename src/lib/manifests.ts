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
      {
        name: 'audit_a2a_agent',
        description:
          'Signed Agent Card & A2A security auditor: validates remote /.well-known/agent.json schema, JWS signatures, TLS certificate expiry, DNS SPF/DMARC, endpoint host spoofing, and x402 drainer payee addresses.',
        price_usd: PRICING.a2aAudit.priceUsd,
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
      a2aEndpoint: `${cfg.publicBaseUrl}/a2a`,
      agentCardUrl: `${cfg.publicBaseUrl}/.well-known/agent.json`,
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
      {
        method: 'POST',
        path: '/api/v1/audit-a2a',
        tool: 'audit_a2a_agent',
        priceUsd: PRICING.a2aAudit.priceUsd,
        amountAtomic: PRICING.a2aAudit.atomicUsdc,
        description: PRICING.a2aAudit.description,
      },
    ],
    freeEndpoints: [
      { method: 'GET', path: '/health', description: 'Service health and mode check' },
      { method: 'GET', path: '/.well-known/agent.json', description: 'A2A Agent Card discovery manifest' },
      {
        method: 'POST',
        path: '/demo',
        description: `Free rate-limited pre-flight trial (${cfg.freeDailyLimit} calls/IP/day)`,
      },
    ],
  };
}

export function buildA2AAgentCard() {
  const cfg = loadConfig();
  return {
    protocolVersion: '0.3.0',
    name: 'CleanTx Guard',
    description:
      'Deterministic pre-flight EVM transaction security agent: calldata decoding, eth_call token balance-diff simulation, and Permit2 / unlimited-approval / wallet drainer risk auditing across Base, Ethereum, Arbitrum, Optimism, and Polygon.',
    url: `${cfg.publicBaseUrl}/a2a`,
    preferredTransport: 'JSONRPC',
    version: '1.1.0',
    provider: {
      organization: 'CleanTx Guard',
      url: cfg.publicBaseUrl,
    },
    documentationUrl: `${cfg.publicBaseUrl}/SKILL.md`,
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
      extensions: [
        {
          uri: 'https://github.com/google-a2a/a2a-x402/v0.1',
          description: 'Pay-per-request USDC micropayments on Base via x402 exact scheme',
          required: cfg.x402Enabled && !cfg.isApify,
          params: {
            network: cfg.x402Network,
            asset: BASE_USDC_ADDRESS,
            assetSymbol: 'USDC',
            decimals: 6,
            payTo: cfg.x402PayToAddress,
            facilitator: cfg.x402FacilitatorUrl,
            x402Manifest: `${cfg.publicBaseUrl}/.well-known/x402.json`,
          },
        },
      ],
    },
    defaultInputModes: ['application/json', 'text/plain'],
    defaultOutputModes: ['application/json'],
    skills: [
      {
        id: 'preflight_tx_guard',
        name: 'Pre-Flight Transaction Security Check',
        description:
          'Bundled calldata decode + eth_call balance-diff simulation + Permit2/drainer risk audit in a <150-token deterministic JSON verdict.',
        tags: ['evm', 'security', 'preflight', 'base', 'permit2', 'drainer'],
        inputModes: ['application/json', 'text/plain'],
        outputModes: ['application/json'],
        examples: [
          '{"skill":"preflight_tx_guard","chain_id":8453,"to_address":"0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43","calldata":"0x","value_wei":"0"}',
        ],
        'x-price-usd': PRICING.preflight.priceUsd,
        'x-amount-atomic-usdc': PRICING.preflight.atomicUsdc,
      },
      {
        id: 'decode_and_simulate_tx',
        name: 'Decode EVM Calldata & Simulate Balance Diff',
        description:
          'Decode EVM calldata or transaction hash via Sourcify/4byte and simulate net ERC-20/native balance changes via eth_call.',
        tags: ['evm', 'calldata', 'decode', 'simulation', 'base'],
        inputModes: ['application/json', 'text/plain'],
        outputModes: ['application/json'],
        examples: [
          '{"skill":"decode_and_simulate_tx","chain_id":8453,"to_address":"0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43","calldata":"0x"}',
        ],
        'x-price-usd': PRICING.decode.priceUsd,
        'x-amount-atomic-usdc': PRICING.decode.atomicUsdc,
      },
      {
        id: 'check_approval_and_drainer_risk',
        name: 'Approval & Wallet Drainer Risk Audit',
        description:
          'Detect wallet drainers, malicious Permit2 approvals, unlimited ERC-20 approve, NFT setApprovalForAll traps, fresh contracts, and proxies.',
        tags: ['evm', 'drainer', 'permit2', 'approval', 'risk-audit'],
        inputModes: ['application/json', 'text/plain'],
        outputModes: ['application/json'],
        examples: [
          '{"skill":"check_approval_and_drainer_risk","chain_id":8453,"to_address":"0x000000000022D473030F116dDEE9F6B43aC78BA3","calldata":"0x..."}',
        ],
        'x-price-usd': PRICING.riskAudit.priceUsd,
        'x-amount-atomic-usdc': PRICING.riskAudit.atomicUsdc,
      },
      {
        id: 'audit_a2a_agent',
        name: 'Signed Agent Card & A2A Security Auditor',
        description:
          'Pre-flight security audit of any remote A2A agent URL: validates /.well-known/agent.json schema, JWS card signatures, TLS certificate validity, DNS SPF/DMARC, host spoofing, and x402 drainer payee addresses.',
        tags: ['a2a', 'agent-card', 'security', 'tls', 'dns', 'jws', 'x402'],
        inputModes: ['application/json', 'text/plain'],
        outputModes: ['application/json'],
        examples: [
          '{"skill":"audit_a2a_agent","agent_url":"https://cleantx-guard-mcp-production.up.railway.app"}',
        ],
        'x-price-usd': PRICING.a2aAudit.priceUsd,
        'x-amount-atomic-usdc': PRICING.a2aAudit.atomicUsdc,
      },
    ],
  };
}
