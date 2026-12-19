import type { Address } from 'viem';

export const SUPPORTED_CHAIN_IDS = [8453, 1, 42161, 10, 137] as const;
export type SupportedChainId = (typeof SUPPORTED_CHAIN_IDS)[number];

export const BASE_USDC_ADDRESS: Address = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

export interface RoutePricing {
  priceUsd: string;
  atomicUsdc: string; // 6 decimals
  apifyEventName: string;
  description: string;
}

export const PRICING: Record<'decode' | 'riskAudit' | 'preflight' | 'a2aAudit', RoutePricing> = {
  decode: {
    priceUsd: '$0.005',
    atomicUsdc: '5000',
    apifyEventName: 'tx_decode_call',
    description: 'Decode EVM calldata/tx and simulate net ERC-20/native balance diffs',
  },
  riskAudit: {
    priceUsd: '$0.01',
    atomicUsdc: '10000',
    apifyEventName: 'tx_risk_audit_call',
    description: 'Pre-flight security & wallet drainer risk audit (Permit2, approvals, proxy, contract age)',
  },
  preflight: {
    priceUsd: '$0.012',
    atomicUsdc: '12000',
    apifyEventName: 'tx_guard_call',
    description: 'Bundled pre-flight transaction guard: calldata decode + balance simulation + drainer risk audit',
  },
  a2aAudit: {
    priceUsd: '$0.005',
    atomicUsdc: '5000',
    apifyEventName: 'a2a_agent_audit_call',
    description: 'Signed Agent Card & A2A security audit: schema, JWS signature, TLS cert, DNS SPF/DMARC, host spoofing, and x402 drainer payee check',
  },
};

export interface AppConfig {
  port: number;
  host: string;
  publicBaseUrl: string;
  isApify: boolean;
  x402Enabled: boolean;
  x402PayToAddress: Address;
  x402FacilitatorUrl: string;
  x402Network: `${string}:${string}`;
  freeDailyLimit: number;
  rpcUrls: Record<SupportedChainId, string[]>;
  etherscanApiKey?: string;
  basescanApiKey?: string;
  upstashRedisUrl?: string;
  upstashRedisToken?: string;
}

export function loadConfig(): AppConfig {
  const isApify = process.env.APIFY_IS_AT_HOME === '1';
  const port = Number(
    process.env.ACTOR_WEB_SERVER_PORT || process.env.PORT || 3000,
  );

  const payTo = (process.env.X402_PAY_TO_ADDRESS ||
    '0x000000000000000000000000000000000000dEaD') as Address;

  const network = (process.env.X402_NETWORK || 'eip155:8453') as `${string}:${string}`;

  return {
    port,
    host: process.env.HOST || '0.0.0.0',
    publicBaseUrl: (process.env.PUBLIC_BASE_URL || `http://localhost:${port}`).replace(/\/+$/, ''),
    isApify,
    x402Enabled: process.env.X402_ENABLED !== 'false',
    x402PayToAddress: payTo,
    x402FacilitatorUrl: process.env.X402_FACILITATOR_URL || 'https://facilitator.payai.network',
    x402Network: network,
    freeDailyLimit: Math.max(1, Number(process.env.FREE_DAILY_LIMIT || 3)),
    rpcUrls: {
      8453: [
        ...(process.env.RPC_URL_BASE ? [process.env.RPC_URL_BASE] : []),
        'https://mainnet.base.org',
        'https://base-rpc.publicnode.com',
        'https://base.llamarpc.com',
        'https://base.drpc.org',
      ],
      1: [
        ...(process.env.RPC_URL_ETHEREUM ? [process.env.RPC_URL_ETHEREUM] : []),
        'https://eth.llamarpc.com',
        'https://ethereum-rpc.publicnode.com',
        'https://eth.drpc.org',
      ],
      42161: [
        ...(process.env.RPC_URL_ARBITRUM ? [process.env.RPC_URL_ARBITRUM] : []),
        'https://arb1.arbitrum.io/rpc',
        'https://arbitrum-one-rpc.publicnode.com',
        'https://arbitrum.drpc.org',
      ],
      10: [
        ...(process.env.RPC_URL_OPTIMISM ? [process.env.RPC_URL_OPTIMISM] : []),
        'https://mainnet.optimism.io',
        'https://optimism-rpc.publicnode.com',
        'https://optimism.drpc.org',
      ],
      137: [
        ...(process.env.RPC_URL_POLYGON ? [process.env.RPC_URL_POLYGON] : []),
        'https://polygon-bor-rpc.publicnode.com',
        'https://polygon.llamarpc.com',
        'https://polygon.drpc.org',
      ],
    },
    etherscanApiKey: process.env.ETHERSCAN_API_KEY || undefined,
    basescanApiKey: process.env.BASESCAN_API_KEY || undefined,
    upstashRedisUrl: process.env.UPSTASH_REDIS_REST_URL || undefined,
    upstashRedisToken: process.env.UPSTASH_REDIS_REST_TOKEN || undefined,
  };
}
