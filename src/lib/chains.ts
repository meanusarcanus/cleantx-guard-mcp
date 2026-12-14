import {
  createPublicClient,
  fallback,
  http,
  type Address,
  type Chain,
  type PublicClient,
} from 'viem';
import { arbitrum, base, mainnet, optimism, polygon } from 'viem/chains';
import { loadConfig, type SupportedChainId } from '../config.js';

export const CHAIN_MAP: Record<SupportedChainId, Chain> = {
  8453: base,
  1: mainnet,
  42161: arbitrum,
  10: optimism,
  137: polygon,
};

export const NATIVE_SYMBOL: Record<SupportedChainId, string> = {
  8453: 'ETH',
  1: 'ETH',
  42161: 'ETH',
  10: 'ETH',
  137: 'POL',
};

export const BLOCK_TIME_SECONDS: Record<SupportedChainId, number> = {
  8453: 2,
  1: 12,
  42161: 0.25,
  10: 2,
  137: 2,
};

export interface KnownContractMeta {
  name: string;
  category: 'router' | 'permit2' | 'token' | 'dex' | 'bridge' | 'lending' | 'drainer';
  trusted: boolean;
  verified: boolean;
  ageDays: number;
  symbol?: string;
  decimals?: number;
}

export const PERMIT2_ADDRESS = '0x000000000022d473030f116ddee9f6b43ac78ba3';

/**
 * Curated high-confidence protocol & token registry (lowercase addresses).
 * Eliminates unnecessary RPC/explorer roundtrips for major DeFi infrastructure
 * and flags known drainer/phishing contracts immediately.
 */
export const KNOWN_CONTRACTS: Record<string, KnownContractMeta> = {
  // Universal Permit2 (deployed across all EVM chains)
  [PERMIT2_ADDRESS]: {
    name: 'Uniswap Permit2',
    category: 'permit2',
    trusted: true,
    verified: true,
    ageDays: 1000,
  },
  // Base Routers & Tokens
  '0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43': {
    name: 'Aerodrome Router',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 600,
  },
  '0xbe6d8f0d05cc4be24d5167a3ef062215be6d18a5': {
    name: 'Aerodrome Slipstream Router',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 450,
  },
  '0x2626664c2603336e57b271c5c0b26f421741e481': {
    name: 'Uniswap V3 SwapRouter02 (Base)',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 700,
  },
  '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad': {
    name: 'Uniswap Universal Router',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 800,
  },
  '0x6ff5693b99212da76ad316178a184ab56d299b43': {
    name: 'Uniswap Universal Router V2 (Base)',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 300,
  },
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913': {
    name: 'USD Coin (Base)',
    category: 'token',
    trusted: true,
    verified: true,
    ageDays: 800,
    symbol: 'USDC',
    decimals: 6,
  },
  '0x4200000000000000000000000000000000000006': {
    name: 'Wrapped Ether (OP/Base)',
    category: 'token',
    trusted: true,
    verified: true,
    ageDays: 1000,
    symbol: 'WETH',
    decimals: 18,
  },
  // Ethereum Mainnet Routers & Tokens
  '0x7a250d5630b4cf539739df2c5dacb4c659f2488d': {
    name: 'Uniswap V2 Router02',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 2000,
  },
  '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45': {
    name: 'Uniswap V3 SwapRouter02',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 1200,
  },
  '0xe592427a0aece92de3edee1f18e0157c05861564': {
    name: 'Uniswap V3 SwapRouter',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 1400,
  },
  '0x111111125421ca6dc452d289314280a0f8842a65': {
    name: '1inch Aggregation Router v6',
    category: 'router',
    trusted: true,
    verified: true,
    ageDays: 500,
  },
  '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48': {
    name: 'USD Coin (Ethereum)',
    category: 'token',
    trusted: true,
    verified: true,
    ageDays: 2200,
    symbol: 'USDC',
    decimals: 6,
  },
  '0xdac17f958d2ee523a2206206994597c13d831ec7': {
    name: 'Tether USD (Ethereum)',
    category: 'token',
    trusted: true,
    verified: true,
    ageDays: 2500,
    symbol: 'USDT',
    decimals: 6,
  },
  '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2': {
    name: 'Wrapped Ether (Ethereum)',
    category: 'token',
    trusted: true,
    verified: true,
    ageDays: 2500,
    symbol: 'WETH',
    decimals: 18,
  },
  // Known Drainer / Phishing Signatures (example public threat-intel entries)
  '0x0000db5c8b030ae20308ac975898e09741e70000': {
    name: 'Known Inferno Drainer Router',
    category: 'drainer',
    trusted: false,
    verified: false,
    ageDays: 30,
  },
  '0x000037bb05b2cef17c6469f4bcdb198826ce0000': {
    name: 'Known Pink Drainer Spender',
    category: 'drainer',
    trusted: false,
    verified: false,
    ageDays: 30,
  },
};

const clientCache = new Map<SupportedChainId, PublicClient>();

export function getPublicClient(chainId: SupportedChainId): PublicClient {
  const cached = clientCache.get(chainId);
  if (cached) return cached;

  const cfg = loadConfig();
  const urls = cfg.rpcUrls[chainId];
  const chain = CHAIN_MAP[chainId];

  const transports = urls.map((url) =>
    http(url, {
      timeout: 3500,
      retryCount: 0,
    }),
  );

  const client = createPublicClient({
    chain,
    transport: fallback(transports, { rank: false }),
  });

  clientCache.set(chainId, client);
  return client;
}

export function getKnownContract(address?: string | null): KnownContractMeta | undefined {
  if (!address) return undefined;
  return KNOWN_CONTRACTS[address.toLowerCase()];
}

export function isSupportedChainId(chainId: number): chainId is SupportedChainId {
  return chainId in CHAIN_MAP;
}

export function shortAddr(addr: string): string {
  if (addr.length < 12) return addr;
  return `${addr.slice(0, 6)}..${addr.slice(-4)}`;
}

export function normalizeAddress(addr: string): Address {
  return addr.toLowerCase() as Address;
}
