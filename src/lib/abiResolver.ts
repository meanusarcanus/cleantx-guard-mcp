import { decodeFunctionData, parseAbi, parseAbiItem, toFunctionSelector, type Abi, type Hex } from 'viem';
import { cacheWrap } from './cache.js';
import type { SupportedChainId } from '../config.js';
import { loadConfig } from '../config.js';

/**
 * Curated high-frequency DeFi & approval ABIs for zero-latency local decoding.
 */
const COMMON_SIGNATURES = [
  // ERC-20
  'function approve(address spender, uint256 amount) returns (bool)',
  'function increaseAllowance(address spender, uint256 addedValue) returns (bool)',
  'function transfer(address to, uint256 amount) returns (bool)',
  'function transferFrom(address from, address to, uint256 amount) returns (bool)',
  'function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)',
  // ERC-721 / ERC-1155
  'function setApprovalForAll(address operator, bool approved)',
  'function safeTransferFrom(address from, address to, uint256 tokenId)',
  'function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data)',
  // Permit2
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  'function lockdown((address token, address spender)[] approvals)',
  'function permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline) permitSingle, bytes signature)',
  'function transferFrom(address from, address to, uint160 amount, address token)',
  // WETH
  'function deposit() payable',
  'function withdraw(uint256 wad)',
  // Uniswap V2 / Aerodrome Router
  'function swapExactETHForTokens(uint256 amountOutMin, address[] path, address to, uint256 deadline) payable returns (uint256[] amounts)',
  'function swapExactTokensForETH(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline) returns (uint256[] amounts)',
  'function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline) returns (uint256[] amounts)',
  'function swapExactETHForTokens(uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) payable returns (uint256[] amounts)',
  'function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) returns (uint256[] amounts)',
  // Uniswap V3 SwapRouter / SwapRouter02
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params) payable returns (uint256 amountOut)',
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params) payable returns (uint256 amountOut)',
  // Uniswap Universal Router
  'function execute(bytes commands, bytes[] inputs, uint256 deadline) payable',
  'function execute(bytes commands, bytes[] inputs) payable',
  'function multicall(uint256 deadline, bytes[] data) payable returns (bytes[] results)',
  'function multicall(bytes[] data) payable returns (bytes[] results)',
  // Ownership / Admin / Common Drainer Lures
  'function transferOwnership(address newOwner)',
  'function claim()',
  'function claimRewards()',
  'function securityUpdate()',
] as const;

const LOCAL_ABI: Abi = parseAbi(COMMON_SIGNATURES);

export interface DecodedCall {
  selector: Hex;
  functionName: string;
  args: Record<string, unknown>;
  source: 'local' | 'sourcify' | 'etherscan' | '4byte' | 'unknown';
  signature?: string;
}

export interface SourcifyResult {
  verified: boolean;
  abi?: Abi;
  contractName?: string;
}

export async function fetchSourcifyMetadata(
  chainId: SupportedChainId,
  address: string,
): Promise<SourcifyResult> {
  const key = `sourcify:${chainId}:${address.toLowerCase()}`;
  return cacheWrap<SourcifyResult>(key, async () => {
    try {
      const url = `https://sourcify.dev/server/files/any/${chainId}/${address}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(2200) });
      if (!res.ok) return { verified: false };
      const body = (await res.json()) as {
        status?: string;
        files?: Array<{ name: string; content: string }>;
      };
      const metaFile = body.files?.find((f) => f.name === 'metadata.json');
      if (!metaFile) return { verified: body.status === 'full' || body.status === 'partial' };
      const meta = JSON.parse(metaFile.content) as {
        output?: { abi?: Abi };
        settings?: { compilationTarget?: Record<string, string> };
      };
      const contractName = meta.settings?.compilationTarget
        ? Object.values(meta.settings.compilationTarget)[0]
        : undefined;
      return {
        verified: true,
        abi: meta.output?.abi,
        contractName,
      };
    } catch {
      return { verified: false };
    }
  });
}

async function fetchExplorerAbi(
  chainId: SupportedChainId,
  address: string,
): Promise<Abi | undefined> {
  const cfg = loadConfig();
  const apiKey = chainId === 8453 ? cfg.basescanApiKey || cfg.etherscanApiKey : cfg.etherscanApiKey;
  if (!apiKey) return undefined;

  const key = `explorer_abi:${chainId}:${address.toLowerCase()}`;
  return cacheWrap<Abi | undefined>(key, async () => {
    try {
      const url = `https://api.etherscan.io/v2/api?chainid=${chainId}&module=contract&action=getabi&address=${address}&apikey=${apiKey}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(2200) });
      if (!res.ok) return undefined;
      const json = (await res.json()) as { status: string; result: string };
      if (json.status !== '1') return undefined;
      return JSON.parse(json.result) as Abi;
    } catch {
      return undefined;
    }
  });
}

async function lookup4ByteSignature(selector: Hex): Promise<string | undefined> {
  const key = `4byte:${selector.toLowerCase()}`;
  return cacheWrap<string | undefined>(key, async () => {
    try {
      const url = `https://api.openchain.xyz/signature-database/v1/lookup?function=${selector}&filter=true`;
      const res = await fetch(url, { signal: AbortSignal.timeout(1800) });
      if (!res.ok) return undefined;
      const json = (await res.json()) as {
        result?: { function?: Record<string, Array<{ name: string }>> };
      };
      const matches = json.result?.function?.[selector.toLowerCase()];
      return matches?.[0]?.name;
    } catch {
      return undefined;
    }
  });
}

function argsToRecord(
  abi: Abi,
  functionName: string,
  selector: Hex,
  args: readonly unknown[] | undefined,
): Record<string, unknown> {
  if (!args || args.length === 0) return {};
  const item =
    abi.find(
      (entry) =>
        entry.type === 'function' &&
        entry.name === functionName &&
        toFunctionSelector(entry).toLowerCase() === selector.toLowerCase(),
    ) ||
    abi.find(
      (entry) =>
        entry.type === 'function' &&
        entry.name === functionName &&
        entry.inputs.length === args.length,
    );
  const out: Record<string, unknown> = {};
  args.forEach((val, idx) => {
    const name =
      item && item.type === 'function' && item.inputs[idx]?.name
        ? item.inputs[idx].name
        : `arg${idx}`;
    out[name] = serializeArg(val);
  });
  return out;
}

function serializeArg(val: unknown): unknown {
  if (typeof val === 'bigint') return val.toString();
  if (Array.isArray(val)) return val.map(serializeArg);
  if (val && typeof val === 'object') {
    const res: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      res[k] = serializeArg(v);
    }
    return res;
  }
  return val;
}

export async function decodeCalldata(
  chainId: SupportedChainId,
  toAddress: string | undefined,
  calldata: Hex,
): Promise<DecodedCall> {
  if (!calldata || calldata === '0x' || calldata.length < 10) {
    return {
      selector: '0x',
      functionName: 'nativeTransfer',
      args: {},
      source: 'local',
    };
  }

  const selector = calldata.slice(0, 10).toLowerCase() as Hex;

  // 1. Try curated local ABI (0ms)
  try {
    const decoded = decodeFunctionData({ abi: LOCAL_ABI, data: calldata });
    return {
      selector,
      functionName: decoded.functionName,
      args: argsToRecord(LOCAL_ABI, decoded.functionName, selector, decoded.args),
      source: 'local',
    };
  } catch {
    // Fall through to remote ABI resolution
  }

  // 2. Try Sourcify ABI
  if (toAddress) {
    const sourcify = await fetchSourcifyMetadata(chainId, toAddress);
    if (sourcify.abi) {
      try {
        const decoded = decodeFunctionData({ abi: sourcify.abi, data: calldata });
        return {
          selector,
          functionName: decoded.functionName,
          args: argsToRecord(sourcify.abi, decoded.functionName, selector, decoded.args),
          source: 'sourcify',
        };
      } catch {
        // Continue
      }
    }

    // 3. Try Etherscan/Basescan ABI if API key configured
    const explorerAbi = await fetchExplorerAbi(chainId, toAddress);
    if (explorerAbi) {
      try {
        const decoded = decodeFunctionData({ abi: explorerAbi, data: calldata });
        return {
          selector,
          functionName: decoded.functionName,
          args: argsToRecord(explorerAbi, decoded.functionName, selector, decoded.args),
          source: 'etherscan',
        };
      } catch {
        // Continue
      }
    }
  }

  // 4. Fallback to 4byte / OpenChain signature database
  const sig = await lookup4ByteSignature(selector);
  if (sig) {
    try {
      const abiItem = parseAbiItem(`function ${sig}`);
      const singleAbi = [abiItem] as unknown as Abi;
      const decoded = decodeFunctionData({ abi: singleAbi, data: calldata });
      return {
        selector,
        functionName: decoded.functionName,
        args: argsToRecord(singleAbi, decoded.functionName, selector, decoded.args),
        source: '4byte',
        signature: sig,
      };
    } catch {
      const fnName = sig.split('(')[0] || 'unknown';
      return {
        selector,
        functionName: fnName,
        args: {},
        source: '4byte',
        signature: sig,
      };
    }
  }

  return {
    selector,
    functionName: 'unknown',
    args: {},
    source: 'unknown',
  };
}
