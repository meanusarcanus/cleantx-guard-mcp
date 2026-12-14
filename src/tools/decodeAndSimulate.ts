import {
  decodeAbiParameters,
  formatUnits,
  isAddress,
  isHex,
  type Address,
  type Hex,
} from 'viem';
import { z } from 'zod';
import { SUPPORTED_CHAIN_IDS, type SupportedChainId } from '../config.js';
import { decodeCalldata, type DecodedCall } from '../lib/abiResolver.js';
import {
  getKnownContract,
  getPublicClient,
  isSupportedChainId,
  NATIVE_SYMBOL,
  shortAddr,
} from '../lib/chains.js';

export const DecodeAndSimulateInputSchema = z.object({
  chain_id: z
    .number()
    .int()
    .refine((v) => (SUPPORTED_CHAIN_IDS as readonly number[]).includes(v), {
      message: 'Unsupported chain_id. Supported: 8453 (Base), 1 (Ethereum), 42161 (Arbitrum), 10 (Optimism), 137 (Polygon).',
    })
    .default(8453)
    .describe('EVM chain ID: 8453 (Base), 1 (Ethereum), 42161 (Arbitrum), 10 (Optimism), or 137 (Polygon).'),
  to_address: z
    .string()
    .refine((v) => isAddress(v), { message: 'Invalid EVM address' })
    .optional()
    .describe('Target contract or recipient 0x address (required unless tx_hash is provided).'),
  calldata: z
    .string()
    .refine((v) => isHex(v), { message: 'Invalid 0x hex calldata' })
    .optional()
    .describe('Raw 0x-prefixed transaction calldata to decode and simulate (required unless tx_hash is provided).'),
  tx_hash: z
    .string()
    .refine((v) => isHex(v) && v.length === 66, { message: 'Invalid 32-byte 0x tx_hash' })
    .optional()
    .describe('Optional existing transaction hash to fetch, decode, and simulate.'),
  from_address: z
    .string()
    .refine((v) => isAddress(v), { message: 'Invalid sender 0x address' })
    .optional()
    .describe('Sender wallet 0x address for eth_call simulation context.'),
  value_wei: z
    .string()
    .default('0')
    .describe('Native ETH/POL value sent with the transaction in wei (decimal or 0x hex string).'),
});

export type DecodeAndSimulateInput = z.infer<typeof DecodeAndSimulateInputSchema>;

export interface BalanceDiff {
  asset: string;
  delta: string;
}

export interface DecodeAndSimulateOutput {
  chain_id: SupportedChainId;
  action: string;
  protocol: string;
  selector: string;
  sim_ok: boolean;
  revert_reason: string | null;
  balance_diffs: BalanceDiff[];
  spender?: string;
  summary: string;
  latency_ms: number;
}

const UINT256_UNLIMITED_THRESHOLD = (1n << 255n);
const UINT160_UNLIMITED_THRESHOLD = (1n << 159n);

function parseWei(val: string | undefined): bigint {
  if (!val || val === '0') return 0n;
  try {
    return BigInt(val);
  } catch {
    return 0n;
  }
}

function formatCompactUnits(amount: bigint, decimals = 18): string {
  const raw = formatUnits(amount, decimals);
  const [whole, frac] = raw.split('.');
  if (!frac) return whole;
  const trimmed = frac.slice(0, 6).replace(/0+$/, '');
  return trimmed ? `${whole}.${trimmed}` : whole;
}

function resolveTokenInfo(address?: string): { symbol: string; decimals: number } {
  const known = getKnownContract(address);
  if (known?.symbol) {
    return { symbol: known.symbol, decimals: known.decimals ?? 18 };
  }
  return { symbol: address ? shortAddr(address) : 'TOKEN', decimals: 18 };
}

function extractSpender(decoded: DecodedCall): string | undefined {
  const args = decoded.args;
  if (typeof args.spender === 'string') return args.spender;
  if (typeof args.operator === 'string') return args.operator;
  if (
    args.permitSingle &&
    typeof args.permitSingle === 'object' &&
    'spender' in args.permitSingle &&
    typeof (args.permitSingle as Record<string, unknown>).spender === 'string'
  ) {
    return (args.permitSingle as Record<string, unknown>).spender as string;
  }
  return undefined;
}

function decodeExactSwapOutput(functionName: string, returnData?: Hex): bigint | undefined {
  if (!returnData || returnData === '0x' || returnData.length < 66) return undefined;
  try {
    if (
      functionName === 'swapExactETHForTokens' ||
      functionName === 'swapExactTokensForTokens' ||
      functionName === 'swapExactTokensForETH'
    ) {
      const [amounts] = decodeAbiParameters([{ type: 'uint256[]' }], returnData);
      if (amounts.length > 0) return amounts[amounts.length - 1];
    } else if (functionName === 'exactInputSingle') {
      const [amountOut] = decodeAbiParameters([{ type: 'uint256' }], returnData);
      return amountOut;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function inferBalanceDiffsFromCalldata(
  chainId: SupportedChainId,
  toAddress: string,
  valueWei: bigint,
  decoded: DecodedCall,
  simReturnData?: Hex,
): BalanceDiff[] {
  const diffs: BalanceDiff[] = [];
  const nativeSymbol = NATIVE_SYMBOL[chainId];
  const exactOut = decodeExactSwapOutput(decoded.functionName, simReturnData);

  if (valueWei > 0n) {
    diffs.push({
      asset: nativeSymbol,
      delta: `-${formatCompactUnits(valueWei, 18)}`,
    });
  }

  const fn = decoded.functionName;
  const args = decoded.args;

  if (fn === 'transfer' && typeof args.amount === 'string') {
    const token = resolveTokenInfo(toAddress);
    diffs.push({
      asset: token.symbol,
      delta: `-${formatCompactUnits(BigInt(args.amount), token.decimals)}`,
    });
  } else if (fn === 'swapExactETHForTokens') {
    const outMin = typeof args.amountOutMin === 'string' ? BigInt(args.amountOutMin) : 0n;
    let outTokenAddr: string | undefined;
    if (Array.isArray(args.path) && args.path.length > 0) {
      outTokenAddr = String(args.path[args.path.length - 1]);
    } else if (Array.isArray(args.routes) && args.routes.length > 0) {
      const lastRoute = args.routes[args.routes.length - 1] as Record<string, unknown>;
      if (typeof lastRoute?.to === 'string') outTokenAddr = lastRoute.to;
    }
    const outToken = resolveTokenInfo(outTokenAddr);
    if (exactOut !== undefined && exactOut > 0n) {
      diffs.push({
        asset: outToken.symbol,
        delta: `+${formatCompactUnits(exactOut, outToken.decimals)}`,
      });
    } else if (outMin > 0n) {
      diffs.push({
        asset: outToken.symbol,
        delta: `>=+${formatCompactUnits(outMin, outToken.decimals)}`,
      });
    }
  } else if (fn === 'swapExactTokensForTokens' || fn === 'swapExactTokensForETH') {
    const amountIn = typeof args.amountIn === 'string' ? BigInt(args.amountIn) : 0n;
    const amountOutMin = typeof args.amountOutMin === 'string' ? BigInt(args.amountOutMin) : 0n;
    let inAddr: string | undefined;
    let outAddr: string | undefined;
    if (Array.isArray(args.path) && args.path.length >= 2) {
      inAddr = String(args.path[0]);
      outAddr = String(args.path[args.path.length - 1]);
    } else if (Array.isArray(args.routes) && args.routes.length > 0) {
      const firstRoute = args.routes[0] as Record<string, unknown>;
      const lastRoute = args.routes[args.routes.length - 1] as Record<string, unknown>;
      if (typeof firstRoute?.from === 'string') inAddr = firstRoute.from;
      if (typeof lastRoute?.to === 'string') outAddr = lastRoute.to;
    }
    if (amountIn > 0n) {
      const inTok = resolveTokenInfo(inAddr);
      diffs.push({
        asset: inTok.symbol,
        delta: `-${formatCompactUnits(amountIn, inTok.decimals)}`,
      });
    }
    const outTok =
      fn === 'swapExactTokensForETH'
        ? { symbol: nativeSymbol, decimals: 18 }
        : resolveTokenInfo(outAddr);
    if (exactOut !== undefined && exactOut > 0n) {
      diffs.push({
        asset: outTok.symbol,
        delta: `+${formatCompactUnits(exactOut, outTok.decimals)}`,
      });
    } else if (amountOutMin > 0n) {
      diffs.push({
        asset: outTok.symbol,
        delta: `>=+${formatCompactUnits(amountOutMin, outTok.decimals)}`,
      });
    }
  } else if (fn === 'exactInputSingle' && args.params && typeof args.params === 'object') {
    const p = args.params as Record<string, unknown>;
    if (typeof p.tokenIn === 'string' && typeof p.amountIn === 'string') {
      const inTok = resolveTokenInfo(p.tokenIn);
      diffs.push({
        asset: inTok.symbol,
        delta: `-${formatCompactUnits(BigInt(p.amountIn), inTok.decimals)}`,
      });
    }
    if (typeof p.tokenOut === 'string') {
      const outTok = resolveTokenInfo(p.tokenOut);
      if (exactOut !== undefined && exactOut > 0n) {
        diffs.push({
          asset: outTok.symbol,
          delta: `+${formatCompactUnits(exactOut, outTok.decimals)}`,
        });
      } else if (typeof p.amountOutMinimum === 'string') {
        const outMin = BigInt(p.amountOutMinimum);
        if (outMin > 0n) {
          diffs.push({
            asset: outTok.symbol,
            delta: `>=+${formatCompactUnits(outMin, outTok.decimals)}`,
          });
        }
      }
    }
  } else if (fn === 'approve' || fn === 'increaseAllowance') {
    const rawAmount =
      typeof args.amount === 'string'
        ? BigInt(args.amount)
        : typeof args.addedValue === 'string'
          ? BigInt(args.addedValue)
          : undefined;
    const tokenAddr = typeof args.token === 'string' ? args.token : toAddress;
    const token = resolveTokenInfo(tokenAddr);
    if (rawAmount !== undefined) {
      const isUnlimited =
        typeof args.token === 'string'
          ? rawAmount >= UINT160_UNLIMITED_THRESHOLD
          : rawAmount >= UINT256_UNLIMITED_THRESHOLD;
      diffs.push({
        asset: `${token.symbol}:allowance`,
        delta: isUnlimited ? 'UNLIMITED' : formatCompactUnits(rawAmount, token.decimals),
      });
    }
  } else if (fn === 'setApprovalForAll' && args.approved === true) {
    diffs.push({ asset: 'NFT_ALL:allowance', delta: 'UNLIMITED' });
  }

  return diffs;
}

function buildCompactSummary(
  decoded: DecodedCall,
  protocol: string,
  diffs: BalanceDiff[],
  spender?: string,
): string {
  const diffStr = diffs.map((d) => `${d.delta} ${d.asset}`).join(', ');
  if (spender) {
    return `${decoded.functionName} on ${protocol} -> ${shortAddr(spender)}${diffStr ? ` (${diffStr})` : ''}`;
  }
  return `${decoded.functionName} on ${protocol}${diffStr ? ` (${diffStr})` : ''}`;
}

export async function decodeAndSimulateTx(
  rawInput: DecodeAndSimulateInput,
): Promise<DecodeAndSimulateOutput> {
  const start = Date.now();
  const input = DecodeAndSimulateInputSchema.parse(rawInput);
  const chainId = input.chain_id as SupportedChainId;

  if (!isSupportedChainId(chainId)) {
    throw new Error(`Unsupported chain_id: ${chainId}`);
  }

  let toAddress = input.to_address as Address | undefined;
  let calldata = (input.calldata || '0x') as Hex;
  let fromAddress = input.from_address as Address | undefined;
  let valueWei = parseWei(input.value_wei);

  const client = getPublicClient(chainId);

  // If tx_hash provided, fetch transaction data from chain
  if (input.tx_hash && (!toAddress || !input.calldata)) {
    try {
      const tx = await client.getTransaction({ hash: input.tx_hash as Hex });
      toAddress = (tx.to || undefined) as Address | undefined;
      calldata = tx.input;
      fromAddress = fromAddress || tx.from;
      valueWei = tx.value;
    } catch {
      throw new Error(`Transaction ${input.tx_hash} not found on chain ${chainId}`);
    }
  }

  if (!toAddress) {
    throw new Error('Either to_address + calldata or a valid tx_hash must be provided.');
  }

  const known = getKnownContract(toAddress);
  const protocol = known?.name || shortAddr(toAddress);

  // Run ABI decoding and eth_call simulation concurrently
  const [decoded, simResult] = await Promise.all([
    decodeCalldata(chainId, toAddress, calldata),
    (async (): Promise<{ ok: boolean; revertReason: string | null; returnData?: Hex }> => {
      const sender = (fromAddress || '0x000000000000000000000000000000000000dEaD') as Address;
      try {
        const res = await client.call({
          account: sender,
          to: toAddress,
          data: calldata,
          value: valueWei,
          ...(valueWei > 0n
            ? { stateOverride: [{ address: sender, balance: valueWei + 10n ** 18n }] }
            : {}),
        });
        return { ok: true, revertReason: null, returnData: res.data };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/execution reverted/i.test(msg)) {
          const shortMsg = msg.split('\n')[0].slice(0, 96);
          return { ok: false, revertReason: shortMsg };
        }
        if (/insufficient funds/i.test(msg)) {
          return { ok: true, revertReason: null };
        }
        return { ok: true, revertReason: null };
      }
    })(),
  ]);

  const balanceDiffs = inferBalanceDiffsFromCalldata(
    chainId,
    toAddress,
    valueWei,
    decoded,
    simResult.returnData,
  );
  const spender = extractSpender(decoded);
  const summary = buildCompactSummary(decoded, protocol, balanceDiffs, spender);

  const output: DecodeAndSimulateOutput = {
    chain_id: chainId,
    action: decoded.functionName,
    protocol,
    selector: decoded.selector,
    sim_ok: simResult.ok,
    revert_reason: simResult.revertReason,
    balance_diffs: balanceDiffs,
    ...(spender ? { spender: shortAddr(spender) } : {}),
    summary,
    latency_ms: Date.now() - start,
  };

  return output;
}
