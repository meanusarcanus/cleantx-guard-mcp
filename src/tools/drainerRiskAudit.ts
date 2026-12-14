import { isAddress, isHex, type Address, type Hex } from 'viem';
import { z } from 'zod';
import { SUPPORTED_CHAIN_IDS, type SupportedChainId } from '../config.js';
import { decodeCalldata, fetchSourcifyMetadata } from '../lib/abiResolver.js';
import { cacheWrap } from '../lib/cache.js';
import { isKnownDrainerAddress } from '../lib/threatIntel.js';
import {
  BLOCK_TIME_SECONDS,
  getKnownContract,
  getPublicClient,
  isSupportedChainId,
  PERMIT2_ADDRESS,
  shortAddr,
} from '../lib/chains.js';

export const DrainerRiskAuditInputSchema = z.object({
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
    .refine((v) => isAddress(v), { message: 'Invalid EVM target address' })
    .describe('Target contract 0x address being called or approved.'),
  calldata: z
    .string()
    .refine((v) => isHex(v), { message: 'Invalid 0x hex calldata' })
    .default('0x')
    .describe('Raw 0x transaction calldata to scan for Permit2, unlimited ERC-20 approve, setApprovalForAll, or drainer traps.'),
  from_address: z
    .string()
    .refine((v) => isAddress(v), { message: 'Invalid sender 0x address' })
    .optional()
    .describe('Optional wallet 0x address signing the transaction.'),
  value_wei: z
    .string()
    .default('0')
    .describe('Native ETH/POL value in wei sent with the transaction.'),
});

export type DrainerRiskAuditInput = z.infer<typeof DrainerRiskAuditInputSchema>;

export interface DrainerRiskAuditOutput {
  chain_id: SupportedChainId;
  target: string;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  is_safe_to_sign: boolean;
  is_unlimited_approval: boolean;
  is_fresh_contract: boolean;
  is_unverified: boolean;
  is_upgradeable_proxy: boolean;
  flags: string[];
  latency_ms: number;
}

// EIP-1967 implementation slot, EIP-1967 beacon slot, EIP-1822 UUPS slot
const PROXY_SLOTS: readonly Hex[] = [
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50',
  '0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7',
];

const ZERO_SLOT = '0x0000000000000000000000000000000000000000000000000000000000000000';
const UINT256_UNLIMITED = 1n << 255n;
const UINT160_UNLIMITED = 1n << 159n;

const DRAINER_LURE_FUNCTIONS = new Set([
  'securityupdate',
  'claimrewards',
  'claimairdrop',
  'verifywallet',
  'connect',
]);

interface ContractIntel {
  isContract: boolean;
  isVerified: boolean;
  isProxy: boolean;
  isFresh: boolean;
  isKnownTrusted: boolean;
  isKnownDrainer: boolean;
}

async function inspectContractIntel(
  chainId: SupportedChainId,
  address: Address,
): Promise<ContractIntel> {
  const lower = address.toLowerCase();
  const known = getKnownContract(lower);
  const feedDrainer = isKnownDrainerAddress(lower);
  if (known) {
    return {
      isContract: true,
      isVerified: known.verified,
      isProxy: false,
      isFresh: known.ageDays < 7,
      isKnownTrusted: known.trusted && !feedDrainer,
      isKnownDrainer: known.category === 'drainer' || feedDrainer,
    };
  }
  if (feedDrainer) {
    return {
      isContract: true,
      isVerified: false,
      isProxy: false,
      isFresh: false,
      isKnownTrusted: false,
      isKnownDrainer: true,
    };
  }

  return cacheWrap<ContractIntel>(`intel:${chainId}:${lower}`, async () => {
    const client = getPublicClient(chainId);

    const [bytecode, sourcify, proxyCheck] = await Promise.all([
      client.getCode({ address }).catch(() => undefined),
      fetchSourcifyMetadata(chainId, address).catch(() => ({ verified: false })),
      (async () => {
        try {
          const slots = await Promise.all(
            PROXY_SLOTS.map((slot) =>
              client.getStorageAt({ address, slot }).catch(() => ZERO_SLOT),
            ),
          );
          return slots.some((val) => val && val !== ZERO_SLOT && val !== '0x');
        } catch {
          return false;
        }
      })(),
    ]);

    const isContract = Boolean(bytecode && bytecode !== '0x' && bytecode.length > 2);
    if (!isContract) {
      return {
        isContract: false,
        isVerified: false,
        isProxy: false,
        isFresh: false,
        isKnownTrusted: false,
        isKnownDrainer: false,
      };
    }

    // Fast freshness check: check if bytecode existed 7 days ago
    let isFresh = false;
    try {
      const latestBlock = await client.getBlockNumber();
      const blocksIn7Days = BigInt(Math.floor((7 * 86400) / BLOCK_TIME_SECONDS[chainId]));
      if (latestBlock > blocksIn7Days) {
        const pastCode = await client
          .getCode({ address, blockNumber: latestBlock - blocksIn7Days })
          .catch(() => undefined);
        if (pastCode === '0x' || pastCode === undefined) {
          isFresh = pastCode === '0x';
        }
      }
    } catch {
      // If archival block query unsupported by public RPC, leave isFresh = false
    }

    return {
      isContract: true,
      isVerified: sourcify.verified,
      isProxy: proxyCheck,
      isFresh,
      isKnownTrusted: false,
      isKnownDrainer: false,
    };
  });
}

export async function checkApprovalAndDrainerRisk(
  rawInput: DrainerRiskAuditInput,
): Promise<DrainerRiskAuditOutput> {
  const start = Date.now();
  const input = DrainerRiskAuditInputSchema.parse(rawInput);
  const chainId = input.chain_id as SupportedChainId;

  if (!isSupportedChainId(chainId)) {
    throw new Error(`Unsupported chain_id: ${chainId}`);
  }

  const toAddress = input.to_address as Address;
  const calldata = (input.calldata || '0x') as Hex;

  const [decoded, targetIntel] = await Promise.all([
    decodeCalldata(chainId, toAddress, calldata),
    inspectContractIntel(chainId, toAddress),
  ]);

  let riskScore = 0;
  const flags: string[] = [];
  let isUnlimitedApproval = false;

  const fnLower = decoded.functionName.toLowerCase();
  const args = decoded.args;
  const isPermit2Target = toAddress.toLowerCase() === PERMIT2_ADDRESS;

  // 1. Target contract reputation & bytecode checks
  if (targetIntel.isKnownDrainer) {
    riskScore += 95;
    flags.push('KNOWN_DRAINER_CONTRACT');
  }
  if (!targetIntel.isKnownTrusted) {
    if (targetIntel.isContract && !targetIntel.isVerified) {
      riskScore += 20;
      flags.push('UNVERIFIED_TARGET_CONTRACT');
    }
    if (targetIntel.isFresh) {
      riskScore += 20;
      flags.push('FRESH_CONTRACT_LT_7D');
    }
    if (targetIntel.isProxy) {
      riskScore += 10;
      flags.push('UPGRADEABLE_PROXY');
    }
  }

  // 2. Approval / Permit2 / setApprovalForAll spender analysis
  let spenderAddress: Address | undefined;

  if (fnLower === 'approve' || fnLower === 'increaseallowance') {
    const rawSpender = typeof args.spender === 'string' ? args.spender : undefined;
    if (rawSpender && isAddress(rawSpender)) {
      spenderAddress = rawSpender as Address;
    }

    const rawAmount =
      typeof args.amount === 'string'
        ? BigInt(args.amount)
        : typeof args.addedValue === 'string'
          ? BigInt(args.addedValue)
          : 0n;

    const isPermit2Approve = isPermit2Target || typeof args.token === 'string';
    if (isPermit2Approve) {
      if (rawAmount >= UINT160_UNLIMITED) {
        isUnlimitedApproval = true;
        riskScore += 45;
        flags.push('PERMIT2_UNLIMITED_APPROVAL');
      } else if (rawAmount > 0n) {
        riskScore += 15;
        flags.push('PERMIT2_APPROVAL');
      }
    } else if (rawAmount >= UINT256_UNLIMITED) {
      isUnlimitedApproval = true;
      riskScore += 35;
      flags.push('ERC20_UNLIMITED_APPROVAL');
    }
  } else if (fnLower === 'permit') {
    if (isPermit2Target) {
      isUnlimitedApproval = true;
      riskScore += 45;
      flags.push('PERMIT2_SIG_APPROVAL');
      if (
        args.permitSingle &&
        typeof args.permitSingle === 'object' &&
        'spender' in args.permitSingle &&
        typeof (args.permitSingle as Record<string, unknown>).spender === 'string'
      ) {
        const sp = (args.permitSingle as Record<string, unknown>).spender as string;
        if (isAddress(sp)) spenderAddress = sp as Address;
      }
    } else if (typeof args.spender === 'string' && isAddress(args.spender)) {
      spenderAddress = args.spender as Address;
      const val = typeof args.value === 'string' ? BigInt(args.value) : 0n;
      if (val >= UINT256_UNLIMITED) {
        isUnlimitedApproval = true;
        riskScore += 35;
        flags.push('PERMIT_UNLIMITED_APPROVAL');
      }
    }
  } else if (fnLower === 'setapprovalforall' && args.approved === true) {
    isUnlimitedApproval = true;
    riskScore += 45;
    flags.push('NFT_SET_APPROVAL_FOR_ALL');
    if (typeof args.operator === 'string' && isAddress(args.operator)) {
      spenderAddress = args.operator as Address;
    }
  } else if (fnLower === 'transferownership') {
    riskScore += 55;
    flags.push('OWNERSHIP_TRANSFER');
  } else if (DRAINER_LURE_FUNCTIONS.has(fnLower) && !targetIntel.isKnownTrusted) {
    riskScore += 60;
    flags.push('DRAINER_LURE_SIGNATURE');
  } else if (decoded.functionName === 'unknown' && calldata.length >= 10 && !targetIntel.isKnownTrusted) {
    riskScore += 20;
    flags.push('UNKNOWN_CALLDATA_SELECTOR');
  }

  // 3. Inspect spender reputation (critical for Permit2 / ERC-20 / NFT approvals)
  let spenderFresh = false;
  let spenderUnverified = false;
  let spenderProxy = false;

  if (spenderAddress) {
    const spenderIntel = await inspectContractIntel(chainId, spenderAddress);
    if (spenderIntel.isKnownDrainer) {
      riskScore += 60;
      flags.push('KNOWN_DRAINER_SPENDER');
    } else if (spenderIntel.isKnownTrusted) {
      // Trusted router/protocol spender reduces risk substantially
      riskScore = Math.max(5, riskScore - 25);
      flags.push('TRUSTED_PROTOCOL_SPENDER');
    } else {
      riskScore += 25;
      flags.push('UNTRUSTED_SPENDER');
      if (!spenderIntel.isContract) {
        riskScore += 30;
        flags.push('EOA_SPENDER');
      } else {
        if (!spenderIntel.isVerified) {
          spenderUnverified = true;
          riskScore += 20;
          flags.push('UNVERIFIED_SPENDER');
        }
        if (spenderIntel.isFresh) {
          spenderFresh = true;
          riskScore += 20;
          flags.push('FRESH_SPENDER_LT_7D');
        }
        if (spenderIntel.isProxy) {
          spenderProxy = true;
          riskScore += 10;
          flags.push('PROXY_SPENDER');
        }
      }
    }
  }

  // 4. Bonus safety credit for verified, well-known DeFi routers executing standard swaps
  if (
    targetIntel.isKnownTrusted &&
    !spenderAddress &&
    (fnLower.startsWith('swap') || fnLower === 'exactinputsingle' || fnLower === 'execute' || fnLower === 'multicall')
  ) {
    riskScore = Math.min(riskScore, 10);
  }

  const clampedScore = Math.max(0, Math.min(100, riskScore));
  const riskLevel: DrainerRiskAuditOutput['risk_level'] =
    clampedScore >= 75
      ? 'CRITICAL'
      : clampedScore >= 50
        ? 'HIGH'
        : clampedScore >= 25
          ? 'MEDIUM'
          : 'LOW';

  const knownTarget = getKnownContract(toAddress);

  return {
    chain_id: chainId,
    target: knownTarget ? knownTarget.name : shortAddr(toAddress),
    risk_score: clampedScore,
    risk_level: riskLevel,
    is_safe_to_sign: clampedScore < 35,
    is_unlimited_approval: isUnlimitedApproval,
    is_fresh_contract: targetIntel.isFresh || spenderFresh,
    is_unverified: (!targetIntel.isVerified && targetIntel.isContract) || spenderUnverified,
    is_upgradeable_proxy: targetIntel.isProxy || spenderProxy,
    flags: Array.from(new Set(flags)),
    latency_ms: Date.now() - start,
  };
}
