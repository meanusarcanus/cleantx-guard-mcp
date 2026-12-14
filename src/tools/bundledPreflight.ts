import { isAddress, isHex } from 'viem';
import { z } from 'zod';
import { SUPPORTED_CHAIN_IDS, type SupportedChainId } from '../config.js';
import {
  decodeAndSimulateTx,
  type BalanceDiff,
} from './decodeAndSimulate.js';
import { checkApprovalAndDrainerRisk } from './drainerRiskAudit.js';

export const PreflightTxGuardInputSchema = z.object({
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
    .describe('Target contract 0x address to decode, simulate, and audit.'),
  calldata: z
    .string()
    .refine((v) => isHex(v), { message: 'Invalid 0x hex calldata' })
    .default('0x')
    .describe('Raw 0x-prefixed transaction calldata.'),
  from_address: z
    .string()
    .refine((v) => isAddress(v), { message: 'Invalid sender 0x address' })
    .optional()
    .describe('Sender wallet 0x address for eth_call simulation.'),
  value_wei: z
    .string()
    .default('0')
    .describe('Native ETH/POL value in wei (decimal or 0x hex string).'),
});

export type PreflightTxGuardInput = z.infer<typeof PreflightTxGuardInputSchema>;

export interface PreflightTxGuardOutput {
  chain_id: SupportedChainId;
  is_safe_to_sign: boolean;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  action: string;
  protocol: string;
  sim_ok: boolean;
  balance_diffs: BalanceDiff[];
  is_unlimited_approval: boolean;
  is_fresh_contract: boolean;
  flags: string[];
  latency_ms: number;
}

export async function preflightTxGuard(
  rawInput: PreflightTxGuardInput,
): Promise<PreflightTxGuardOutput> {
  const start = Date.now();
  const input = PreflightTxGuardInputSchema.parse(rawInput);

  const [sim, risk] = await Promise.all([
    decodeAndSimulateTx({
      chain_id: input.chain_id,
      to_address: input.to_address,
      calldata: input.calldata,
      from_address: input.from_address,
      value_wei: input.value_wei,
    }),
    checkApprovalAndDrainerRisk({
      chain_id: input.chain_id,
      to_address: input.to_address,
      calldata: input.calldata,
      from_address: input.from_address,
      value_wei: input.value_wei,
    }),
  ]);

  const flags = [...risk.flags];
  let adjustedRisk = risk.risk_score;
  if (!sim.sim_ok) {
    adjustedRisk = Math.min(100, adjustedRisk + 20);
    flags.push('SIMULATION_REVERTED');
  }

  const riskLevel: PreflightTxGuardOutput['risk_level'] =
    adjustedRisk >= 75
      ? 'CRITICAL'
      : adjustedRisk >= 50
        ? 'HIGH'
        : adjustedRisk >= 25
          ? 'MEDIUM'
          : 'LOW';

  return {
    chain_id: sim.chain_id,
    is_safe_to_sign: sim.sim_ok && adjustedRisk < 35,
    risk_score: adjustedRisk,
    risk_level: riskLevel,
    action: sim.action,
    protocol: sim.protocol,
    sim_ok: sim.sim_ok,
    balance_diffs: sim.balance_diffs,
    is_unlimited_approval: risk.is_unlimited_approval,
    is_fresh_contract: risk.is_fresh_contract,
    flags: Array.from(new Set(flags)),
    latency_ms: Date.now() - start,
  };
}
