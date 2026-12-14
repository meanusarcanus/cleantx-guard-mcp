import { randomBytes } from 'node:crypto';
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  formatUnits,
  http,
  parseAbi,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';

const TARGET_BASE = (
  process.env.TARGET_BASE_URL || 'https://cleantx-guard-mcp-production.up.railway.app'
).replace(/\/+$/, '');

const TARGET_ENDPOINT = `${TARGET_BASE}/api/v1/decode`;
const AERODROME_ROUTER_BASE = '0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43' as Address;
const WETH_BASE = '0x4200000000000000000000000000000000000006' as Address;
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;

const ERC20_BALANCE_ABI = parseAbi([
  'function balanceOf(address account) view returns (uint256)',
]);

const AERODROME_ABI = parseAbi([
  'function swapExactETHForTokens(uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) payable returns (uint256[] amounts)',
]);

const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

async function main() {
  console.log(`\n[x402 E2E Test] Target: ${TARGET_ENDPOINT}`);

  const swapCalldata = encodeFunctionData({
    abi: AERODROME_ABI,
    functionName: 'swapExactETHForTokens',
    args: [
      1_000_000n,
      [
        {
          from: WETH_BASE,
          to: USDC_BASE,
          stable: false,
          factory: '0x420DD381b31aEf6683db6B902084cB0FFECe40Da',
        },
      ],
      '0x1111111111111111111111111111111111111111',
      BigInt(Math.floor(Date.now() / 1000) + 3600),
    ],
  });

  const payloadBody = JSON.stringify({
    chain_id: 8453,
    to_address: AERODROME_ROUTER_BASE,
    calldata: swapCalldata,
    value_wei: '100000000000000000',
  });

  // 1. Unauthenticated request -> expect 402 Payment Required
  const res1 = await fetch(TARGET_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: payloadBody,
  });

  if (res1.status !== 402) {
    console.error(`Expected HTTP 402, got ${res1.status}:`, await res1.text());
    process.exit(1);
  }

  const reqHeader = res1.headers.get('payment-required');
  if (!reqHeader) {
    console.error('Missing PAYMENT-REQUIRED header on 402 response');
    process.exit(1);
  }

  const paymentRequired = JSON.parse(Buffer.from(reqHeader, 'base64').toString('utf8'));
  const accepted = paymentRequired.accepts[0];
  console.log(
    `[1/3] 402 Challenge verified: ${accepted.extra?.priceUsd || accepted.amount} USDC -> ${accepted.payTo} (${accepted.network})`,
  );

  // 2. Check for payer key
  let rawKey = process.env.PAYER_PRIVATE_KEY?.trim();
  if (!rawKey) {
    console.log(
      '\n[2/3] PAYER_PRIVATE_KEY not set — dry-run complete (402 challenge + schema verified).',
    );
    console.log(
      '      To execute a live $0.005 Base USDC payment & trigger x402 Bazaar indexing, run:',
    );
    console.log('      PAYER_PRIVATE_KEY=0x... npm run test:x402\n');
    return;
  }

  if (!rawKey.startsWith('0x')) rawKey = `0x${rawKey}`;
  const account = privateKeyToAccount(rawKey as Hex);

  const publicClient = createPublicClient({
    chain: base,
    transport: http(process.env.RPC_URL_BASE || 'https://mainnet.base.org'),
  });

  const usdcBalance = await publicClient.readContract({
    address: USDC_BASE,
    abi: ERC20_BALANCE_ABI,
    functionName: 'balanceOf',
    args: [account.address],
  });

  const requiredAmount = BigInt(accepted.amount);
  console.log(
    `[2/3] Payer ${account.address} Base USDC balance: $${formatUnits(usdcBalance, 6)} (needed: $${formatUnits(requiredAmount, 6)})`,
  );

  if (usdcBalance < requiredAmount) {
    console.error(
      `\nInsufficient Base USDC on ${account.address}. Fund at least $0.05 USDC on Base (chain 8453) and re-run.`,
    );
    process.exit(2);
  }

  // 3. Sign EIP-3009 TransferWithAuthorization for x402 v2 exact scheme
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const validAfter = nowSec - 60n;
  const validBefore = nowSec + BigInt(accepted.maxTimeoutSeconds || 60);
  const nonce = `0x${randomBytes(32).toString('hex')}` as Hex;

  const walletClient = createWalletClient({
    account,
    chain: base,
    transport: http(process.env.RPC_URL_BASE || 'https://mainnet.base.org'),
  });

  const signature = await walletClient.signTypedData({
    account,
    domain: {
      name: accepted.extra?.name || 'USD Coin',
      version: accepted.extra?.version || '2',
      chainId: 8453,
      verifyingContract: accepted.asset as Address,
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: {
      from: account.address,
      to: accepted.payTo as Address,
      value: requiredAmount,
      validAfter,
      validBefore,
      nonce,
    },
  });

  const x402Payload = {
    x402Version: 2,
    resource: paymentRequired.resource,
    accepted,
    payload: {
      signature,
      authorization: {
        from: account.address,
        to: accepted.payTo,
        value: requiredAmount.toString(),
        validAfter: validAfter.toString(),
        validBefore: validBefore.toString(),
        nonce,
      },
    },
  };

  const paymentHeader = Buffer.from(JSON.stringify(x402Payload), 'utf8').toString('base64');

  const res2 = await fetch(TARGET_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'PAYMENT-SIGNATURE': paymentHeader,
    },
    body: payloadBody,
  });

  console.log(`[3/3] Paid request status: ${res2.status}`);
  console.log('Response body:', await res2.json());

  const paymentResp = res2.headers.get('payment-response');
  if (paymentResp) {
    console.log(
      'Settlement receipt:',
      JSON.parse(Buffer.from(paymentResp, 'base64').toString('utf8')),
    );
  }

  // Check x402 Bazaar merchant index
  const bazaarRes = await fetch(
    `https://api.cdp.coinbase.com/platform/v2/x402/discovery/merchant?payTo=${accepted.payTo}`,
  ).catch(() => null);
  if (bazaarRes?.ok) {
    console.log('x402 Bazaar merchant lookup:', await bazaarRes.json());
  }
}

main().catch((err) => {
  console.error('[x402 E2E Test] Error:', err);
  process.exit(1);
});
