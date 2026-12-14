import { encodeFunctionData, parseAbi } from 'viem';
import { beforeEach, describe, expect, it } from 'vitest';
import { BASE_USDC_ADDRESS } from '../src/config.js';
import { clearCachesForTesting } from '../src/lib/cache.js';
import { app } from '../src/server.js';
import { preflightTxGuard } from '../src/tools/bundledPreflight.js';
import { checkApprovalAndDrainerRisk } from '../src/tools/drainerRiskAudit.js';

const PERMIT2_ADDRESS = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const AERODROME_ROUTER_BASE = '0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43';
const WETH_BASE = '0x4200000000000000000000000000000000000006';
const KNOWN_DRAINER_SPENDER = '0x0000db5c8B030ae20308ac975898E09741e70000';
const DEMO_WALLET = '0x1111111111111111111111111111111111111111';

const PERMIT2_ABI = parseAbi([
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
]);

const AERODROME_ROUTER_ABI = parseAbi([
  'function swapExactETHForTokens(uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) payable returns (uint256[] amounts)',
]);

const MAX_UINT160 = (1n << 160n) - 1n;
const FAR_FUTURE_EXPIRATION = 281474976710655; // max uint48

function estimateTokens(obj: unknown): number {
  const str = JSON.stringify(obj);
  return Math.ceil(str.length / 4);
}

describe('CleanTx Guard MCP Verification Suite', () => {
  beforeEach(() => {
    clearCachesForTesting();
    delete process.env.APIFY_IS_AT_HOME;
    process.env.X402_ENABLED = 'true';
    process.env.X402_PAY_TO_ADDRESS = '0x2222222222222222222222222222222222222222';
    process.env.FREE_DAILY_LIMIT = '3';
  });

  it('(a) returns 200 OK on free /health and exposes /.well-known discovery manifests', async () => {
    const healthRes = await app.request('/health');
    expect(healthRes.status).toBe(200);
    const health = await healthRes.json();
    expect(health.status).toBe('ok');
    expect(health.billing_mode).toBe('x402-base-usdc');
    expect(health.supported_chains).toContain(8453);

    const mcpManifestRes = await app.request('/.well-known/mcp.json');
    expect(mcpManifestRes.status).toBe(200);
    const mcpManifest = await mcpManifestRes.json();
    expect(mcpManifest.tools.map((t: { name: string }) => t.name)).toEqual(
      expect.arrayContaining([
        'preflight_tx_guard',
        'decode_and_simulate_tx',
        'check_approval_and_drainer_risk',
      ]),
    );

    const x402ManifestRes = await app.request('/.well-known/x402.json');
    expect(x402ManifestRes.status).toBe(200);
    const x402Manifest = await x402ManifestRes.json();
    expect(x402Manifest.payment.network).toBe('eip155:8453');
    expect(x402Manifest.payment.asset).toBe(BASE_USDC_ADDRESS);
  });

  it('(b) returns HTTP 402 Payment Required with valid x402 PAYMENT-REQUIRED header on paid endpoints', async () => {
    const res = await app.request('/api/v1/preflight', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chain_id: 8453,
        to_address: AERODROME_ROUTER_BASE,
        calldata: '0x',
      }),
    });

    expect(res.status).toBe(402);
    const paymentRequiredHeader = res.headers.get('payment-required');
    expect(paymentRequiredHeader).toBeTruthy();

    const decoded = JSON.parse(
      Buffer.from(paymentRequiredHeader!, 'base64').toString('utf8'),
    );
    expect(decoded.x402Version).toBe(2);
    expect(decoded.accepts[0].scheme).toBe('exact');
    expect(decoded.accepts[0].network).toBe('eip155:8453');
    expect(decoded.accepts[0].asset).toBe(BASE_USDC_ADDRESS);
    expect(decoded.accepts[0].amount).toBe('12000'); // $0.012 USDC
    expect(decoded.accepts[0].payTo).toBe('0x2222222222222222222222222222222222222222');
  });

  it('(c) detects known malicious unlimited Permit2 approval with risk_score >= 85', async () => {
    const maliciousCalldata = encodeFunctionData({
      abi: PERMIT2_ABI,
      functionName: 'approve',
      args: [BASE_USDC_ADDRESS, KNOWN_DRAINER_SPENDER, MAX_UINT160, FAR_FUTURE_EXPIRATION],
    });

    const audit = await checkApprovalAndDrainerRisk({
      chain_id: 8453,
      to_address: PERMIT2_ADDRESS,
      calldata: maliciousCalldata,
      from_address: DEMO_WALLET,
      value_wei: '0',
    });

    expect(audit.risk_score).toBeGreaterThanOrEqual(85);
    expect(audit.risk_level).toBe('CRITICAL');
    expect(audit.is_safe_to_sign).toBe(false);
    expect(audit.is_unlimited_approval).toBe(true);
    expect(audit.flags).toContain('PERMIT2_UNLIMITED_APPROVAL');
    expect(audit.flags).toContain('KNOWN_DRAINER_SPENDER');
    expect(estimateTokens(audit)).toBeLessThan(150);
  });

  it('(d) simulates legitimate Aerodrome swap on Base with is_safe_to_sign: true and < 150 tokens output', async () => {
    const swapCalldata = encodeFunctionData({
      abi: AERODROME_ROUTER_ABI,
      functionName: 'swapExactETHForTokens',
      args: [
        1_000_000n, // 1 USDC min out (price-agnostic live Base simulation)
        [
          {
            from: WETH_BASE,
            to: BASE_USDC_ADDRESS,
            stable: false,
            factory: '0x420DD381b31aEf6683db6B902084cB0FFECe40Da',
          },
        ],
        DEMO_WALLET,
        BigInt(Math.floor(Date.now() / 1000) + 3600),
      ],
    });

    const guard = await preflightTxGuard({
      chain_id: 8453,
      to_address: AERODROME_ROUTER_BASE,
      calldata: swapCalldata,
      from_address: DEMO_WALLET,
      value_wei: '100000000000000000', // 0.1 ETH
    });

    expect(guard.is_safe_to_sign).toBe(true);
    expect(guard.risk_score).toBeLessThan(35);
    expect(guard.risk_level).toBe('LOW');
    expect(guard.action).toBe('swapExactETHForTokens');
    expect(guard.protocol).toBe('Aerodrome Router');
    expect(guard.is_unlimited_approval).toBe(false);
    expect(guard.balance_diffs).toEqual(
      expect.arrayContaining([
        { asset: 'ETH', delta: '-0.1' },
        expect.objectContaining({
          asset: 'USDC',
          delta: expect.stringMatching(/^(>=)?\+\d+/),
        }),
      ]),
    );
    expect(estimateTokens(guard)).toBeLessThan(150);
  });

  it('(e) enforces 3/day free quota on /demo and bypasses x402 in Apify Standby mode', async () => {
    const body = JSON.stringify({
      chain_id: 8453,
      to_address: AERODROME_ROUTER_BASE,
      calldata: '0x',
    });

    for (let i = 0; i < 3; i++) {
      const r = await app.request('/demo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
        body,
      });
      expect(r.status).toBe(200);
    }

    const fourth = await app.request('/demo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body,
    });
    expect(fourth.status).toBe(429);

    // Switch to Apify Standby Mode: x402 should be bypassed cleanly
    process.env.APIFY_IS_AT_HOME = '1';
    const apifyRes = await app.request('/api/v1/preflight', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });
    expect(apifyRes.status).toBe(200);
    const apifyBody = await apifyRes.json();
    expect(apifyBody.protocol).toBe('Aerodrome Router');
  });

  it('(f) allows free MCP tools/list discovery and enforces 402 on MCP tools/call', async () => {
    const listRes = await app.request('/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
    });
    expect(listRes.status).toBe(200);
    const listJson = await listRes.json();
    const names = listJson.result.tools.map((t: { name: string }) => t.name);
    expect(names).toEqual(
      expect.arrayContaining([
        'decode_and_simulate_tx',
        'check_approval_and_drainer_risk',
        'preflight_tx_guard',
      ]),
    );

    const callRes = await app.request('/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'preflight_tx_guard',
          arguments: {
            chain_id: 8453,
            to_address: AERODROME_ROUTER_BASE,
            calldata: '0x',
          },
        },
      }),
    });
    expect(callRes.status).toBe(402);
  });
});
