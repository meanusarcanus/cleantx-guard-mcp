import type { Context, MiddlewareHandler, Next } from 'hono';
import {
  BASE_USDC_ADDRESS,
  loadConfig,
  PRICING,
  type RoutePricing,
} from '../config.js';

export type PricingTier = keyof typeof PRICING;

export interface X402PaymentRequiredPayload {
  x402Version: 2;
  error: string;
  resource: {
    url: string;
    description: string;
    mimeType: string;
  };
  accepts: Array<{
    scheme: 'exact';
    network: string;
    amount: string;
    asset: string;
    payTo: string;
    maxTimeoutSeconds: number;
    extra: {
      name: string;
      version: string;
      priceUsd: string;
    };
  }>;
  extensions: {
    bazaar: {
      discoverable: boolean;
      category: string;
      tags: string[];
    };
  };
  free_trial: {
    endpoint: string;
    daily_limit: number;
  };
}

export function buildPaymentRequiredPayload(
  url: string,
  pricing: RoutePricing,
): X402PaymentRequiredPayload {
  const cfg = loadConfig();
  return {
    x402Version: 2,
    error: 'Payment Required (x402 Base USDC)',
    resource: {
      url,
      description: pricing.description,
      mimeType: 'application/json',
    },
    accepts: [
      {
        scheme: 'exact',
        network: cfg.x402Network,
        amount: pricing.atomicUsdc,
        asset: BASE_USDC_ADDRESS,
        payTo: cfg.x402PayToAddress,
        maxTimeoutSeconds: 60,
        extra: {
          name: 'USD Coin',
          version: '2',
          priceUsd: pricing.priceUsd,
        },
      },
    ],
    extensions: {
      bazaar: {
        discoverable: true,
        category: 'web3-security',
        tags: ['evm', 'calldata-decoder', 'drainer-detection', 'permit2', 'tx-simulation'],
      },
    },
    free_trial: {
      endpoint: '/demo',
      daily_limit: cfg.freeDailyLimit,
    },
  };
}

function create402Response(c: Context, pricing: RoutePricing): Response {
  const payload = buildPaymentRequiredPayload(c.req.url, pricing);
  const encodedHeader = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');

  return c.json(payload, 402, {
    'PAYMENT-REQUIRED': encodedHeader,
    'X-Payment-Required': `${pricing.priceUsd} USDC on ${payload.accepts[0].network}`,
    'X-Payment-Protocol': 'x402-v2',
    'Cache-Control': 'no-store',
  });
}

async function verifyX402PaymentHeader(
  paymentHeader: string,
  pricing: RoutePricing,
  resourceUrl: string,
): Promise<{ valid: boolean; txHash?: string; reason?: string }> {
  const cfg = loadConfig();
  const requirement = buildPaymentRequiredPayload(resourceUrl, pricing).accepts[0];

  try {
    let parsedPayload: unknown = paymentHeader;
    try {
      const decoded = Buffer.from(paymentHeader, 'base64').toString('utf8');
      parsedPayload = JSON.parse(decoded);
    } catch {
      try {
        parsedPayload = JSON.parse(paymentHeader);
      } catch {
        // Keep raw string for facilitator
      }
    }

    const res = await fetch(`${cfg.x402FacilitatorUrl}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload: parsedPayload,
        paymentRequirements: requirement,
      }),
      signal: AbortSignal.timeout(4000),
    });

    if (!res.ok) {
      return { valid: false, reason: `Facilitator rejected payment (${res.status})` };
    }

    const data = (await res.json()) as { isValid?: boolean; invalidReason?: string; txHash?: string };
    if (!data.isValid) {
      return { valid: false, reason: data.invalidReason || 'Invalid x402 payment signature' };
    }

    // Best-effort async settle (non-blocking if facilitator settles synchronously or asynchronously)
    fetch(`${cfg.x402FacilitatorUrl}/settle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload: parsedPayload,
        paymentRequirements: requirement,
      }),
      signal: AbortSignal.timeout(4000),
    }).catch(() => {});

    return { valid: true, txHash: data.txHash };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Facilitator unreachable';
    return { valid: false, reason: msg };
  }
}

async function chargeApifyEvent(eventName: string): Promise<void> {
  try {
    const { Actor } = await import('apify');
    await Actor.charge({ eventName });
  } catch {
    // Graceful no-op when Actor runtime isn't initialized in local dev/test
  }
}

/**
 * Dual-rail billing middleware:
 * - Apify Standby Mode (APIFY_IS_AT_HOME === '1'): bypasses x402 and charges PPE event on 2xx.
 * - Standalone Mode: enforces x402 Base USDC micropayment with HTTP 402 challenge header.
 */
export function dualBillingMiddleware(tier: PricingTier): MiddlewareHandler {
  const pricing = PRICING[tier];

  return async (c: Context, next: Next) => {
    const cfg = loadConfig();

    // Channel B: Apify Server Actor Pay-Per-Event (PPE)
    if (cfg.isApify) {
      await next();
      if (c.res.status >= 200 && c.res.status < 300) {
        await chargeApifyEvent(pricing.apifyEventName);
      }
      return;
    }

    // Channel A: x402 Base USDC Micropayments
    if (!cfg.x402Enabled) {
      await next();
      return;
    }

    const paymentHeader =
      c.req.header('payment-signature') ||
      c.req.header('x-payment') ||
      c.req.header('x-payment-signature');

    if (!paymentHeader) {
      return create402Response(c, pricing);
    }

    const verification = await verifyX402PaymentHeader(paymentHeader, pricing, c.req.url);
    if (!verification.valid) {
      return create402Response(c, pricing);
    }

    await next();
    if (verification.txHash) {
      c.header('PAYMENT-RESPONSE', Buffer.from(JSON.stringify({ settled: true, txHash: verification.txHash })).toString('base64'));
    }
  };
}

const TOOL_TO_TIER: Record<string, PricingTier> = {
  decode_and_simulate_tx: 'decode',
  check_approval_and_drainer_risk: 'riskAudit',
  preflight_tx_guard: 'preflight',
};

/**
 * MCP-aware dual billing middleware for POST /mcp:
 * Allows free discovery (initialize, tools/list, ping) and bills tools/call per tool tier.
 */
export function mcpDualBillingMiddleware(): MiddlewareHandler {
  return async (c: Context, next: Next) => {
    if (c.req.method !== 'POST') {
      await next();
      return;
    }

    let tier: PricingTier | undefined;
    try {
      const cloned = c.req.raw.clone();
      const body = (await cloned.json()) as {
        method?: string;
        params?: { name?: string };
      };
      if (body?.method === 'tools/call' && body?.params?.name) {
        tier = TOOL_TO_TIER[body.params.name] || 'preflight';
      }
    } catch {
      // Malformed JSON will be handled by MCP transport
    }

    if (!tier) {
      await next();
      return;
    }

    const delegate = dualBillingMiddleware(tier);
    return delegate(c, next);
  };
}
