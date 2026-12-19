import type { Context, MiddlewareHandler, Next } from 'hono';
import {
  BASE_USDC_ADDRESS,
  loadConfig,
  PRICING,
  type RoutePricing,
} from '../config.js';
import { extractA2ASkillFromBody } from '../lib/a2a.js';
import { recordRequestPayment } from '../lib/telemetry.js';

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
      info: {
        input: {
          type: 'http';
          method: 'POST';
          bodyType: 'json';
          body: Record<string, unknown>;
        };
        output: {
          type: 'json';
          example: Record<string, unknown>;
        };
      };
      schema: Record<string, unknown>;
    };
  };
  free_trial: {
    endpoint: string;
    daily_limit: number;
  };
}

function buildBazaarExtension(pricing: RoutePricing) {
  const exampleInput = {
    chain_id: 8453,
    to_address: '0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43',
    calldata: '0x',
    value_wei: '0',
  };

  const exampleOutput =
    pricing.apifyEventName === 'tx_decode_call'
      ? {
          chain_id: 8453,
          action: 'nativeTransfer',
          protocol: 'Aerodrome Router',
          selector: '0x',
          sim_ok: true,
          revert_reason: null,
          balance_diffs: [],
          summary: 'nativeTransfer on Aerodrome Router',
          latency_ms: 42,
        }
      : pricing.apifyEventName === 'tx_risk_audit_call'
        ? {
            chain_id: 8453,
            target: 'Aerodrome Router',
            risk_score: 0,
            risk_level: 'LOW',
            is_safe_to_sign: true,
            is_unlimited_approval: false,
            is_fresh_contract: false,
            is_unverified: false,
            is_upgradeable_proxy: false,
            flags: [],
            latency_ms: 38,
          }
        : {
            chain_id: 8453,
            is_safe_to_sign: true,
            risk_score: 0,
            risk_level: 'LOW',
            action: 'nativeTransfer',
            protocol: 'Aerodrome Router',
            sim_ok: true,
            balance_diffs: [],
            is_unlimited_approval: false,
            is_fresh_contract: false,
            flags: [],
            latency_ms: 45,
          };

  return {
    info: {
      input: {
        type: 'http' as const,
        method: 'POST' as const,
        bodyType: 'json' as const,
        body: exampleInput,
      },
      output: {
        type: 'json' as const,
        example: exampleOutput,
      },
    },
    schema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        input: {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', enum: ['POST', 'PUT', 'PATCH'] },
            bodyType: { type: 'string', enum: ['json', 'form-data', 'text'] },
            body: {
              type: 'object',
              properties: {
                chain_id: { type: 'integer', description: 'EVM chain ID (8453, 1, 42161, 10, 137)' },
                to_address: { type: 'string', description: 'Target EVM contract 0x address' },
                calldata: { type: 'string', description: '0x hex calldata' },
                value_wei: { type: 'string', description: 'Native value in wei' },
              },
              required: ['to_address'],
            },
          },
          required: ['type', 'method', 'bodyType', 'body'],
          additionalProperties: false,
        },
        output: {
          type: 'object',
          properties: {
            type: { type: 'string' },
            example: {
              type: 'object',
              properties: {
                chain_id: { type: 'integer' },
                latency_ms: { type: 'integer' },
              },
              required: ['chain_id'],
            },
          },
          required: ['type'],
        },
      },
      required: ['input'],
    },
  };
}

function normalizePublicResourceUrl(rawUrl: string): string {
  const cfg = loadConfig();
  try {
    const parsed = new URL(rawUrl);
    return `${cfg.publicBaseUrl}${parsed.pathname}`;
  } catch {
    return rawUrl;
  }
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
      url: normalizePublicResourceUrl(url),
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
      bazaar: buildBazaarExtension(pricing),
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

    // Settle on-chain via facilitator and capture transaction hash
    let settledTxHash = data.txHash;
    try {
      const settleRes = await fetch(`${cfg.x402FacilitatorUrl}/settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          x402Version: 2,
          paymentPayload: parsedPayload,
          paymentRequirements: requirement,
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (settleRes.ok) {
        const settleData = (await settleRes.json()) as {
          success?: boolean;
          transaction?: string;
          txHash?: string;
        };
        settledTxHash = settleData.transaction || settleData.txHash || settledTxHash;
      }
    } catch {
      // Non-fatal if settlement completes asynchronously
    }

    return { valid: true, txHash: settledTxHash };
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
        recordRequestPayment(c.req.raw, {
          paid: true,
          priceUsd: pricing.priceUsd,
          tier,
        });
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

    recordRequestPayment(c.req.raw, {
      paid: true,
      priceUsd: pricing.priceUsd,
      txHash: verification.txHash,
      tier,
    });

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
  audit_a2a_agent: 'a2aAudit',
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

/**
 * A2A-aware dual billing middleware for POST /a2a:
 * Allows free discovery (agent/getAuthenticatedExtendedCard) and bills
 * message/send and tasks/send per requested skill tier.
 */
export function a2aDualBillingMiddleware(): MiddlewareHandler {
  return async (c: Context, next: Next) => {
    if (c.req.method !== 'POST') {
      await next();
      return;
    }

    let tier: PricingTier | undefined;
    try {
      const cloned = c.req.raw.clone();
      const body: unknown = await cloned.json();
      const skill = extractA2ASkillFromBody(body);
      if (skill) {
        tier = TOOL_TO_TIER[skill] || 'preflight';
      }
    } catch {
      // Malformed JSON will be handled by A2A handler with JSON-RPC -32700/-32600
    }

    if (!tier) {
      await next();
      return;
    }

    const delegate = dualBillingMiddleware(tier);
    return delegate(c, next);
  };
}
