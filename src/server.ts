import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { loadConfig, SUPPORTED_CHAIN_IDS } from './config.js';
import { extractA2ASkillFromBody, handleA2ARequest } from './lib/a2a.js';
import { checkAndIncrementFreeQuota } from './lib/cache.js';
import { buildA2AAgentCard, buildMcpManifest, buildX402Manifest } from './lib/manifests.js';
import {
  getRequestPayment,
  logRequestEvent,
  notifyTelegram,
  type RequestTelemetryEvent,
  type TelemetryProtocol,
} from './lib/telemetry.js';
import { ensureThreatIntelWarm, getThreatIntelStats } from './lib/threatIntel.js';
import {
  a2aDualBillingMiddleware,
  dualBillingMiddleware,
  mcpDualBillingMiddleware,
} from './middleware/dualBilling.js';
import {
  auditA2AAgent,
  AuditA2AAgentInputSchema,
} from './tools/a2aSecurityAudit.js';
import {
  preflightTxGuard,
  PreflightTxGuardInputSchema,
} from './tools/bundledPreflight.js';
import {
  decodeAndSimulateTx,
  DecodeAndSimulateInputSchema,
} from './tools/decodeAndSimulate.js';
import {
  checkApprovalAndDrainerRisk,
  DrainerRiskAuditInputSchema,
} from './tools/drainerRiskAudit.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(__dirname, '..');

function readRootFileSafe(filename: string): string | null {
  try {
    return readFileSync(resolve(PROJECT_ROOT, filename), 'utf8');
  } catch {
    return null;
  }
}

export function createMcpServer(): McpServer {
  const server = new McpServer({
    name: 'cleantx-guard-mcp',
    version: '1.0.0',
  });

  server.registerTool(
    'decode_and_simulate_tx',
    {
      title: 'Decode EVM Calldata & Simulate Token Balance Change',
      description:
        'Decode EVM calldata before signing or by transaction hash (Sourcify + 4byte ABI resolution) and simulate token balance change via eth_call into a compressed <150-token JSON payload.',
      inputSchema: DecodeAndSimulateInputSchema.shape,
    },
    async (args) => {
      const result = await decodeAndSimulateTx(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    },
  );

  server.registerTool(
    'check_approval_and_drainer_risk',
    {
      title: 'Detect Wallet Drainer & Malicious Permit2 Approval',
      description:
        'Pre-flight transaction security check to detect wallet drainer and malicious Permit2 approval, unlimited ERC-20 approve, NFT setApprovalForAll traps, fresh contracts (<7d), unverified bytecode, and upgradeable proxies. Returns risk_score (0-100) and is_safe_to_sign.',
      inputSchema: DrainerRiskAuditInputSchema.shape,
    },
    async (args) => {
      const result = await checkApprovalAndDrainerRisk(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    },
  );

  server.registerTool(
    'preflight_tx_guard',
    {
      title: 'Pre-Flight Transaction Security Check (Bundled Decode + Simulate + Risk Audit)',
      description:
        'One-shot pre-flight transaction security check: decode EVM calldata before signing, simulate token balance change, and detect wallet drainer and malicious Permit2 approvals in a single <150-token JSON call.',
      inputSchema: PreflightTxGuardInputSchema.shape,
    },
    async (args) => {
      const result = await preflightTxGuard(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    },
  );

  server.registerTool(
    'audit_a2a_agent',
    {
      title: 'Signed Agent Card & A2A Security Auditor',
      description:
        'Pre-flight security audit for remote A2A agents (Google ADK / CrewAI / LangGraph): validates /.well-known/agent.json schema, JWS signatures, live TLS cert, DNS SPF/DMARC, endpoint host spoofing, and x402 drainer payee addresses.',
      inputSchema: AuditA2AAgentInputSchema.shape,
    },
    async (args) => {
      const result = await auditA2AAgent(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    },
  );

  return server;
}

export function createApp(): Hono {
  const app = new Hono();

  app.use(
    '*',
    cors({
      origin: '*',
      allowMethods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
      allowHeaders: [
        'Content-Type',
        'Authorization',
        'PAYMENT-SIGNATURE',
        'X-PAYMENT',
        'X-PAYMENT-SIGNATURE',
        'X-Wallet-Address',
        'Mcp-Session-Id',
      ],
      exposeHeaders: [
        'PAYMENT-REQUIRED',
        'PAYMENT-RESPONSE',
        'X-Payment-Required',
        'X-RateLimit-Remaining',
        'Mcp-Session-Id',
      ],
    }),
  );

  // Structured request telemetry + optional Telegram notifications (skips /health)
  app.use('*', async (c, next) => {
    const path = new URL(c.req.url).pathname;
    let protocol: TelemetryProtocol | null = null;
    if (path === '/a2a') protocol = 'a2a';
    else if (path === '/mcp') protocol = 'mcp';
    else if (path.startsWith('/api/v1/')) protocol = 'rest';
    else if (path === '/demo' || path === '/demo/a2a') protocol = 'demo';
    else if (path === '/.well-known/agent.json' || path === '/.well-known/agent-card.json') {
      protocol = 'discovery';
    }

    if (!protocol) {
      await next();
      return;
    }

    let skill: string | undefined;
    if (protocol === 'rest') {
      skill = path.replace('/api/v1/', '');
    } else if (c.req.method === 'POST') {
      try {
        const body: unknown = await c.req.raw.clone().json();
        if (protocol === 'a2a') {
          skill = extractA2ASkillFromBody(body) ?? undefined;
        } else if (
          protocol === 'mcp' &&
          typeof body === 'object' &&
          body !== null &&
          (body as { method?: unknown }).method === 'tools/call'
        ) {
          const name = (body as { params?: { name?: unknown } }).params?.name;
          if (typeof name === 'string') skill = name;
        }
      } catch {
        // Ignore parse errors; route handler handles malformed JSON
      }
    }

    const startedAt = Date.now();
    await next();

    const payment = getRequestPayment(c.req.raw);
    const caller =
      c.req.header('x-wallet-address')?.toLowerCase() ||
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      c.req.header('cf-connecting-ip') ||
      'unknown';

    const evt: RequestTelemetryEvent = {
      event: 'agent_request',
      timestamp: new Date().toISOString(),
      protocol,
      method: c.req.method,
      path,
      skill,
      status: c.res.status,
      latency_ms: Date.now() - startedAt,
      paid: Boolean(payment?.paid),
      price_usd: payment?.priceUsd,
      tx_hash: payment?.txHash,
      caller,
      user_agent: c.req.header('user-agent') || undefined,
    };

    logRequestEvent(evt);
    void notifyTelegram(evt);
  });

  // Free health endpoint (required for Apify Standby, Fly.io, Railway, and agent probes)
  app.get('/health', (c) => {
    const cfg = loadConfig();
    ensureThreatIntelWarm();
    const intel = getThreatIntelStats();
    return c.json({
      status: 'ok',
      service: 'cleantx-guard-mcp',
      version: '1.1.0',
      billing_mode: cfg.isApify ? 'apify-ppe' : cfg.x402Enabled ? 'x402-base-usdc' : 'open',
      supported_chains: SUPPORTED_CHAIN_IDS,
      threat_intel_addresses: intel.count,
      timestamp: new Date().toISOString(),
    });
  });

  // Machine-readable discovery manifests
  app.get('/.well-known/mcp.json', (c) => c.json(buildMcpManifest()));
  app.get('/.well-known/x402.json', (c) => c.json(buildX402Manifest()));
  app.get('/.well-known/agent.json', (c) => c.json(buildA2AAgentCard()));
  app.get('/.well-known/agent-card.json', (c) => c.json(buildA2AAgentCard()));

  // Glama connector ownership verification (public GET, before /mcp handler)
  const glamaClaimPayload = () => ({
    $schema: 'https://glama.ai/mcp/schemas/connector.json',
    claim: process.env.GLAMA_CLAIM_TOKEN || 'glama_claim_9hXflS3jeiPo-togNAYk1yKtl5vhBsuF',
  });
  app.get('/mcp/.well-known/glama.json', (c) => c.json(glamaClaimPayload()));
  app.get('/.well-known/glama.json', (c) => c.json(glamaClaimPayload()));

  app.get('/openapi.json', (c) => {
    const raw = readRootFileSafe('openapi.json');
    if (!raw) return c.json({ error: 'openapi.json not found' }, 404);
    return c.body(raw, 200, { 'Content-Type': 'application/json; charset=utf-8' });
  });

  app.get('/SKILL.md', (c) => {
    const raw = readRootFileSafe('SKILL.md');
    if (!raw) return c.text('SKILL.md not found', 404);
    return c.text(raw, 200, { 'Content-Type': 'text/markdown; charset=utf-8' });
  });

  // Free rate-limited /demo endpoint (3 calls/IP or wallet/day)
  app.post('/demo', async (c) => {
    const cfg = loadConfig();
    const identity =
      c.req.header('x-wallet-address')?.toLowerCase() ||
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      c.req.header('cf-connecting-ip') ||
      'local-client';

    const quota = checkAndIncrementFreeQuota(identity, cfg.freeDailyLimit);
    c.header('X-RateLimit-Remaining', String(quota.remaining));

    if (!quota.allowed) {
      return c.json(
        {
          error: 'Daily free demo quota exceeded',
          limit: cfg.freeDailyLimit,
          upgrade: 'Use /api/v1/preflight with x402 Base USDC ($0.012/call) or Apify Standby MCP.',
        },
        429,
      );
    }

    try {
      const body = await c.req.json();
      const result = await preflightTxGuard(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid request payload';
      return c.json({ error: msg }, 400);
    }
  });

  // Free rate-limited /demo/a2a endpoint (3 calls/IP or wallet/day) for A2A Agent Card auditing
  app.post('/demo/a2a', async (c) => {
    const cfg = loadConfig();
    const identity =
      c.req.header('x-wallet-address')?.toLowerCase() ||
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      c.req.header('cf-connecting-ip') ||
      'local-client';

    const quota = checkAndIncrementFreeQuota(identity, cfg.freeDailyLimit);
    c.header('X-RateLimit-Remaining', String(quota.remaining));

    if (!quota.allowed) {
      return c.json(
        {
          error: 'Daily free demo quota exceeded',
          limit: cfg.freeDailyLimit,
          upgrade: 'Use /api/v1/audit-a2a with x402 Base USDC ($0.005/call) or POST /a2a.',
        },
        429,
      );
    }

    try {
      const body = await c.req.json();
      const result = await auditA2AAgent(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid A2A audit request payload';
      return c.json({ error: msg }, 400);
    }
  });

  // Paid REST API v1 endpoints (Dual-rail: x402 Base USDC or Apify PPE)
  app.post('/api/v1/decode', dualBillingMiddleware('decode'), async (c) => {
    try {
      const body = await c.req.json();
      const result = await decodeAndSimulateTx(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid decode request';
      return c.json({ error: msg }, 400);
    }
  });

  app.post('/api/v1/risk-audit', dualBillingMiddleware('riskAudit'), async (c) => {
    try {
      const body = await c.req.json();
      const result = await checkApprovalAndDrainerRisk(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid risk audit request';
      return c.json({ error: msg }, 400);
    }
  });

  app.post('/api/v1/preflight', dualBillingMiddleware('preflight'), async (c) => {
    try {
      const body = await c.req.json();
      const result = await preflightTxGuard(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid preflight request';
      return c.json({ error: msg }, 400);
    }
  });

  app.post('/api/v1/audit-a2a', dualBillingMiddleware('a2aAudit'), async (c) => {
    try {
      const body = await c.req.json();
      const result = await auditA2AAgent(body);
      return c.json(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid A2A audit request';
      return c.json({ error: msg }, 400);
    }
  });

  // Streamable HTTP MCP Endpoint (/mcp) - stateless per-request transport for horizontal scaling
  app.all('/mcp', mcpDualBillingMiddleware(), async (c) => {
    const mcpServer = createMcpServer();
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await mcpServer.connect(transport);
    const response = await transport.handleRequest(c.req.raw);
    return response;
  });

  // A2A JSON-RPC 2.0 Endpoint (/a2a) - deterministic message/send & tasks/send with dual billing
  app.post('/a2a', a2aDualBillingMiddleware(), async (c) => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: invalid JSON body' },
        },
        400,
      );
    }

    const result = await handleA2ARequest(body);
    return c.json(result.body, result.status);
  });

  // Root landing summary for humans & discovery crawlers
  app.get('/', (c) =>
    c.json({
      service: 'CleanTx Guard MCP',
      docs: '/SKILL.md',
      mcp: '/mcp',
      a2a: '/a2a',
      openapi: '/openapi.json',
      discovery: [
        '/.well-known/mcp.json',
        '/.well-known/x402.json',
        '/.well-known/agent.json',
        '/.well-known/agent-card.json',
      ],
      free_demo: 'POST /demo',
      health: 'GET /health',
    }),
  );

  return app;
}

export const app = createApp();

// Cloudflare Workers / Bun / Deno default export
export default app;

// Node.js / Apify Standby entrypoint
const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.js'));

if (isMain) {
  (async () => {
    const cfg = loadConfig();
    if (cfg.isApify) {
      const { Actor } = await import('apify');
      await Actor.init();
    }

    serve(
      {
        fetch: app.fetch,
        port: cfg.port,
        hostname: cfg.host,
      },
      (info) => {
        console.log(
          `[CleanTx Guard MCP] Listening on http://${info.address}:${info.port} (mode=${
            cfg.isApify ? 'apify-ppe' : 'x402-base-usdc'
          })`,
        );
      },
    );
  })().catch((err) => {
    console.error('[CleanTx Guard MCP] Fatal startup error:', err);
    process.exit(1);
  });
}
