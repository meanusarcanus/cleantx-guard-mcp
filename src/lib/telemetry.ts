export type TelemetryProtocol = 'a2a' | 'mcp' | 'rest' | 'demo' | 'discovery';

export interface RequestTelemetryEvent {
  event: 'agent_request';
  timestamp: string;
  protocol: TelemetryProtocol;
  method: string;
  path: string;
  skill?: string;
  status: number;
  latency_ms: number;
  paid: boolean;
  price_usd?: string;
  tx_hash?: string;
  caller: string;
  user_agent?: string;
}

export interface PaymentContextInfo {
  paid: boolean;
  priceUsd: string;
  txHash?: string;
  tier: string;
}

// Per-request WeakMap avoids mutating Hono context types and auto-GCs after response
const requestPaymentMap = new WeakMap<Request, PaymentContextInfo>();

export function recordRequestPayment(req: Request, info: PaymentContextInfo): void {
  requestPaymentMap.set(req, info);
}

export function getRequestPayment(req: Request): PaymentContextInfo | undefined {
  return requestPaymentMap.get(req);
}

// Rate-limit non-paid Telegram notifications by bucket to prevent crawler spam
const lastAlertByBucket = new Map<string, number>();

export function clearTelemetryCooldownsForTesting(): void {
  lastAlertByBucket.clear();
}

export function logRequestEvent(evt: RequestTelemetryEvent): void {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return;
  }
  console.log(JSON.stringify(evt));
}

export function formatTelegramMessage(evt: RequestTelemetryEvent): string {
  const badge = evt.paid
    ? '💰 PAID CALL'
    : evt.status === 402
      ? '🔔 402 CHALLENGE'
      : evt.protocol === 'discovery'
        ? '👀 AGENT DISCOVERY'
        : '⚡ AGENT HIT';

  const lines = [
    `${badge} — CleanTx Guard`,
    `Protocol: ${evt.protocol.toUpperCase()} (${evt.method} ${evt.path})`,
    ...(evt.skill ? [`Skill: ${evt.skill}`] : []),
    `Status: ${evt.status} | Latency: ${evt.latency_ms}ms`,
    ...(evt.paid && evt.price_usd ? [`Revenue: ${evt.price_usd} USDC (Base)`] : []),
    ...(evt.tx_hash ? [`Tx: https://basescan.org/tx/${evt.tx_hash}`] : []),
    `Caller: ${evt.caller}`,
    ...(evt.user_agent ? [`UA: ${evt.user_agent.slice(0, 80)}`] : []),
  ];

  return lines.join('\n');
}

const LIVENESS_BOT_UA_RE = /liveness check|mcpbeat|uptime|healthcheck|monitoring|statuscake|pingdom|datadog/i;

export async function notifyTelegram(evt: RequestTelemetryEvent): Promise<boolean> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const chatId = process.env.TELEGRAM_CHAT_ID?.trim();
  if (!token || !chatId) {
    return false;
  }

  // Always alert on paid calls; non-paid calls can be disabled, bot-filtered, or rate-limited
  if (!evt.paid) {
    if (process.env.TELEGRAM_NOTIFY_ALL === 'false') {
      return false;
    }
    if (evt.user_agent && LIVENESS_BOT_UA_RE.test(evt.user_agent)) {
      return false;
    }
    const cooldownSec = Math.max(0, Number(process.env.TELEGRAM_ALERT_COOLDOWN_SEC || 300));
    const bucket = `${evt.protocol}:${evt.path}:${evt.status}`;
    const now = Date.now();
    const lastSent = lastAlertByBucket.get(bucket) ?? 0;
    if (cooldownSec > 0 && now - lastSent < cooldownSec * 1000) {
      return false;
    }
    lastAlertByBucket.set(bucket, now);
  }

  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: formatTelegramMessage(evt),
        disable_web_page_preview: true,
      }),
      signal: AbortSignal.timeout(3000),
    });
    return res.ok;
  } catch {
    // Non-fatal: never impact worker availability if Telegram is unreachable
    return false;
  }
}
