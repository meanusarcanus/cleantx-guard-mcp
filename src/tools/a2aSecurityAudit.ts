import { lookup, resolveTxt } from 'node:dns/promises';
import { isIP } from 'node:net';
import tls from 'node:tls';
import { isAddress } from 'viem';
import { z } from 'zod';
import { isKnownDrainerAddress } from '../lib/threatIntel.js';

export const AuditA2AAgentInputSchema = z.object({
  agent_url: z
    .string()
    .url()
    .describe(
      'Base URL or direct /.well-known/agent.json URL of the remote A2A agent to audit (e.g. https://agent.example.com).',
    ),
  timeout_ms: z
    .number()
    .int()
    .min(500)
    .max(5000)
    .optional()
    .default(4000)
    .describe('Per-check timeout in milliseconds (default 4000, max 5000).'),
});

export type AuditA2AAgentInput = z.infer<typeof AuditA2AAgentInputSchema>;

export interface AuditA2AAgentResult {
  agent_url: string;
  card_url: string | null;
  card_found: boolean;
  card_name: string | null;
  protocol_version: string | null;
  skills_count: number;
  is_safe_to_trust: boolean;
  trust_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  has_jws_signature: boolean;
  jws_alg: string | null;
  tls_valid: boolean | null;
  tls_days_remaining: number | null;
  dns_spf: boolean;
  dns_dmarc: boolean;
  host_matches_card_url: boolean | null;
  x402_payee: string | null;
  flags: string[];
  latency_ms: number;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    const [a = 0, b = 0] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  if (version === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

async function assertSafeHostname(hostname: string): Promise<void> {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
    throw new Error('SSRF guard: local/internal hostnames are blocked');
  }
  if (isIP(lower)) {
    if (isPrivateOrReservedIp(lower)) {
      throw new Error('SSRF guard: private or loopback IP addresses are blocked');
    }
    return;
  }
  const records = await lookup(lower, { all: true });
  if (records.length === 0) {
    throw new Error(`DNS resolution failed for ${hostname}`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`SSRF guard: ${hostname} resolves to private/reserved IP`);
    }
  }
}

async function inspectTls(
  hostname: string,
  port: number,
  timeoutMs: number,
): Promise<{ valid: boolean; daysRemaining: number | null; protocol: string | null }> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const protocol = socket.getProtocol();
          let daysRemaining: number | null = null;
          if (cert && cert.valid_to) {
            const expiryMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.floor((expiryMs - Date.now()) / (24 * 60 * 60 * 1000));
            }
          }
          socket.end();
          resolve({
            valid: authorized && (daysRemaining === null || daysRemaining > 0),
            daysRemaining,
            protocol,
          });
        } catch {
          socket.destroy();
          resolve({ valid: false, daysRemaining: null, protocol: null });
        }
      },
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ valid: false, daysRemaining: null, protocol: null });
    });

    socket.on('error', () => {
      socket.destroy();
      resolve({ valid: false, daysRemaining: null, protocol: null });
    });
  });
}

async function checkDnsAuth(hostname: string): Promise<{ spf: boolean; dmarc: boolean }> {
  if (isIP(hostname)) return { spf: false, dmarc: false };

  const [spf, dmarc] = await Promise.all([
    resolveTxt(hostname)
      .then((records) => records.some((r) => r.join('').toLowerCase().includes('v=spf1')))
      .catch(() => false),
    resolveTxt(`_dmarc.${hostname}`)
      .then((records) => records.some((r) => r.join('').toLowerCase().includes('v=dmarc1')))
      .catch(() => false),
  ]);

  return { spf, dmarc };
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function inspectJwsSignatures(card: Record<string, unknown>): {
  hasSignature: boolean;
  validFormat: boolean;
  alg: string | null;
} {
  const sigs = card.signatures;
  if (!Array.isArray(sigs) || sigs.length === 0) {
    return { hasSignature: false, validFormat: false, alg: null };
  }

  const first = sigs[0];
  if (
    !isRecord(first) ||
    typeof first.protected !== 'string' ||
    typeof first.signature !== 'string' ||
    first.protected.length === 0 ||
    first.signature.length === 0
  ) {
    return { hasSignature: true, validFormat: false, alg: null };
  }

  try {
    const b64 = first.protected.replace(/-/g, '+').replace(/_/g, '/');
    const decoded: unknown = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
    const alg = isRecord(decoded) && typeof decoded.alg === 'string' ? decoded.alg : null;
    if (!alg || alg.toLowerCase() === 'none') {
      return { hasSignature: true, validFormat: false, alg };
    }
    return { hasSignature: true, validFormat: true, alg };
  } catch {
    return { hasSignature: true, validFormat: false, alg: null };
  }
}

function extractX402Payee(card: Record<string, unknown>): string | null {
  const caps = card.capabilities;
  if (!isRecord(caps) || !Array.isArray(caps.extensions)) return null;
  for (const ext of caps.extensions) {
    if (!isRecord(ext)) continue;
    const params = ext.params;
    if (isRecord(params) && typeof params.payTo === 'string' && params.payTo.length > 0) {
      return params.payTo;
    }
  }
  return null;
}

async function fetchAgentCard(
  parsedUrl: URL,
  timeoutMs: number,
): Promise<{ card: Record<string, unknown> | null; cardUrl: string | null }> {
  const isDirectJson = parsedUrl.pathname.endsWith('.json');
  const candidates = isDirectJson
    ? [parsedUrl.toString()]
    : [
        `${parsedUrl.origin}/.well-known/agent.json`,
        `${parsedUrl.origin}/.well-known/agent-card.json`,
      ];

  for (const url of candidates) {
    try {
      const res = await fetch(url, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) continue;
      const parsed: unknown = await res.json();
      if (isRecord(parsed)) {
        return { card: parsed, cardUrl: url };
      }
    } catch {
      // Try next well-known path
    }
  }

  return { card: null, cardUrl: null };
}

export async function auditA2AAgent(rawInput: AuditA2AAgentInput): Promise<AuditA2AAgentResult> {
  const startedAt = Date.now();
  const input = AuditA2AAgentInputSchema.parse(rawInput);
  const parsedUrl = new URL(input.agent_url);

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error('agent_url must use https:// or http://');
  }

  await assertSafeHostname(parsedUrl.hostname);

  const isHttps = parsedUrl.protocol === 'https:';
  const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;

  const [cardFetch, tlsInfo, dnsInfo] = await Promise.all([
    fetchAgentCard(parsedUrl, input.timeout_ms),
    isHttps
      ? inspectTls(parsedUrl.hostname, port, input.timeout_ms)
      : Promise.resolve({ valid: false, daysRemaining: null, protocol: null }),
    checkDnsAuth(parsedUrl.hostname),
  ]);

  const flags: string[] = [];
  let penalty = 0;

  if (!isHttps) {
    flags.push('NON_HTTPS_ORIGIN');
    penalty += 35;
  } else {
    if (!tlsInfo.valid) {
      flags.push('INVALID_TLS_CERT');
      penalty += 40;
    } else if (tlsInfo.daysRemaining !== null && tlsInfo.daysRemaining < 14) {
      flags.push('TLS_EXPIRING_SOON');
      penalty += 15;
    }
  }

  if (!dnsInfo.spf) {
    flags.push('MISSING_SPF');
    penalty += 5;
  }
  if (!dnsInfo.dmarc) {
    flags.push('MISSING_DMARC');
    penalty += 5;
  }

  const card = cardFetch.card;
  if (!card) {
    flags.push('AGENT_CARD_NOT_FOUND');
    penalty += 50;
  }

  const cardName = card && typeof card.name === 'string' ? card.name : null;
  const protocolVersion =
    card && typeof card.protocolVersion === 'string' ? card.protocolVersion : null;
  const skillsCount = card && Array.isArray(card.skills) ? card.skills.length : 0;

  if (card && (!cardName || typeof card.url !== 'string' || skillsCount === 0)) {
    flags.push('INCOMPLETE_A2A_SCHEMA');
    penalty += 20;
  }

  let hostMatchesCardUrl: boolean | null = null;
  if (card && typeof card.url === 'string') {
    try {
      const endpointUrl = new URL(card.url);
      if (endpointUrl.protocol !== 'https:') {
        flags.push('NON_HTTPS_ENDPOINT');
        penalty += 25;
      }
      hostMatchesCardUrl = endpointUrl.hostname.toLowerCase() === parsedUrl.hostname.toLowerCase();
      if (!hostMatchesCardUrl) {
        flags.push('ENDPOINT_HOST_MISMATCH');
        penalty += 35;
      }
    } catch {
      flags.push('INVALID_ENDPOINT_URL');
      penalty += 25;
      hostMatchesCardUrl = false;
    }
  }

  const sigCheck = card
    ? inspectJwsSignatures(card)
    : { hasSignature: false, validFormat: false, alg: null };

  if (card) {
    if (!sigCheck.hasSignature) {
      flags.push('UNSIGNED_AGENT_CARD');
      penalty += 10;
    } else if (!sigCheck.validFormat) {
      flags.push('MALFORMED_JWS_SIGNATURE');
      penalty += 30;
    }
  }

  const x402Payee = card ? extractX402Payee(card) : null;
  if (x402Payee) {
    if (!isAddress(x402Payee)) {
      flags.push('INVALID_X402_PAYEE');
      penalty += 30;
    } else if (isKnownDrainerAddress(x402Payee)) {
      flags.push('KNOWN_DRAINER_PAYEE');
      penalty += 90;
    }
  }

  const trustScore = Math.max(0, Math.min(100, 100 - penalty));
  const riskLevel: AuditA2AAgentResult['risk_level'] =
    trustScore >= 75 ? 'LOW' : trustScore >= 50 ? 'MEDIUM' : trustScore >= 25 ? 'HIGH' : 'CRITICAL';
  const isSafeToTrust =
    trustScore >= 65 &&
    !flags.includes('KNOWN_DRAINER_PAYEE') &&
    !flags.includes('INVALID_TLS_CERT') &&
    !flags.includes('ENDPOINT_HOST_MISMATCH') &&
    !flags.includes('AGENT_CARD_NOT_FOUND');

  return {
    agent_url: input.agent_url,
    card_url: cardFetch.cardUrl,
    card_found: Boolean(card),
    card_name: cardName,
    protocol_version: protocolVersion,
    skills_count: skillsCount,
    is_safe_to_trust: isSafeToTrust,
    trust_score: trustScore,
    risk_level: riskLevel,
    has_jws_signature: sigCheck.hasSignature && sigCheck.validFormat,
    jws_alg: sigCheck.alg,
    tls_valid: isHttps ? tlsInfo.valid : false,
    tls_days_remaining: tlsInfo.daysRemaining,
    dns_spf: dnsInfo.spf,
    dns_dmarc: dnsInfo.dmarc,
    host_matches_card_url: hostMatchesCardUrl,
    x402_payee: x402Payee,
    flags,
    latency_ms: Date.now() - startedAt,
  };
}
