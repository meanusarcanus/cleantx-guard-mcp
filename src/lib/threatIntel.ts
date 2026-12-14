import { cacheGet, cacheSet } from './cache.js';

const SCAMSNIFFER_ADDRESS_LIST_URL =
  'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json';

const CACHE_KEY = 'threat_intel:scamsniffer:v1';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;

let activeBlocklist: Set<string> = new Set([
  // High-confidence seed drainers (Inferno / Pink / Angel)
  '0x0000db5c8b030ae20308ac975898e09741e70000',
  '0x000037bb05b2cef17c6469f4bcdb198826ce0000',
  '0x000000000000000000000000000000000000dead', // never flagged unless explicitly checked in drainer list? Wait: omit burn address
]);
// Remove burn address from drainer seed list
activeBlocklist.delete('0x000000000000000000000000000000000000dead');

let lastSyncAttempt = 0;
let syncInFlight: Promise<void> | null = null;

async function syncFromFeed(): Promise<void> {
  try {
    const cached = await cacheGet<string[]>(CACHE_KEY);
    if (cached && cached.length > 0) {
      for (const addr of cached) activeBlocklist.add(addr.toLowerCase());
      return;
    }

    const res = await fetch(SCAMSNIFFER_ADDRESS_LIST_URL, {
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return;

    const list = (await res.json()) as unknown;
    if (!Array.isArray(list)) return;

    const normalized: string[] = [];
    for (const item of list) {
      if (typeof item === 'string' && item.startsWith('0x') && item.length === 42) {
        const lower = item.toLowerCase();
        activeBlocklist.add(lower);
        normalized.push(lower);
      }
    }

    if (normalized.length > 0) {
      await cacheSet(CACHE_KEY, normalized, CACHE_TTL_MS);
    }
  } catch {
    // Non-fatal: curated seed list remains active and never slows down requests
  }
}

/**
 * Triggers a non-blocking background refresh of the ScamSniffer drainer feed
 * at most once every 6 hours so request latency stays < 250ms.
 */
export function ensureThreatIntelWarm(): void {
  const now = Date.now();
  if (syncInFlight || now - lastSyncAttempt < 6 * 60 * 60 * 1000) return;
  lastSyncAttempt = now;
  syncInFlight = syncFromFeed().finally(() => {
    syncInFlight = null;
  });
}

export function isKnownDrainerAddress(address?: string | null): boolean {
  if (!address) return false;
  ensureThreatIntelWarm();
  return activeBlocklist.has(address.toLowerCase());
}

export function getThreatIntelStats(): { count: number; synced: boolean } {
  return {
    count: activeBlocklist.size,
    synced: activeBlocklist.size > 2,
  };
}
