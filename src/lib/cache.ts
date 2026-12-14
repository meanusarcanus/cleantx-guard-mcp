import { LRUCache } from 'lru-cache';
import { loadConfig } from '../config.js';

const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;

interface CacheEntry<T> {
  value: T;
}

const memoryCache = new LRUCache<string, CacheEntry<unknown>>({
  max: 4000,
  ttl: TWENTY_FOUR_HOURS_MS,
});

const dailyQuotaCache = new LRUCache<string, { count: number; resetAt: number }>({
  max: 10000,
  ttl: TWENTY_FOUR_HOURS_MS,
});

async function redisGet<T>(key: string): Promise<T | undefined> {
  const cfg = loadConfig();
  if (!cfg.upstashRedisUrl || !cfg.upstashRedisToken) return undefined;
  try {
    const res = await fetch(`${cfg.upstashRedisUrl}/get/${encodeURIComponent(key)}`, {
      headers: { Authorization: `Bearer ${cfg.upstashRedisToken}` },
      signal: AbortSignal.timeout(1200),
    });
    if (!res.ok) return undefined;
    const data = (await res.json()) as { result?: string | null };
    if (!data.result) return undefined;
    return JSON.parse(data.result) as T;
  } catch {
    return undefined;
  }
}

async function redisSet<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
  const cfg = loadConfig();
  if (!cfg.upstashRedisUrl || !cfg.upstashRedisToken) return;
  try {
    await fetch(
      `${cfg.upstashRedisUrl}/set/${encodeURIComponent(key)}/${encodeURIComponent(JSON.stringify(value))}?EX=${ttlSeconds}`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${cfg.upstashRedisToken}` },
        signal: AbortSignal.timeout(1200),
      },
    );
  } catch {
    // Non-fatal: in-memory LRU remains authoritative
  }
}

export async function cacheGet<T>(key: string): Promise<T | undefined> {
  const local = memoryCache.get(key) as CacheEntry<T> | undefined;
  if (local !== undefined) return local.value;

  const remote = await redisGet<T>(key);
  if (remote !== undefined) {
    memoryCache.set(key, { value: remote });
    return remote;
  }
  return undefined;
}

export async function cacheSet<T>(
  key: string,
  value: T,
  ttlMs: number = TWENTY_FOUR_HOURS_MS,
): Promise<void> {
  memoryCache.set(key, { value }, { ttl: ttlMs });
  await redisSet(key, value, Math.max(60, Math.floor(ttlMs / 1000)));
}

export async function cacheWrap<T>(
  key: string,
  loader: () => Promise<T>,
  ttlMs: number = TWENTY_FOUR_HOURS_MS,
): Promise<T> {
  const hit = await cacheGet<T>(key);
  if (hit !== undefined) return hit;
  const fresh = await loader();
  await cacheSet(key, fresh, ttlMs);
  return fresh;
}

export function checkAndIncrementFreeQuota(
  identity: string,
  limit: number,
): { allowed: boolean; remaining: number; resetAt: number } {
  const now = Date.now();
  const key = `free:${identity}`;
  const existing = dailyQuotaCache.get(key);

  if (!existing || existing.resetAt <= now) {
    const resetAt = now + TWENTY_FOUR_HOURS_MS;
    dailyQuotaCache.set(key, { count: 1, resetAt });
    return { allowed: true, remaining: Math.max(0, limit - 1), resetAt };
  }

  if (existing.count >= limit) {
    return { allowed: false, remaining: 0, resetAt: existing.resetAt };
  }

  const nextCount = existing.count + 1;
  dailyQuotaCache.set(key, { count: nextCount, resetAt: existing.resetAt });
  return {
    allowed: true,
    remaining: Math.max(0, limit - nextCount),
    resetAt: existing.resetAt,
  };
}

export function clearCachesForTesting(): void {
  memoryCache.clear();
  dailyQuotaCache.clear();
}
