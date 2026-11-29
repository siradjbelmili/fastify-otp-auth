export interface RateLimitPolicy {
  maxRequests: number;
  windowMs: number;
}

/** Limits are checked per phone AND per IP, so one attacker can't spam many numbers. */
export const policies = {
  otpRequestByPhone: { maxRequests: 3, windowMs: 10 * 60_000 },
  otpRequestByIp: { maxRequests: 10, windowMs: 10 * 60_000 },
  otpVerifyByPhone: { maxRequests: 10, windowMs: 10 * 60_000 },
  otpVerifyByIp: { maxRequests: 30, windowMs: 10 * 60_000 },
  refreshByIp: { maxRequests: 20, windowMs: 10 * 60_000 },
} satisfies Record<string, RateLimitPolicy>;

interface Bucket {
  count: number;
  resetAt: number;
}

/** Fixed-window limiter. Use a Redis-backed version when running several instances. */
export class InMemoryRateLimiter {
  private buckets = new Map<string, Bucket>();

  constructor(private readonly now: () => number = () => Date.now()) {}

  /** All keys must pass; counts are only increased when the request is allowed. */
  check(entries: Array<[key: string, policy: RateLimitPolicy]>): { allowed: boolean; retryAfterSeconds: number } {
    const t = this.now();
    for (const [key, policy] of entries) {
      const b = this.buckets.get(key);
      if (b && b.resetAt > t && b.count >= policy.maxRequests) {
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((b.resetAt - t) / 1000)) };
      }
    }
    for (const [key, policy] of entries) {
      const b = this.buckets.get(key);
      if (!b || b.resetAt <= t) this.buckets.set(key, { count: 1, resetAt: t + policy.windowMs });
      else b.count++;
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }
}
