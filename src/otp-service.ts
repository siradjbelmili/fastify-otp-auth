import { createHmac, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import { normalizePhoneNumber } from './phone.js';
import type { AuthStore } from './store.js';

export interface OtpDeliveryProvider {
  send(phone: string, code: string): Promise<void>;
}

/** Prints codes to the console. Refuses to run in production. */
export class ConsoleOtpProvider implements OtpDeliveryProvider {
  async send(phone: string, code: string) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('ConsoleOtpProvider must not be used in production');
    }
    console.log(`[DEV OTP] ${phone} → ${code}`);
  }
}

export interface OtpConfig {
  pepper: string;
  ttlSeconds: number;
  maxAttempts: number;
  resendCooldownSeconds: number;
}

export class OtpResendCooldownError extends Error {
  constructor(public readonly retryAfterSeconds: number) {
    super('OTP resend cooldown is active');
    this.name = 'OtpResendCooldownError';
  }
}

export class OtpService {
  constructor(
    private readonly store: AuthStore,
    private readonly delivery: OtpDeliveryProvider,
    private readonly config: OtpConfig,
    private readonly now: () => Date = () => new Date(),
    private readonly generateCode: () => string = () => randomInt(100000, 1000000).toString(),
  ) {}

  async request(rawPhone: string) {
    const phone = normalizePhoneNumber(rawPhone);
    const now = this.now();

    const cooldownStart = new Date(now.getTime() - this.config.resendCooldownSeconds * 1000);
    const recent = await this.store.findRecentChallenge(phone, cooldownStart);
    if (recent) {
      const retryAt = recent.lastSentAt.getTime() + this.config.resendCooldownSeconds * 1000;
      throw new OtpResendCooldownError(Math.ceil((retryAt - now.getTime()) / 1000));
    }

    // Only the newest code is valid: older open challenges are closed.
    await this.store.consumeOpenChallenges(phone, now);

    const id = randomUUID();
    const salt = randomBytes(16).toString('hex');
    const code = this.generateCode();
    const expiresAt = new Date(now.getTime() + this.config.ttlSeconds * 1000);

    await this.store.saveChallenge({
      id,
      phone,
      salt,
      codeHash: this.hash(id, salt, code), // the plain code is never stored
      expiresAt,
      attempts: 0,
      maxAttempts: this.config.maxAttempts,
      lastSentAt: now,
      consumedAt: null,
    });
    await this.delivery.send(phone, code);

    return { challengeId: id, expiresAt, resendCooldownSeconds: this.config.resendCooldownSeconds };
  }

  /** Returns the normalised phone on success, or null. One wrong code = one used attempt. */
  async verify(rawPhone: string, challengeId: string, code: string): Promise<string | null> {
    const phone = normalizePhoneNumber(rawPhone);
    const challenge = await this.store.findChallenge(challengeId);
    const now = this.now();

    if (
      !challenge ||
      challenge.phone !== phone ||
      challenge.consumedAt !== null ||
      challenge.expiresAt <= now ||
      challenge.attempts >= challenge.maxAttempts
    ) {
      return null;
    }

    const ok = this.safeEqual(this.hash(challenge.id, challenge.salt, code), challenge.codeHash);
    if (!ok) {
      await this.store.updateChallenge(challenge.id, { attempts: challenge.attempts + 1 });
      return null;
    }

    await this.store.updateChallenge(challenge.id, { consumedAt: now });
    return phone;
  }

  private hash(id: string, salt: string, code: string) {
    return createHmac('sha256', this.config.pepper).update(`${id}:${salt}:${code}`).digest('hex');
  }

  private safeEqual(a: string, b: string) {
    const x = Buffer.from(a, 'hex');
    const y = Buffer.from(b, 'hex');
    return x.length === y.length && timingSafeEqual(x, y);
  }
}
