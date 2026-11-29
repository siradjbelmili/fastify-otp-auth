import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import type { AuthStore } from './store.js';

export interface SessionConfig {
  accessTokenSecret: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlDays: number;
}

export class InvalidRefreshTokenError extends Error {
  constructor(message = 'Invalid refresh token') {
    super(message);
    this.name = 'InvalidRefreshTokenError';
  }
}

export class SessionService {
  private readonly key: Uint8Array;

  constructor(
    private readonly store: AuthStore,
    private readonly config: SessionConfig,
    private readonly now: () => Date = () => new Date(),
  ) {
    if (config.accessTokenSecret.length < 32) {
      throw new Error('accessTokenSecret must be at least 32 characters');
    }
    this.key = new TextEncoder().encode(config.accessTokenSecret);
  }

  async create(userId: string) {
    const sessionId = randomUUID();
    const refreshToken = randomBytes(32).toString('base64url');
    await this.store.saveSession({
      id: sessionId,
      userId,
      refreshHash: this.hash(refreshToken),
      expiresAt: this.addDays(this.now(), this.config.refreshTokenTtlDays),
      revokedAt: null,
    });
    return { accessToken: await this.sign(userId, sessionId), refreshToken, sessionId };
  }

  /**
   * Rotation: every refresh token works exactly once.
   * If an already-used token comes back, someone copied it → revoke every session of that user.
   */
  async refresh(refreshToken: string) {
    const session = await this.store.findSessionByRefreshHash(this.hash(refreshToken));
    const now = this.now();
    if (!session) throw new InvalidRefreshTokenError();

    if (session.revokedAt !== null) {
      await this.store.revokeUserSessions(session.userId, now);
      throw new InvalidRefreshTokenError('Refresh token reuse detected');
    }
    if (session.expiresAt <= now) throw new InvalidRefreshTokenError('Refresh token expired');

    await this.store.updateSession(session.id, { revokedAt: now });
    return this.create(session.userId);
  }

  async revoke(sessionId: string) {
    await this.store.updateSession(sessionId, { revokedAt: this.now() });
  }

  /** Verifies the JWT and that its session is still active (so logout takes effect immediately). */
  async verifyAccessToken(token: string) {
    const { payload } = await jwtVerify(token, this.key, { algorithms: ['HS256'], currentDate: this.now() });
    const userId = payload.sub;
    const sessionId = typeof payload.sid === 'string' ? payload.sid : undefined;
    if (!userId || !sessionId) throw new Error('Malformed access token');

    const session = await this.store.findSession(sessionId);
    if (!session || session.revokedAt !== null || session.userId !== userId) {
      throw new Error('Session is no longer active');
    }
    return { userId, sessionId };
  }

  private sign(userId: string, sessionId: string) {
    const iat = Math.floor(this.now().getTime() / 1000);
    return new SignJWT({ sid: sessionId })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject(userId)
      .setIssuedAt(iat)
      .setExpirationTime(iat + this.config.accessTokenTtlSeconds)
      .sign(this.key);
  }

  private hash(token: string) {
    return createHash('sha256').update(token).digest('hex');
  }

  private addDays(date: Date, days: number) {
    return new Date(date.getTime() + days * 86_400_000);
  }
}
