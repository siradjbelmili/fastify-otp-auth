import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify';
import { z } from 'zod';
import { InvalidPhoneNumberError, normalizePhoneNumber } from './phone.js';
import { ConsoleOtpProvider, OtpResendCooldownError, OtpService, type OtpDeliveryProvider } from './otp-service.js';
import { InvalidRefreshTokenError, SessionService } from './session-service.js';
import { InMemoryRateLimiter, policies, type RateLimitPolicy } from './rate-limiter.js';
import { InMemoryAuthStore, type AuthStore } from './store.js';

export interface AppOptions {
  otpPepper: string;
  accessTokenSecret: string;
  store?: AuthStore;
  delivery?: OtpDeliveryProvider;
  now?: () => Date;
  generateCode?: () => string;
  logger?: boolean;
}

const phoneBody = z.object({ phone: z.string().min(6).max(20) });
const verifyBody = phoneBody.extend({ challengeId: z.string().uuid(), code: z.string().regex(/^\d{6}$/) });
const refreshBody = z.object({ refreshToken: z.string().min(20).max(200) });

export function buildApp(options: AppOptions) {
  const app = Fastify({ logger: options.logger ?? false, trustProxy: true });
  const now = options.now ?? (() => new Date());
  const store = options.store ?? new InMemoryAuthStore();
  const limiter = new InMemoryRateLimiter(() => now().getTime());

  const otp = new OtpService(
    store,
    options.delivery ?? new ConsoleOtpProvider(),
    { pepper: options.otpPepper, ttlSeconds: 300, maxAttempts: 5, resendCooldownSeconds: 60 },
    now,
    options.generateCode,
  );
  const sessions = new SessionService(
    store,
    { accessTokenSecret: options.accessTokenSecret, accessTokenTtlSeconds: 900, refreshTokenTtlDays: 30 },
    now,
  );

  function limit(reply: FastifyReply, entries: Array<[string, RateLimitPolicy]>) {
    const result = limiter.check(entries);
    if (!result.allowed) {
      reply.header('retry-after', result.retryAfterSeconds).code(429).send({ error: 'TOO_MANY_REQUESTS' });
    }
    return result.allowed;
  }

  function parse<T>(schema: z.ZodType<T>, body: unknown, reply: FastifyReply): T | undefined {
    const result = schema.safeParse(body);
    if (!result.success) reply.code(400).send({ error: 'INVALID_BODY', issues: result.error.issues });
    return result.success ? result.data : undefined;
  }

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof InvalidPhoneNumberError) return reply.code(400).send({ error: 'INVALID_PHONE' });
    app.log.error(error);
    return reply.code(500).send({ error: 'INTERNAL_ERROR' });
  });

  app.get('/health', async () => ({ status: 'ok' }));

  app.post('/auth/otp/request', async (request, reply) => {
    const body = parse(phoneBody, request.body, reply);
    if (!body) return;
    const phone = normalizePhoneNumber(body.phone);
    if (!limit(reply, [[`otp:req:phone:${phone}`, policies.otpRequestByPhone], [`otp:req:ip:${request.ip}`, policies.otpRequestByIp]])) return;

    try {
      const result = await otp.request(phone);
      return reply.code(201).send(result);
    } catch (error) {
      if (error instanceof OtpResendCooldownError) {
        return reply.header('retry-after', error.retryAfterSeconds).code(429).send({ error: 'RESEND_COOLDOWN' });
      }
      throw error;
    }
  });

  app.post('/auth/otp/verify', async (request, reply) => {
    const body = parse(verifyBody, request.body, reply);
    if (!body) return;
    const phone = normalizePhoneNumber(body.phone);
    if (!limit(reply, [[`otp:verify:phone:${phone}`, policies.otpVerifyByPhone], [`otp:verify:ip:${request.ip}`, policies.otpVerifyByIp]])) return;

    const verifiedPhone = await otp.verify(phone, body.challengeId, body.code);
    // Same answer for wrong, expired or unknown codes: nothing leaks to an attacker.
    if (!verifiedPhone) return reply.code(401).send({ error: 'INVALID_OR_EXPIRED_CODE' });

    const user = await store.findOrCreateUser(verifiedPhone);
    const tokens = await sessions.create(user.id);
    return reply.send({ user: { id: user.id, phone: user.phone }, ...tokens });
  });

  app.post('/auth/refresh', async (request, reply) => {
    const body = parse(refreshBody, request.body, reply);
    if (!body) return;
    if (!limit(reply, [[`refresh:ip:${request.ip}`, policies.refreshByIp]])) return;
    try {
      return await sessions.refresh(body.refreshToken);
    } catch (error) {
      if (error instanceof InvalidRefreshTokenError) return reply.code(401).send({ error: 'INVALID_REFRESH_TOKEN' });
      throw error;
    }
  });

  async function authenticate(request: FastifyRequest, reply: FastifyReply) {
    const header = request.headers.authorization;
    const token = header?.startsWith('Bearer ') ? header.slice(7) : undefined;
    try {
      if (!token) throw new Error('missing token');
      request.auth = await sessions.verifyAccessToken(token);
    } catch {
      return reply.code(401).send({ error: 'UNAUTHORIZED' });
    }
  }

  app.post('/auth/logout', { preHandler: authenticate }, async (request, reply) => {
    await sessions.revoke(request.auth!.sessionId);
    return reply.code(204).send();
  });

  app.get('/me', { preHandler: authenticate }, async (request) => {
    const user = await store.findUser(request.auth!.userId);
    return { id: user?.id, phone: user?.phone };
  });

  return app;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth?: { userId: string; sessionId: string };
  }
}
