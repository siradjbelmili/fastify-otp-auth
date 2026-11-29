import { describe, expect, it, beforeEach } from 'vitest';
import { buildApp } from '../src/app.js';
import { normalizePhoneNumber, InvalidPhoneNumberError } from '../src/phone.js';

const secrets = {
  otpPepper: 'test-only-pepper-that-is-at-least-32-chars',
  accessTokenSecret: 'test-only-access-secret-at-least-32-chars',
};

function setup() {
  let clock = new Date('2026-01-01T10:00:00Z');
  const sent: string[] = [];
  const app = buildApp({
    ...secrets,
    now: () => clock,
    generateCode: () => '123456',
    delivery: { send: async (_phone, code) => void sent.push(code) },
  });
  return { app, sent, advance: (s: number) => (clock = new Date(clock.getTime() + s * 1000)) };
}

async function requestOtp(app: ReturnType<typeof buildApp>, phone = '0555 12 34 56') {
  return app.inject({ method: 'POST', url: '/auth/otp/request', payload: { phone } });
}

async function login(app: ReturnType<typeof buildApp>) {
  const { challengeId } = (await requestOtp(app)).json();
  const res = await app.inject({
    method: 'POST',
    url: '/auth/otp/verify',
    payload: { phone: '+213555123456', challengeId, code: '123456' },
  });
  return res.json();
}

describe('phone normalisation', () => {
  it('accepts common Algerian formats', () => {
    for (const p of ['0555123456', '+213 555 12 34 56', '00213-555-123-456', '555123456']) {
      expect(normalizePhoneNumber(p)).toBe('+213555123456');
    }
  });
  it('rejects landlines and garbage', () => {
    expect(() => normalizePhoneNumber('021123456')).toThrow(InvalidPhoneNumberError);
    expect(() => normalizePhoneNumber('hello')).toThrow(InvalidPhoneNumberError);
  });
});

describe('OTP login', () => {
  let ctx: ReturnType<typeof setup>;
  beforeEach(() => (ctx = setup()));

  it('sends a code by SMS provider', async () => {
    const res = await requestOtp(ctx.app);
    expect(res.statusCode).toBe(201);
    expect(res.json().challengeId).toBeTypeOf('string');
    expect(ctx.sent).toEqual(['123456']);
  });

  it('logs the user in with the right code', async () => {
    const body = await login(ctx.app);
    expect(body.accessToken).toBeTypeOf('string');
    expect(body.refreshToken).toBeTypeOf('string');
    expect(body.user.phone).toBe('+213555123456');
  });

  it('rejects invalid phone numbers', async () => {
    const res = await requestOtp(ctx.app, '12');
    expect(res.statusCode).toBe(400);
  });

  it('enforces the resend cooldown', async () => {
    await requestOtp(ctx.app);
    const again = await requestOtp(ctx.app);
    expect(again.statusCode).toBe(429);
    expect(again.json().error).toBe('RESEND_COOLDOWN');
    ctx.advance(61);
    expect((await requestOtp(ctx.app)).statusCode).toBe(201);
  });

  it('rejects a wrong code and locks after 5 attempts', async () => {
    const { challengeId } = (await requestOtp(ctx.app)).json();
    const verify = (code: string) =>
      ctx.app.inject({ method: 'POST', url: '/auth/otp/verify', payload: { phone: '0555123456', challengeId, code } });

    for (let i = 0; i < 5; i++) expect((await verify('000000')).statusCode).toBe(401);
    // Even the right code fails once the attempts are used up.
    expect((await verify('123456')).statusCode).toBe(401);
  });

  it('rejects expired codes', async () => {
    const { challengeId } = (await requestOtp(ctx.app)).json();
    ctx.advance(301);
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/auth/otp/verify',
      payload: { phone: '0555123456', challengeId, code: '123456' },
    });
    expect(res.statusCode).toBe(401);
  });

  it('a code can only be used once', async () => {
    const { challengeId } = (await requestOtp(ctx.app)).json();
    const payload = { phone: '0555123456', challengeId, code: '123456' };
    expect((await ctx.app.inject({ method: 'POST', url: '/auth/otp/verify', payload })).statusCode).toBe(200);
    expect((await ctx.app.inject({ method: 'POST', url: '/auth/otp/verify', payload })).statusCode).toBe(401);
  });

  it('rate-limits OTP requests per phone', async () => {
    for (let i = 0; i < 3; i++) {
      await requestOtp(ctx.app);
      ctx.advance(61);
    }
    const res = await requestOtp(ctx.app);
    expect(res.statusCode).toBe(429);
    expect(res.json().error).toBe('TOO_MANY_REQUESTS');
    expect(res.headers['retry-after']).toBeDefined();
  });
});

describe('sessions', () => {
  it('protects /me with the access token', async () => {
    const { app } = setup();
    expect((await app.inject({ method: 'GET', url: '/me' })).statusCode).toBe(401);

    const { accessToken } = await login(app);
    const me = await app.inject({ method: 'GET', url: '/me', headers: { authorization: `Bearer ${accessToken}` } });
    expect(me.statusCode).toBe(200);
    expect(me.json().phone).toBe('+213555123456');
  });

  it('rotates refresh tokens and detects reuse', async () => {
    const { app } = setup();
    const first = await login(app);
    const refresh = (refreshToken: string) => app.inject({ method: 'POST', url: '/auth/refresh', payload: { refreshToken } });

    const rotated = await refresh(first.refreshToken);
    expect(rotated.statusCode).toBe(200);
    const second = rotated.json();
    expect(second.refreshToken).not.toBe(first.refreshToken);

    // Replaying the old token = theft signal: it fails and the new session is revoked too.
    expect((await refresh(first.refreshToken)).statusCode).toBe(401);
    expect((await refresh(second.refreshToken)).statusCode).toBe(401);
  });

  it('logout revokes the session immediately', async () => {
    const { app } = setup();
    const { accessToken } = await login(app);
    const auth = { authorization: `Bearer ${accessToken}` };
    expect((await app.inject({ method: 'POST', url: '/auth/logout', headers: auth })).statusCode).toBe(204);
    expect((await app.inject({ method: 'GET', url: '/me', headers: auth })).statusCode).toBe(401);
  });

  it('expires access tokens after 15 minutes', async () => {
    const ctx = setup();
    const { accessToken } = await login(ctx.app);
    ctx.advance(901);
    const me = await ctx.app.inject({ method: 'GET', url: '/me', headers: { authorization: `Bearer ${accessToken}` } });
    expect(me.statusCode).toBe(401);
  });
});
