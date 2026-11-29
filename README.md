# 🔐 fastify-otp-auth

[![Tests](https://github.com/siradjbelmili/fastify-otp-auth/actions/workflows/test.yml/badge.svg)](https://github.com/siradjbelmili/fastify-otp-auth/actions/workflows/test.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![Fastify](https://img.shields.io/badge/Fastify%205-000000?logo=fastify&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

A **passwordless phone-number login** (SMS one-time code) for Fastify, built the way a real app needs it — not just "generate 6 digits and compare".

> Extracted and simplified from the authentication I built for my app [TempClean](https://github.com/siradjbelmili/cleanApp). The original runs on PostgreSQL/Prisma; this starter uses a pluggable store so you can run it with zero setup.

## What makes it secure

| Threat | Protection |
|---|---|
| Database leak exposes codes | Codes are **never stored** — only an HMAC-SHA256 of `challengeId:salt:code` with a server-side pepper |
| Brute-forcing the 6 digits | **5 attempts** per code, then it's dead — even the correct code fails |
| Old codes still working | Codes **expire after 5 minutes**, are **single-use**, and requesting a new one closes the old ones |
| SMS spam / cost attacks | **60 s resend cooldown** + rate limits **per phone and per IP** (`429` + `Retry-After`) |
| Timing attacks | Hashes compared with `crypto.timingSafeEqual` |
| User enumeration | Wrong, expired and unknown codes all return the same `401` |
| Stolen refresh token | **Rotating refresh tokens**: each works once. Reusing an old one revokes **all** of the user's sessions |
| "Logout" that doesn't log out | Access tokens are checked against the session, so logout works immediately |

## Flow

```
POST /auth/otp/request   { phone }                     → 201 { challengeId, expiresAt }
POST /auth/otp/verify    { phone, challengeId, code }  → 200 { user, accessToken, refreshToken }
POST /auth/refresh       { refreshToken }              → 200 { accessToken, refreshToken }   (old token is now dead)
POST /auth/logout        Authorization: Bearer …       → 204
GET  /me                 Authorization: Bearer …       → 200 { id, phone }
```

Access tokens are HS256 JWTs (15 min) signed with [`jose`](https://github.com/panva/jose). Refresh tokens are 256-bit random strings, stored only as SHA-256 hashes, valid 30 days.

## Quick start

```bash
git clone https://github.com/siradjbelmili/fastify-otp-auth.git
cd fastify-otp-auth
npm install
cp .env.example .env    # then put two long random secrets in it
export $(cat .env | xargs) && npm run dev
```

```bash
curl -X POST localhost:3000/auth/otp/request -H 'content-type: application/json' -d '{"phone":"0555123456"}'
# the code is printed in the server console (ConsoleOtpProvider)
```

## Project structure

```
src/
├── app.ts              # Fastify routes, validation (Zod), error handling
├── otp-service.ts      # create / hash / verify one-time codes
├── session-service.ts  # JWT access tokens + rotating refresh tokens
├── rate-limiter.ts     # fixed-window limiter, per phone & per IP
├── store.ts            # AuthStore interface + in-memory implementation
├── phone.ts            # Algerian mobile number normalisation (+213…)
└── server.ts           # entry point
test/
└── auth.test.ts        # 14 tests using fastify.inject and a fake clock
```

## Making it production-ready

- **Storage**: implement `AuthStore` with Prisma/PostgreSQL (TempClean also locks rows with `pg_advisory_xact_lock` to make OTP requests race-safe).
- **SMS**: implement `OtpDeliveryProvider` with your SMS gateway (Twilio, Vonage, a local provider…).
- **Rate limits**: back `InMemoryRateLimiter` with Redis when you run more than one instance.
- **Other countries**: replace `normalizePhoneNumber` in `phone.ts`.

## Tests

```bash
npm test
```

Covers phone formats, cooldown, attempt limits, expiry, single use, per-phone rate limits, protected routes, refresh rotation with reuse detection, logout and token expiry — all with an injected clock, so no test waits in real time.

## License

MIT © [Siradj Belmili](https://siradjbelmili.github.io)
