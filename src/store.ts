/**
 * Storage interface. The in-memory version keeps the starter dependency-free;
 * implement the same interface with Prisma, Drizzle or Redis for production.
 */
export interface OtpChallenge {
  id: string;
  phone: string;
  codeHash: string;
  salt: string;
  expiresAt: Date;
  attempts: number;
  maxAttempts: number;
  lastSentAt: Date;
  consumedAt: Date | null;
}

export interface Session {
  id: string;
  userId: string;
  refreshHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
}

export interface User {
  id: string;
  phone: string;
  createdAt: Date;
}

export interface AuthStore {
  findRecentChallenge(phone: string, since: Date): Promise<OtpChallenge | undefined>;
  consumeOpenChallenges(phone: string, at: Date): Promise<void>;
  saveChallenge(challenge: OtpChallenge): Promise<void>;
  findChallenge(id: string): Promise<OtpChallenge | undefined>;
  updateChallenge(id: string, patch: Partial<OtpChallenge>): Promise<void>;

  findOrCreateUser(phone: string): Promise<User>;
  findUser(id: string): Promise<User | undefined>;

  saveSession(session: Session): Promise<void>;
  findSessionByRefreshHash(hash: string): Promise<Session | undefined>;
  findSession(id: string): Promise<Session | undefined>;
  updateSession(id: string, patch: Partial<Session>): Promise<void>;
  revokeUserSessions(userId: string, at: Date): Promise<void>;
}

export class InMemoryAuthStore implements AuthStore {
  private challenges = new Map<string, OtpChallenge>();
  private sessions = new Map<string, Session>();
  private users = new Map<string, User>();

  async findRecentChallenge(phone: string, since: Date) {
    return [...this.challenges.values()]
      .filter((c) => c.phone === phone && c.lastSentAt > since)
      .sort((a, b) => b.lastSentAt.getTime() - a.lastSentAt.getTime())[0];
  }

  async consumeOpenChallenges(phone: string, at: Date) {
    for (const c of this.challenges.values()) {
      if (c.phone === phone && c.consumedAt === null) c.consumedAt = at;
    }
  }

  async saveChallenge(challenge: OtpChallenge) {
    this.challenges.set(challenge.id, { ...challenge });
  }

  async findChallenge(id: string) {
    const c = this.challenges.get(id);
    return c && { ...c };
  }

  async updateChallenge(id: string, patch: Partial<OtpChallenge>) {
    const c = this.challenges.get(id);
    if (c) Object.assign(c, patch);
  }

  async findOrCreateUser(phone: string) {
    for (const u of this.users.values()) if (u.phone === phone) return u;
    const user: User = { id: crypto.randomUUID(), phone, createdAt: new Date() };
    this.users.set(user.id, user);
    return user;
  }

  async findUser(id: string) {
    return this.users.get(id);
  }

  async saveSession(session: Session) {
    this.sessions.set(session.id, { ...session });
  }

  async findSessionByRefreshHash(hash: string) {
    for (const s of this.sessions.values()) if (s.refreshHash === hash) return { ...s };
    return undefined;
  }

  async findSession(id: string) {
    const s = this.sessions.get(id);
    return s && { ...s };
  }

  async updateSession(id: string, patch: Partial<Session>) {
    const s = this.sessions.get(id);
    if (s) Object.assign(s, patch);
  }

  async revokeUserSessions(userId: string, at: Date) {
    for (const s of this.sessions.values()) {
      if (s.userId === userId && s.revokedAt === null) s.revokedAt = at;
    }
  }
}
