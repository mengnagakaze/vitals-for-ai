// All persistence goes through `Store`, so moving off Cloudflare D1 means writing one more
// implementation of this interface, not touching the handlers.

export interface User {
  id: string;
  appleSub: string;
  createdAt: number;
}

export interface Device {
  id: string;
  userId: string;
  name: string;
}

/** One encrypted day. The server cannot read `ciphertext` without a connection's key. */
export interface DayRecord {
  date: string;
  keyId: string;
  nonce: string;
  ciphertext: string;
}

export interface WrappedKey {
  epk: string;
  nonce: string;
  ciphertext: string;
}

export interface Pairing {
  id: string;
  code: string;
  handleHash: string;
  clientName: string;
  clientDomain: string | null;
  redirectHost: string;
  browserKey: string | null;
  status: 'pending' | 'approved' | 'denied';
  userId: string | null;
  wrappedKey: WrappedKey | null;
  keyId: string | null;
  sections: string[] | null;
  write: string[] | null;
  expiresAt: number;
}

/** The user's daily intake goals, encrypted like a day record. */
export interface StoredGoals {
  keyId: string;
  nonce: string;
  ciphertext: string;
  updatedAt: number;
}

/** A queued write for the phone to apply. Encrypted like a day record. */
export interface PendingCommand {
  id: string;
  keyId: string;
  nonce: string;
  ciphertext: string;
  createdAt: number;
}

export interface Store {
  findOrCreateUser(appleSub: string): Promise<User>;
  /** Who signed in first, or null on a server nobody has used yet. */
  ownerSub(): Promise<string | null>;
  createDevice(userId: string, name: string, tokenHash: string): Promise<Device>;
  deviceByTokenHash(tokenHash: string): Promise<Device | null>;

  putDays(userId: string, days: DayRecord[]): Promise<void>;
  daysInRange(userId: string, start: string, end: string): Promise<DayRecord[]>;
  latestDays(userId: string, limit: number): Promise<DayRecord[]>;
  dayStats(userId: string): Promise<{ count: number; first: string | null; last: string | null; keyIds: string[] }>;
  deleteDays(userId: string): Promise<void>;

  createPairing(pairing: Pairing): Promise<void>;
  pairingById(id: string): Promise<Pairing | null>;
  pairingByCode(code: string): Promise<Pairing | null>;
  setPairingBrowserKey(id: string, browserKey: string): Promise<boolean>;
  resolvePairing(
    id: string,
    result:
      | { status: 'approved'; userId: string; wrappedKey: WrappedKey; keyId: string; sections: string[]; write: string[] }
      | { status: 'denied'; userId: string },
  ): Promise<boolean>;
  deletePairing(id: string): Promise<void>;

  addCommand(userId: string, command: PendingCommand): Promise<void>;
  pendingCommands(userId: string, limit: number): Promise<PendingCommand[]>;
  countCommands(userId: string): Promise<number>;
  deleteCommands(userId: string, ids: string[]): Promise<void>;

  goals(userId: string): Promise<StoredGoals | null>;
  putGoals(userId: string, goals: Omit<StoredGoals, 'updatedAt'>): Promise<void>;

  /** Records that a connection just used a tool. Only the time is kept, not what it asked. */
  touchConnection(userId: string, grantId: string, at: number): Promise<void>;
  connectionLastUsed(userId: string): Promise<Map<string, number>>;
  forgetConnection(userId: string, grantId: string): Promise<void>;

  deleteUser(userId: string): Promise<void>;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id TEXT PRIMARY KEY, apple_sub TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS devices (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
     token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS devices_user ON devices (user_id)`,
  `CREATE TABLE IF NOT EXISTS days (
     user_id TEXT NOT NULL, date TEXT NOT NULL, key_id TEXT NOT NULL,
     nonce TEXT NOT NULL, ciphertext TEXT NOT NULL, updated_at INTEGER NOT NULL,
     PRIMARY KEY (user_id, date))`,
  `CREATE TABLE IF NOT EXISTS pairings (
     id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, handle_hash TEXT NOT NULL,
     client_name TEXT NOT NULL, client_domain TEXT, redirect_host TEXT NOT NULL,
     browser_key TEXT, status TEXT NOT NULL, user_id TEXT, wrapped_key TEXT, key_id TEXT,
     sections TEXT, expires_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS commands (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, key_id TEXT NOT NULL,
     nonce TEXT NOT NULL, ciphertext TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS commands_user ON commands (user_id, created_at)`,
  `CREATE TABLE IF NOT EXISTS goals (
     user_id TEXT PRIMARY KEY, key_id TEXT NOT NULL, nonce TEXT NOT NULL,
     ciphertext TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS connection_use (
     user_id TEXT NOT NULL, grant_id TEXT NOT NULL, last_used_at INTEGER NOT NULL,
     PRIMARY KEY (user_id, grant_id))`,
];

// Columns added after a table first shipped. SQLite has no ADD COLUMN IF NOT EXISTS, so each
// runs on its own and "duplicate column" is the expected outcome on an up-to-date database.
const MIGRATIONS = ['ALTER TABLE pairings ADD COLUMN write_perms TEXT'];

const now = () => Math.floor(Date.now() / 1000);
const newId = (prefix: string) => `${prefix}_${crypto.randomUUID().replace(/-/g, '')}`;

type Row = Record<string, unknown>;

const toPairing = (row: Row): Pairing => ({
  id: row.id as string,
  code: row.code as string,
  handleHash: row.handle_hash as string,
  clientName: row.client_name as string,
  clientDomain: (row.client_domain as string | null) ?? null,
  redirectHost: row.redirect_host as string,
  browserKey: (row.browser_key as string | null) ?? null,
  status: row.status as Pairing['status'],
  userId: (row.user_id as string | null) ?? null,
  wrappedKey: row.wrapped_key ? (JSON.parse(row.wrapped_key as string) as WrappedKey) : null,
  keyId: (row.key_id as string | null) ?? null,
  sections: row.sections ? (JSON.parse(row.sections as string) as string[]) : null,
  write: row.write_perms ? (JSON.parse(row.write_perms as string) as string[]) : null,
  expiresAt: row.expires_at as number,
});

const toDay = (row: Row): DayRecord => ({
  date: row.date as string,
  keyId: row.key_id as string,
  nonce: row.nonce as string,
  ciphertext: row.ciphertext as string,
});

// The schema is created on first use, once per isolate, so a fresh database needs no setup step.
const schemaReady = new WeakMap<D1Database, Promise<unknown>>();

export class D1Store implements Store {
  constructor(private readonly db: D1Database) {}

  private async ready(): Promise<D1Database> {
    let pending = schemaReady.get(this.db);
    if (!pending) {
      pending = this.db.batch(SCHEMA.map((sql) => this.db.prepare(sql))).then(async () => {
        for (const sql of MIGRATIONS) {
          try {
            await this.db.prepare(sql).run();
          } catch (error) {
            if (!/duplicate column/i.test(String(error))) throw error;
          }
        }
      });
      schemaReady.set(this.db, pending);
      pending.catch(() => schemaReady.delete(this.db));
    }
    await pending;
    return this.db;
  }

  async findOrCreateUser(appleSub: string): Promise<User> {
    const db = await this.ready();
    await db
      .prepare('INSERT INTO users (id, apple_sub, created_at) VALUES (?, ?, ?) ON CONFLICT (apple_sub) DO NOTHING')
      .bind(newId('u'), appleSub, now())
      .run();
    const row = await db.prepare('SELECT * FROM users WHERE apple_sub = ?').bind(appleSub).first<Row>();
    if (!row) throw new Error('User row missing after insert');
    return { id: row.id as string, appleSub: row.apple_sub as string, createdAt: row.created_at as number };
  }

  async ownerSub(): Promise<string | null> {
    const db = await this.ready();
    const row = await db.prepare('SELECT apple_sub FROM users ORDER BY created_at, id LIMIT 1').first<Row>();
    return (row?.apple_sub as string | undefined) ?? null;
  }

  async createDevice(userId: string, name: string, tokenHash: string): Promise<Device> {
    const db = await this.ready();
    const id = newId('d');
    await db
      .prepare('INSERT INTO devices (id, user_id, name, token_hash, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(id, userId, name, tokenHash, now())
      .run();
    return { id, userId, name };
  }

  async deviceByTokenHash(tokenHash: string): Promise<Device | null> {
    const db = await this.ready();
    const row = await db.prepare('SELECT * FROM devices WHERE token_hash = ?').bind(tokenHash).first<Row>();
    return row ? { id: row.id as string, userId: row.user_id as string, name: row.name as string } : null;
  }

  async putDays(userId: string, days: DayRecord[]): Promise<void> {
    const db = await this.ready();
    const statement = db.prepare(
      `INSERT INTO days (user_id, date, key_id, nonce, ciphertext, updated_at) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (user_id, date) DO UPDATE SET
         key_id = excluded.key_id, nonce = excluded.nonce,
         ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
    );
    const stamp = now();
    for (let i = 0; i < days.length; i += 50) {
      await db.batch(
        days.slice(i, i + 50).map((d) => statement.bind(userId, d.date, d.keyId, d.nonce, d.ciphertext, stamp)),
      );
    }
  }

  async daysInRange(userId: string, start: string, end: string): Promise<DayRecord[]> {
    const db = await this.ready();
    const { results } = await db
      .prepare('SELECT * FROM days WHERE user_id = ? AND date >= ? AND date <= ? ORDER BY date')
      .bind(userId, start, end)
      .all<Row>();
    return results.map(toDay);
  }

  async latestDays(userId: string, limit: number): Promise<DayRecord[]> {
    const db = await this.ready();
    const { results } = await db
      .prepare('SELECT * FROM days WHERE user_id = ? ORDER BY date DESC LIMIT ?')
      .bind(userId, limit)
      .all<Row>();
    return results.map(toDay).reverse();
  }

  async dayStats(userId: string) {
    const db = await this.ready();
    const totals = await db
      .prepare('SELECT COUNT(*) AS count, MIN(date) AS first, MAX(date) AS last FROM days WHERE user_id = ?')
      .bind(userId)
      .first<Row>();
    const { results } = await db
      .prepare('SELECT DISTINCT key_id FROM days WHERE user_id = ?')
      .bind(userId)
      .all<Row>();
    return {
      count: (totals?.count as number) ?? 0,
      first: (totals?.first as string | null) ?? null,
      last: (totals?.last as string | null) ?? null,
      keyIds: results.map((row) => row.key_id as string),
    };
  }

  async deleteDays(userId: string): Promise<void> {
    const db = await this.ready();
    await db.prepare('DELETE FROM days WHERE user_id = ?').bind(userId).run();
  }

  async createPairing(p: Pairing): Promise<void> {
    const db = await this.ready();
    await db.batch([
      db.prepare('DELETE FROM pairings WHERE expires_at < ?').bind(now()),
      db
        .prepare(
          `INSERT INTO pairings (id, code, handle_hash, client_name, client_domain, redirect_host, status, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`,
        )
        .bind(p.id, p.code, p.handleHash, p.clientName, p.clientDomain, p.redirectHost, p.expiresAt),
    ]);
  }

  async pairingById(id: string): Promise<Pairing | null> {
    const db = await this.ready();
    const row = await db.prepare('SELECT * FROM pairings WHERE id = ? AND expires_at >= ?').bind(id, now()).first<Row>();
    return row ? toPairing(row) : null;
  }

  async pairingByCode(code: string): Promise<Pairing | null> {
    const db = await this.ready();
    const row = await db
      .prepare('SELECT * FROM pairings WHERE code = ? AND expires_at >= ?')
      .bind(code, now())
      .first<Row>();
    return row ? toPairing(row) : null;
  }

  /** The browser's key can be set once; a second attempt is refused. */
  async setPairingBrowserKey(id: string, browserKey: string): Promise<boolean> {
    const db = await this.ready();
    const result = await db
      .prepare('UPDATE pairings SET browser_key = ? WHERE id = ? AND browser_key IS NULL AND expires_at >= ?')
      .bind(browserKey, id, now())
      .run();
    return result.meta.changes === 1;
  }

  /** Only a pending pairing can be resolved, so a code works for one decision. */
  async resolvePairing(id: string, result: Parameters<Store['resolvePairing']>[1]): Promise<boolean> {
    const db = await this.ready();
    const approved = result.status === 'approved';
    const update = await db
      .prepare(
        `UPDATE pairings SET status = ?, user_id = ?, wrapped_key = ?, key_id = ?, sections = ?, write_perms = ?
         WHERE id = ? AND status = 'pending' AND expires_at >= ?`,
      )
      .bind(
        result.status,
        result.userId,
        approved ? JSON.stringify(result.wrappedKey) : null,
        approved ? result.keyId : null,
        approved ? JSON.stringify(result.sections) : null,
        approved ? JSON.stringify(result.write) : null,
        id,
        now(),
      )
      .run();
    return update.meta.changes === 1;
  }

  async deletePairing(id: string): Promise<void> {
    const db = await this.ready();
    await db.prepare('DELETE FROM pairings WHERE id = ?').bind(id).run();
  }

  async addCommand(userId: string, command: PendingCommand): Promise<void> {
    const db = await this.ready();
    await db
      .prepare('INSERT INTO commands (id, user_id, key_id, nonce, ciphertext, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(command.id, userId, command.keyId, command.nonce, command.ciphertext, command.createdAt)
      .run();
  }

  async pendingCommands(userId: string, limit: number): Promise<PendingCommand[]> {
    const db = await this.ready();
    const { results } = await db
      // rowid is insertion order; created_at is only second-precise, so two quick entries would tie.
      .prepare('SELECT * FROM commands WHERE user_id = ? ORDER BY rowid LIMIT ?')
      .bind(userId, limit)
      .all<Row>();
    return results.map((row) => ({
      id: row.id as string,
      keyId: row.key_id as string,
      nonce: row.nonce as string,
      ciphertext: row.ciphertext as string,
      createdAt: row.created_at as number,
    }));
  }

  async countCommands(userId: string): Promise<number> {
    const db = await this.ready();
    const row = await db.prepare('SELECT COUNT(*) AS count FROM commands WHERE user_id = ?').bind(userId).first<Row>();
    return (row?.count as number) ?? 0;
  }

  async deleteCommands(userId: string, ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    const db = await this.ready();
    const statement = db.prepare('DELETE FROM commands WHERE user_id = ? AND id = ?');
    await db.batch(ids.map((id) => statement.bind(userId, id)));
  }

  async goals(userId: string): Promise<StoredGoals | null> {
    const db = await this.ready();
    const row = await db.prepare('SELECT * FROM goals WHERE user_id = ?').bind(userId).first<Row>();
    if (!row) return null;
    return {
      keyId: row.key_id as string,
      nonce: row.nonce as string,
      ciphertext: row.ciphertext as string,
      updatedAt: row.updated_at as number,
    };
  }

  async putGoals(userId: string, goals: Omit<StoredGoals, 'updatedAt'>): Promise<void> {
    const db = await this.ready();
    await db
      .prepare(
        `INSERT INTO goals (user_id, key_id, nonce, ciphertext, updated_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (user_id) DO UPDATE SET key_id = excluded.key_id, nonce = excluded.nonce,
           ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
      )
      .bind(userId, goals.keyId, goals.nonce, goals.ciphertext, now())
      .run();
  }

  async touchConnection(userId: string, grantId: string, at: number): Promise<void> {
    const db = await this.ready();
    await db
      .prepare(
        `INSERT INTO connection_use (user_id, grant_id, last_used_at) VALUES (?, ?, ?)
         ON CONFLICT (user_id, grant_id) DO UPDATE SET last_used_at = excluded.last_used_at`,
      )
      .bind(userId, grantId, at)
      .run();
  }

  async connectionLastUsed(userId: string): Promise<Map<string, number>> {
    const db = await this.ready();
    const { results } = await db.prepare('SELECT grant_id, last_used_at FROM connection_use WHERE user_id = ?').bind(userId).all<Row>();
    return new Map(results.map((row) => [row.grant_id as string, row.last_used_at as number]));
  }

  async forgetConnection(userId: string, grantId: string): Promise<void> {
    const db = await this.ready();
    await db.prepare('DELETE FROM connection_use WHERE user_id = ? AND grant_id = ?').bind(userId, grantId).run();
  }

  async deleteUser(userId: string): Promise<void> {
    const db = await this.ready();
    await db.batch([
      db.prepare('DELETE FROM connection_use WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM goals WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM commands WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM days WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM devices WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM pairings WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM users WHERE id = ?').bind(userId),
    ]);
  }
}
