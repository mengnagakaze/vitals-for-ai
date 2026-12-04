// The phone app's API: sign-in, encrypted uploads, approving connections, and account control.

import { verifyAppleIdentityToken } from './apple';
import { b64uDecode, normalizePairingCode, randomToken, sha256Hex, timingSafeEqualText } from './crypto';
import { API_VERSION, isRealDate, isSection, isWriteKind, type Env } from './env';
import type { DayRecord, Device, Store } from './store';

const MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_DAYS_PER_UPLOAD = 400;
const MAX_DAY_CIPHERTEXT_CHARS = 32 * 1024;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });

const fail = (status: number, error: string, message: string) => json({ error, message }, status);

class BadRequest extends Error {}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw new BadRequest('Request body too large');
  try {
    const value = JSON.parse(text);
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  } catch {
    // fall through
  }
  throw new BadRequest('Body must be a JSON object');
}

const text = (value: unknown, max: number): string | null =>
  typeof value === 'string' && value.length > 0 && value.length <= max ? value : null;

const singleUser = (env: Env) => env.SINGLE_USER === 'true';

async function newSession(env: Env, store: Store, appleSub: string, deviceName: string) {
  if (singleUser(env)) {
    // A personal server belongs to whoever signed in first. Deleting that account frees it.
    const owner = await store.ownerSub();
    if (owner && owner !== appleSub) {
      return fail(403, 'server_locked', 'This server belongs to someone else and does not accept new accounts.');
    }
  }
  const user = await store.findOrCreateUser(appleSub);
  // Only the hash is stored: a database leak does not yield usable sessions.
  const token = `hs_${randomToken()}`;
  await store.createDevice(user.id, deviceName, await sha256Hex(token));
  return json({ user_id: user.id, session_token: token });
}

async function authenticate(request: Request, store: Store): Promise<Device | null> {
  const header = request.headers.get('Authorization') ?? '';
  if (!header.startsWith('Bearer hs_')) return null;
  return store.deviceByTokenHash(await sha256Hex(header.slice('Bearer '.length)));
}

function parseDays(body: Record<string, unknown>): DayRecord[] {
  const keyId = text(body.key_id, 64);
  if (!keyId || !Array.isArray(body.days)) throw new BadRequest('key_id and days are required');
  if (body.days.length === 0 || body.days.length > MAX_DAYS_PER_UPLOAD) {
    throw new BadRequest(`Send between 1 and ${MAX_DAYS_PER_UPLOAD} days per request`);
  }
  return body.days.map((entry) => {
    const day = entry as Record<string, unknown>;
    const date = text(day?.date, 10);
    const nonce = text(day?.nonce, 32);
    const ciphertext = text(day?.ciphertext, MAX_DAY_CIPHERTEXT_CHARS);
    if (!isRealDate(date)) {
      throw new BadRequest('Each day needs a date as YYYY-MM-DD');
    }
    if (!nonce || b64uDecode(nonce)?.length !== 12) throw new BadRequest(`${date}: nonce must be 12 bytes`);
    // 16 bytes is the GCM tag alone, so anything shorter cannot hold data.
    if (!ciphertext || (b64uDecode(ciphertext)?.length ?? 0) <= 16) throw new BadRequest(`${date}: bad ciphertext`);
    return { date, keyId, nonce, ciphertext };
  });
}

async function revokeAllGrants(env: Env, userId: string): Promise<void> {
  let cursor: string | undefined;
  do {
    const page = await env.OAUTH_PROVIDER.listUserGrants(userId, { cursor });
    for (const grant of page.items) await env.OAUTH_PROVIDER.revokeGrant(grant.id, userId);
    cursor = page.cursor;
  } while (cursor);
}

async function route(request: Request, env: Env, store: Store, path: string): Promise<Response> {
  const method = request.method;

  // --- what this server is: asked by the app before it trusts a custom address -----------
  if (path === '/v1/meta' && method === 'GET') {
    return json({
      service: 'vitals-for-ai',
      api_version: API_VERSION,
      single_user: singleUser(env),
      claimed: singleUser(env) ? (await store.ownerSub()) !== null : undefined,
    });
  }

  // --- sign-in -------------------------------------------------------------------------
  if (path === '/v1/auth/apple' && method === 'POST') {
    if (!env.APPLE_BUNDLE_ID) return fail(503, 'not_configured', 'Sign in with Apple is not configured');
    const body = await readJson(request);
    const token = text(body.identity_token, 8192);
    if (!token) throw new BadRequest('identity_token is required');
    const sub = await verifyAppleIdentityToken(token, env.APPLE_BUNDLE_ID);
    if (!sub) return fail(401, 'invalid_token', 'Apple identity token was not accepted');
    return newSession(env, store, `apple:${sub}`, text(body.device_name, 80) ?? 'iPhone');
  }

  if (path === '/v1/auth/dev' && method === 'POST') {
    // Exists only while the secret is set; with it unset the route looks like any unknown path.
    if (!env.DEV_AUTH_SECRET) return fail(404, 'not_found', 'Not found');
    const body = await readJson(request);
    const secret = text(body.secret, 256);
    const name = text(body.name, 40);
    if (!secret || !(await timingSafeEqualText(secret, env.DEV_AUTH_SECRET))) {
      return fail(401, 'invalid_secret', 'Wrong dev secret');
    }
    if (!name || !/^[a-z0-9-]+$/.test(name)) throw new BadRequest('name must be lowercase letters, digits or -');
    return newSession(env, store, `dev:${name}`, 'phone-sim');
  }

  // --- everything below needs a signed-in device ---------------------------------------
  const device = await authenticate(request, store);
  if (!device) return fail(401, 'unauthorized', 'Sign in first');
  const userId = device.userId;

  if (path === '/v1/me' && method === 'GET') {
    const stats = await store.dayStats(userId);
    return json({
      user_id: userId,
      days: stats.count,
      first_date: stats.first,
      last_date: stats.last,
      key_ids: stats.keyIds,
    });
  }

  if (path === '/v1/days' && method === 'PUT') {
    const days = parseDays(await readJson(request));
    await store.putDays(userId, days);
    return json({ stored: days.length });
  }

  if (path === '/v1/days' && method === 'DELETE') {
    await store.deleteDays(userId);
    return json({ deleted: true });
  }

  // --- approving a connection ----------------------------------------------------------
  const pairingMatch = path.match(/^\/v1\/pairings\/([^/]+)(\/approve|\/deny)?$/);
  if (pairingMatch) {
    // Codes are short, so guessing has to be slow: a few lookups per account per minute.
    if (env.PAIR_LIMITER && !(await env.PAIR_LIMITER.limit({ key: userId })).success) {
      return fail(429, 'rate_limited', 'Too many attempts. Wait a minute and try again.');
    }
    const pairing = await store.pairingByCode(normalizePairingCode(decodeURIComponent(pairingMatch[1])));
    if (!pairing || pairing.status !== 'pending') {
      return fail(404, 'unknown_code', 'That code is not valid. Check it or start again from the AI app.');
    }
    const action = pairingMatch[2];

    if (!action && method === 'GET') {
      return json({
        client_name: pairing.clientName,
        client_domain: pairing.clientDomain,
        redirect_host: pairing.redirectHost,
        browser_key: pairing.browserKey,
        expires_at: pairing.expiresAt,
      });
    }

    if (action === '/deny' && method === 'POST') {
      await store.resolvePairing(pairing.id, { status: 'denied', userId });
      return json({ denied: true });
    }

    if (action === '/approve' && method === 'POST') {
      if (!pairing.browserKey) return fail(409, 'not_ready', 'The authorization page is not ready yet. Try again.');
      const body = await readJson(request);
      const wrapped = body.wrapped_key as Record<string, unknown> | undefined;
      const epk = text(wrapped?.epk, 128);
      const nonce = text(wrapped?.nonce, 32);
      const ciphertext = text(wrapped?.ciphertext, 128);
      const keyId = text(body.key_id, 64);
      const sections = Array.isArray(body.sections) ? [...new Set(body.sections)] : [];
      if (!epk || !nonce || !ciphertext || !keyId) throw new BadRequest('wrapped_key and key_id are required');
      if (sections.length === 0 || !sections.every(isSection)) throw new BadRequest('Choose at least one valid section');
      const write = Array.isArray(body.write) ? [...new Set(body.write)] : [];
      if (!write.every(isWriteKind)) throw new BadRequest('Unknown write permission');

      const resolved = await store.resolvePairing(pairing.id, {
        status: 'approved',
        userId,
        wrappedKey: { epk, nonce, ciphertext },
        keyId,
        sections,
        write,
      });
      if (!resolved) return fail(409, 'already_used', 'That code was already used.');
      return json({ approved: true });
    }
  }

  // --- connections ---------------------------------------------------------------------
  if (path === '/v1/connections' && method === 'GET') {
    const page = await env.OAUTH_PROVIDER.listUserGrants(userId, { limit: 100 });
    const lastUsed = await store.connectionLastUsed(userId);
    return json({
      connections: page.items.map((grant) => ({
        id: grant.id,
        client_name: grant.metadata?.client_name ?? 'Unknown app',
        client_domain: grant.metadata?.client_domain ?? null,
        sections: grant.metadata?.sections ?? [],
        write: grant.metadata?.write ?? [],
        key_id: grant.metadata?.key_id ?? null,
        created_at: grant.createdAt,
        last_used_at: lastUsed.get(grant.id) ?? null,
      })),
    });
  }

  const connectionMatch = path.match(/^\/v1\/connections\/([^/]+)$/);
  if (connectionMatch && method === 'DELETE') {
    await env.OAUTH_PROVIDER.revokeGrant(decodeURIComponent(connectionMatch[1]), userId);
    await store.forgetConnection(userId, decodeURIComponent(connectionMatch[1]));
    return json({ revoked: true });
  }

  // --- daily intake goals: the app and AI apps both edit this one encrypted document -----
  if (path === '/v1/goals' && method === 'GET') {
    const goals = await store.goals(userId);
    return json({
      goals: goals && { key_id: goals.keyId, nonce: goals.nonce, ciphertext: goals.ciphertext, updated_at: goals.updatedAt },
    });
  }

  if (path === '/v1/goals' && method === 'PUT') {
    const body = await readJson(request);
    const keyId = text(body.key_id, 64);
    const nonce = text(body.nonce, 32);
    const ciphertext = text(body.ciphertext, 2048);
    if (!keyId || !nonce || b64uDecode(nonce)?.length !== 12 || !ciphertext || (b64uDecode(ciphertext)?.length ?? 0) <= 16) {
      throw new BadRequest('key_id, a 12-byte nonce and ciphertext are required');
    }
    await store.putGoals(userId, { keyId, nonce, ciphertext });
    return json({ stored: true });
  }

  // --- writes queued by AI apps, for this phone to apply ---------------------------------
  if (path === '/v1/commands' && method === 'GET') {
    const commands = await store.pendingCommands(userId, 100);
    return json({
      commands: commands.map((command) => ({
        id: command.id,
        key_id: command.keyId,
        nonce: command.nonce,
        ciphertext: command.ciphertext,
        created_at: command.createdAt,
      })),
    });
  }

  if (path === '/v1/commands/ack' && method === 'POST') {
    // The phone reports what it has dealt with, applied or not; either way the server's copy goes.
    const body = await readJson(request);
    const ids = Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string').slice(0, 200) : [];
    await store.deleteCommands(userId, ids);
    return json({ removed: ids.length });
  }

  // --- account -------------------------------------------------------------------------
  if (path === '/v1/account' && method === 'DELETE') {
    // Connections first: if this stops halfway, nothing can still read the data.
    await revokeAllGrants(env, userId);
    await store.deleteUser(userId);
    return json({ deleted: true });
  }

  return fail(404, 'not_found', 'Not found');
}

export async function handleApi(request: Request, env: Env, store: Store): Promise<Response> {
  try {
    return await route(request, env, store, new URL(request.url).pathname);
  } catch (error) {
    if (error instanceof BadRequest) return fail(400, 'bad_request', error.message);
    throw error;
  }
}
