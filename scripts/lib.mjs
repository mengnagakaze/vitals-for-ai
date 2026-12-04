// What the iOS app will do, in Node: generate a data key, encrypt day records, upload them,
// and approve connections. The formats mirror src/crypto.ts and the page script in
// src/authorize.ts; the Swift app has to match the same three.

const enc = (text) => new TextEncoder().encode(text);
const { subtle } = globalThis.crypto;

export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const unb64u = (text) => new Uint8Array(Buffer.from(text, 'base64url'));

export const newDataKey = () => crypto.getRandomValues(new Uint8Array(32));

export async function dataKeyId(dataKey) {
  const input = new Uint8Array([...enc('health-mcp key id v1'), ...dataKey]);
  return b64u(await subtle.digest('SHA-256', input)).slice(0, 16);
}

export async function encryptDay(dataKey, userId, date, doc) {
  const key = await subtle.importKey('raw', dataKey, 'AES-GCM', false, ['encrypt']);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: enc(`health-mcp day v1|${userId}|${date}`) },
    key,
    enc(JSON.stringify(doc)),
  );
  return { date, nonce: b64u(nonce), ciphertext: b64u(ciphertext) };
}

async function pairingKey(privateKey, publicKeyBytes, code, usage) {
  const peer = await subtle.importKey('raw', publicKeyBytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
  const hkdf = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc(`health-mcp pairing v1|${code}`) },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/** Phone side: open a write an AI app queued for this account. */
export async function decryptCommand(dataKey, userId, command) {
  const key = await subtle.importKey('raw', dataKey, 'AES-GCM', false, ['decrypt']);
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: unb64u(command.nonce), additionalData: enc(`health-mcp cmd v1|${userId}|${command.id}`) },
    key,
    unb64u(command.ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

/** Phone side: encrypt the data key to the key pair living in the authorization page. */
export async function wrapDataKey(dataKey, browserKey, code) {
  const ephemeral = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const key = await pairingKey(ephemeral.privateKey, unb64u(browserKey), code, 'encrypt');
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: enc(code) }, key, dataKey);
  return {
    epk: b64u(await subtle.exportKey('raw', ephemeral.publicKey)),
    nonce: b64u(nonce),
    ciphertext: b64u(ciphertext),
  };
}

/** Browser side, for tests that stand in for the authorization page. */
export async function newBrowserKeyPair() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return { pair, publicKey: b64u(await subtle.exportKey('raw', pair.publicKey)) };
}

export async function unwrapDataKey(pair, wrapped, code) {
  const key = await pairingKey(pair.privateKey, unb64u(wrapped.epk), code, 'decrypt');
  return new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(wrapped.nonce), additionalData: enc(code) }, key, unb64u(wrapped.ciphertext)),
  );
}

// --- synthetic health data ---------------------------------------------------------------

function rng(seed) {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) h = Math.imul(h ^ seed.charCodeAt(i), 16777619);
  let a = h >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const round = (value, digits = 0) => Number(value.toFixed(digits));
const clock = (minutes) => {
  const m = ((Math.round(minutes) % 1440) + 1440) % 1440;
  return `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
};

/** A plausible day record in the shape the app uploads. Deterministic per date. */
export function syntheticDay(date) {
  const r = rng(date);
  const between = (lo, hi) => lo + r() * (hi - lo);
  const weekday = new Date(`${date}T00:00:00Z`).getUTCDay();
  const weekend = weekday === 0 || weekday === 6;
  const steps = Math.round(between(weekend ? 3500 : 6000, weekend ? 14000 : 11500));
  const asleep = between(330, 480);
  const deep = asleep * between(0.12, 0.2);
  const rem = asleep * between(0.18, 0.26);
  const bedtime = between(23 * 60, 25.5 * 60);
  const awake = between(8, 45);
  const workouts = [];
  if (r() < 0.4) {
    const duration = between(20, 65);
    workouts.push({
      type: ['running', 'walking', 'cycling', 'strength_training'][Math.floor(r() * 4)],
      start: `${date}T${clock(between(7 * 60, 19 * 60))}`,
      duration_min: round(duration),
      energy_kcal: round(duration * between(6, 11)),
      avg_hr_bpm: round(between(118, 156)),
    });
  }
  const restingHr = round(between(54, 63));
  return {
    v: 1,
    date,
    tz: 'America/Los_Angeles',
    activity: {
      steps,
      distance_km: round(steps * 0.00072, 2),
      active_energy_kcal: round(steps * 0.042 + workouts.reduce((s, w) => s + w.energy_kcal, 0)),
      exercise_min: round(between(5, 35) + workouts.reduce((s, w) => s + w.duration_min, 0)),
    },
    heart: {
      resting_hr_bpm: restingHr,
      hrv_sdnn_ms: round(between(38, 72)),
      hr_min_bpm: restingHr - round(between(2, 6)),
      hr_max_bpm: round(between(120, 172)),
    },
    sleep: {
      asleep_min: round(asleep),
      deep_min: round(deep),
      rem_min: round(rem),
      core_min: round(asleep - deep - rem),
      awake_min: round(awake),
      bedtime: clock(bedtime),
      wake_time: clock(bedtime + asleep + awake),
    },
    workouts,
    body: { weight_kg: round(between(70.5, 71.8), 1) },
    nutrition: { protein_g: round(between(70, 130)), fat_g: round(between(50, 90)), carbs_g: round(between(180, 320)) },
  };
}

export const isoDate = (d) => d.toISOString().slice(0, 10);

export function lastDates(count, end = new Date()) {
  const dates = [];
  for (let i = count - 1; i >= 0; i--) {
    const d = new Date(end);
    d.setUTCDate(d.getUTCDate() - i);
    dates.push(isoDate(d));
  }
  return dates;
}

// --- the phone's API client --------------------------------------------------------------

export class Phone {
  constructor(base, state = {}) {
    this.base = base.replace(/\/$/, '');
    this.session = state.session ?? null;
    this.userId = state.userId ?? null;
    this.dataKey = state.dataKey ? unb64u(state.dataKey) : null;
  }

  state() {
    return { base: this.base, session: this.session, userId: this.userId, dataKey: this.dataKey ? b64u(this.dataKey) : null };
  }

  async call(method, path, body) {
    const headers = {};
    if (this.session) headers.Authorization = `Bearer ${this.session}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text.slice(0, 200) };
    }
    return { status: res.status, data };
  }

  async request(method, path, body) {
    const { status, data } = await this.call(method, path, body);
    if (status >= 400) throw new Error(`${method} ${path} -> ${status} ${data.message ?? data.error ?? data.raw ?? ''}`);
    return data;
  }

  async loginDev(secret, name) {
    this.session = null;
    const data = await this.request('POST', '/v1/auth/dev', { secret, name });
    this.session = data.session_token;
    this.userId = data.user_id;
    if (!this.dataKey) this.dataKey = newDataKey();
    return data.user_id;
  }

  async uploadDays(docs) {
    const days = [];
    for (const doc of docs) days.push(await encryptDay(this.dataKey, this.userId, doc.date, doc));
    return this.request('PUT', '/v1/days', { key_id: await dataKeyId(this.dataKey), days });
  }

  me() {
    return this.request('GET', '/v1/me');
  }

  pairingInfo(code) {
    return this.request('GET', `/v1/pairings/${encodeURIComponent(code)}`);
  }

  async approve(code, sections, write = []) {
    const normalized = code.toUpperCase().replace(/[^0-9A-Z]/g, '');
    const info = await this.pairingInfo(normalized);
    if (!info.browser_key) throw new Error('The authorization page has not finished loading yet');
    const wrapped = await wrapDataKey(this.dataKey, info.browser_key, normalized);
    await this.request('POST', `/v1/pairings/${normalized}/approve`, {
      wrapped_key: wrapped,
      key_id: await dataKeyId(this.dataKey),
      sections,
      write,
    });
    return info;
  }

  /** The daily intake goals as this phone can read them, or null. */
  async goals() {
    const { goals } = await this.request('GET', '/v1/goals');
    if (!goals || goals.key_id !== (await dataKeyId(this.dataKey))) return null;
    const key = await subtle.importKey('raw', this.dataKey, 'AES-GCM', false, ['decrypt']);
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: unb64u(goals.nonce), additionalData: enc(`health-mcp goals v1|${this.userId}`) },
      key,
      unb64u(goals.ciphertext),
    );
    return JSON.parse(new TextDecoder().decode(plain));
  }

  async putGoals(goals) {
    const key = await subtle.importKey('raw', this.dataKey, 'AES-GCM', false, ['encrypt']);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: enc(`health-mcp goals v1|${this.userId}`) },
      key,
      enc(JSON.stringify(goals)),
    );
    return this.request('PUT', '/v1/goals', { key_id: await dataKeyId(this.dataKey), nonce: b64u(nonce), ciphertext: b64u(ciphertext) });
  }

  /** Fetches queued writes and opens the ones this phone's key can read. */
  async pendingWrites() {
    const { commands } = await this.request('GET', '/v1/commands');
    const keyId = await dataKeyId(this.dataKey);
    const out = [];
    for (const command of commands) {
      const body = command.key_id === keyId ? await decryptCommand(this.dataKey, this.userId, command).catch(() => null) : null;
      out.push({ id: command.id, body });
    }
    return out;
  }

  ackWrites(ids) {
    return this.request('POST', '/v1/commands/ack', { ids });
  }

  deny(code) {
    return this.request('POST', `/v1/pairings/${encodeURIComponent(code)}/deny`);
  }

  async connections() {
    return (await this.request('GET', '/v1/connections')).connections;
  }

  revoke(id) {
    return this.request('DELETE', `/v1/connections/${encodeURIComponent(id)}`);
  }

  deleteAccount() {
    return this.request('DELETE', '/v1/account');
  }
}
