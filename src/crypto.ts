// Shared crypto helpers. The formats here are a contract with the phone app and with
// scripts/lib.mjs: change one side and the other must change too.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const utf8 = (text: string) => encoder.encode(text);

export function b64uEncode(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Returns null for anything that is not well-formed base64url. */
export function b64uDecode(text: string): Uint8Array | null {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return null;
  try {
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    return null;
  }
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(text)));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function randomToken(bytes = 32): string {
  return b64uEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

// No 0/O, 1/I/L: the code is read off one screen and typed on another.
const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

/** 8 characters, about 39 bits; short-lived and rate-limited. */
export function randomPairingCode(): string {
  const out: string[] = [];
  while (out.length < 8) {
    // Rejection sampling keeps the distribution uniform.
    for (const byte of crypto.getRandomValues(new Uint8Array(16))) {
      if (byte < 248 && out.length < 8) out.push(CODE_ALPHABET[byte % CODE_ALPHABET.length]);
    }
  }
  return out.join('');
}

export const normalizePairingCode = (code: string) => code.toUpperCase().replace(/[^0-9A-Z]/g, '');

/** A public fingerprint of a data key, so every side can tell which key encrypted a record. */
export async function dataKeyId(dataKey: Uint8Array): Promise<string> {
  const input = new Uint8Array([...utf8('health-mcp key id v1'), ...dataKey]);
  return b64uEncode(await crypto.subtle.digest('SHA-256', input)).slice(0, 16);
}

/**
 * Decrypts one day record: AES-256-GCM, 12-byte nonce, tag appended to the ciphertext, and the
 * owner and date bound in as associated data so a record cannot be replayed under another date.
 */
export async function decryptDay(
  dataKey: Uint8Array,
  userId: string,
  date: string,
  nonce: string,
  ciphertext: string,
): Promise<unknown> {
  const iv = b64uDecode(nonce);
  const body = b64uDecode(ciphertext);
  if (!iv || !body) throw new Error('Malformed record');
  const key = await crypto.subtle.importKey('raw', dataKey, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(`health-mcp day v1|${userId}|${date}`) },
    key,
    body,
  );
  return JSON.parse(decoder.decode(plain));
}

export async function timingSafeEqualText(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest('SHA-256', utf8(a)),
    crypto.subtle.digest('SHA-256', utf8(b)),
  ]);
  return crypto.subtle.timingSafeEqual(da, db);
}

/**
 * Encrypts something an AI asked to have written into Health, for the phone to pick up. It is
 * sealed with the connection's data key while the request is in memory, so the queue at rest is
 * as unreadable to the server as the day records are.
 */
export async function encryptCommand(
  dataKey: Uint8Array,
  userId: string,
  commandId: string,
  command: unknown,
): Promise<{ nonce: string; ciphertext: string }> {
  const key = await crypto.subtle.importKey('raw', dataKey, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(`health-mcp cmd v1|${userId}|${commandId}`) },
    key,
    utf8(JSON.stringify(command)),
  );
  return { nonce: b64uEncode(iv), ciphertext: b64uEncode(sealed) };
}

/**
 * Seals or opens one small JSON document with a data key. `context` names what it is and whose,
 * so a document sealed for one purpose or user cannot be passed off as another.
 */
export async function sealDocument(dataKey: Uint8Array, context: string, value: unknown): Promise<{ nonce: string; ciphertext: string }> {
  const key = await crypto.subtle.importKey('raw', dataKey, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(context) }, key, utf8(JSON.stringify(value)));
  return { nonce: b64uEncode(iv), ciphertext: b64uEncode(sealed) };
}

export async function openDocument(dataKey: Uint8Array, context: string, nonce: string, ciphertext: string): Promise<unknown> {
  const iv = b64uDecode(nonce);
  const body = b64uDecode(ciphertext);
  if (!iv || !body) throw new Error('Malformed document');
  const key = await crypto.subtle.importKey('raw', dataKey, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(context) }, key, body);
  return JSON.parse(decoder.decode(plain));
}

export const goalsContext = (userId: string) => `health-mcp goals v1|${userId}`;
