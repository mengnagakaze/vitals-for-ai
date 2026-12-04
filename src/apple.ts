import { b64uDecode } from './crypto';

const APPLE_ISSUER = 'https://appleid.apple.com';
const APPLE_KEYS_URL = 'https://appleid.apple.com/auth/keys';

interface AppleJwk extends JsonWebKey {
  kid: string;
}

let cachedKeys: { keys: AppleJwk[]; fetchedAt: number } | null = null;

async function appleKeys(forceRefresh: boolean): Promise<AppleJwk[]> {
  if (!forceRefresh && cachedKeys && Date.now() - cachedKeys.fetchedAt < 3_600_000) return cachedKeys.keys;
  const response = await fetch(APPLE_KEYS_URL);
  if (!response.ok) throw new Error(`Apple keys: HTTP ${response.status}`);
  const body = (await response.json()) as { keys: AppleJwk[] };
  cachedKeys = { keys: body.keys, fetchedAt: Date.now() };
  return body.keys;
}

const parsePart = (part: string): Record<string, unknown> | null => {
  const bytes = b64uDecode(part);
  if (!bytes) return null;
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
};

/**
 * Verifies a Sign in with Apple identity token and returns the stable user identifier (`sub`),
 * or null if the token is not a valid, unexpired token issued for our app.
 */
export async function verifyAppleIdentityToken(
  token: string,
  bundleId: string,
  loadKeys: (forceRefresh: boolean) => Promise<AppleJwk[]> = appleKeys,
): Promise<string | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const header = parsePart(parts[0]);
  const claims = parsePart(parts[1]);
  const signature = b64uDecode(parts[2]);
  if (!header || !claims || !signature || header.alg !== 'RS256' || typeof header.kid !== 'string') return null;

  // An unknown key id usually means Apple rotated keys: refetch once before refusing.
  let jwk = (await loadKeys(false)).find((key) => key.kid === header.kid);
  if (!jwk) jwk = (await loadKeys(true)).find((key) => key.kid === header.kid);
  if (!jwk) return null;

  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, [
    'verify',
  ]);
  const signed = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, signed))) return null;

  const nowSeconds = Math.floor(Date.now() / 1000);
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== APPLE_ISSUER) return null;
  if (!audience.includes(bundleId)) return null;
  if (typeof claims.exp !== 'number' || claims.exp <= nowSeconds) return null;
  if (typeof claims.sub !== 'string' || claims.sub.length === 0) return null;
  return claims.sub;
}
