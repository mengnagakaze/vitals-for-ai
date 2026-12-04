import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';

export interface Env {
  OAUTH_KV: KVNamespace;
  DB: D1Database;
  OAUTH_PROVIDER: OAuthHelpers;
  MCP_LIMITER?: RateLimit;
  PAIR_LIMITER?: RateLimit;
  /** Bundle id of the iOS app; Sign in with Apple tokens must be issued for it. */
  APPLE_BUNDLE_ID?: string;
  /**
   * The one host this deployment answers on. Other hosts routed here get 410. Leave unset on a
   * self-hosted deployment: it then answers on whatever address Cloudflare gave it.
   */
  PUBLIC_HOST?: string;
  /** "true" makes the first person to sign in the owner and refuses everyone else. */
  SINGLE_USER?: string;
  /** Enables POST /v1/auth/dev for the phone simulator. Leave unset once the real app ships. */
  DEV_AUTH_SECRET?: string;
}

/**
 * Raised when the phone API changes in a way an older app or server cannot follow. The app
 * reads it from GET /v1/meta before it trusts a server address.
 */
export const API_VERSION = 1;

export const SCOPE = 'health:read';
/** Granted in addition when the user lets a connection log entries into Health. */
export const SCOPE_WRITE = 'health:write';

/** The parts of a day record a user can share or withhold per connection. */
export const SECTIONS = ['activity', 'heart', 'sleep', 'workouts', 'body', 'nutrition'] as const;
export type Section = (typeof SECTIONS)[number];

export const isSection = (value: unknown): value is Section => SECTIONS.includes(value as Section);

/** What a connection may be allowed to write into Health. Off unless the user turns it on. */
export const WRITE_KINDS = ['nutrition'] as const;
export type WriteKind = (typeof WRITE_KINDS)[number];

export const isWriteKind = (value: unknown): value is WriteKind => WRITE_KINDS.includes(value as WriteKind);

/**
 * What a connection carries. The OAuth library encrypts this with a key only the token holder
 * can unwrap, so the data key is not readable from storage: it exists in memory per request.
 */
export interface ConnectionProps {
  userId: string;
  dataKey: string;
  keyId: string;
  sections: Section[];
  /** Absent on connections made before writing existed: treated as no write access. */
  write?: WriteKind[];
  clientName?: string;
}

export const PAIRING_TTL_SECONDS = 600;

/** True only for a date that exists: JS would otherwise roll 2026-02-31 over into March. */
export function isRealDate(date: unknown): date is string {
  if (typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;
  const parsed = new Date(`${date}T00:00:00Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === date;
}
