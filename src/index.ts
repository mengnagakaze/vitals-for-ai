import { AuthorizationError, CimdFetchError, OAuthProvider } from '@cloudflare/workers-oauth-provider';
import { handleApi } from './api';
import { escapeHtml, finishAuthorize, handlePairingPoll, htmlPage, showAuthorize } from './authorize';
import { SCOPE, SCOPE_WRITE, type ConnectionProps, type Env } from './env';
import { handleMcp } from './mcp';
import { D1Store } from './store';

const defaultHandler: ExportedHandler<Env> = {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const store = new D1Store(env.DB);

    if (pathname === '/authorize') {
      try {
        if (request.method === 'GET') return await showAuthorize(request, env, store);
        if (request.method === 'POST') return await finishAuthorize(request, env, store);
        return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, POST' } });
      } catch (error) {
        // Redirect back to the client only when the library has validated where that is.
        if (error instanceof AuthorizationError && error.redirectTo) {
          return Response.redirect(error.redirectTo, 302);
        }
        if (error instanceof AuthorizationError || error instanceof CimdFetchError) {
          const message = error instanceof AuthorizationError ? error.description : 'This app could not be verified.';
          return htmlPage(`<h1>Cannot connect</h1><p>${escapeHtml(message ?? 'Invalid request.')}</p>`, 400);
        }
        throw error;
      }
    }

    if (pathname.startsWith('/pair/')) return handlePairingPoll(request, store, pathname);
    if (pathname.startsWith('/v1/')) return handleApi(request, env, store);

    if (pathname === '/') {
      return htmlPage('<title>Vitals for AI</title><h1>Vitals for AI</h1><p>MCP endpoint: <code>/mcp</code></p>');
    }
    return new Response('Not found', { status: 404 });
  },
};

const apiHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const props = ctx.props as Partial<ConnectionProps> | undefined;
    // Connections made before data keys existed carry none; they must connect again.
    if (!props?.userId || !props.dataKey || !props.keyId || !Array.isArray(props.sections)) {
      return Response.json(
        { error: 'reconnect_required', error_description: 'This connection is outdated. Disconnect and connect again.' },
        { status: 403 },
      );
    }
    if (env.MCP_LIMITER && !(await env.MCP_LIMITER.limit({ key: `${props.userId}:${props.keyId}` })).success) {
      return new Response('Too many requests', { status: 429, headers: { 'Retry-After': '30' } });
    }
    const store = new D1Store(env.DB);
    ctx.waitUntil(noteUse(request, store, props.userId, (ctx as unknown as { auth?: { token?: string } }).auth?.token));
    return handleMcp(request, store, props as ConnectionProps);
  },
};

// Tokens are "user:grant:secret"; the middle part names the connection.
const lastNoted = new Map<string, number>();

/**
 * Remembers when a connection last called a tool, so the app can show "last used". Listing
 * tools or connecting does not count, and the time is written at most once a minute.
 */
async function noteUse(request: Request, store: D1Store, userId: string, token?: string): Promise<void> {
  const grantId = token?.split(':')[1];
  if (!grantId || request.method !== 'POST') return;
  const key = `${userId}:${grantId}`;
  const now = Math.floor(Date.now() / 1000);
  if (now - (lastNoted.get(key) ?? 0) < 60) return;
  try {
    const body = (await request.clone().json()) as { method?: string };
    if (body?.method !== 'tools/call') return;
    lastNoted.set(key, now);
    await store.touchConnection(userId, grantId, now);
  } catch {
    // Never let bookkeeping break a request.
  }
}

// The resource identifier has to be this deployment's own public URL. Deriving it from the
// request keeps one build working on localhost, workers.dev and a custom domain; only hosts
// routed to this Worker can reach it, so the origin is not attacker-chosen.
const providers = new Map<string, OAuthProvider<Env>>();

function providerFor(origin: string): OAuthProvider<Env> {
  let provider = providers.get(origin);
  if (!provider) {
    provider = new OAuthProvider<Env>({
      apiRoute: '/mcp',
      apiHandler,
      defaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      // DCR for clients that still use it; CIMD for those that moved on (ChatGPT publishes one).
      clientRegistrationEndpoint: '/oauth/register',
      clientIdMetadataDocumentEnabled: true,
      scopesSupported: [SCOPE, SCOPE_WRITE],
      requiredScopes: [SCOPE],
      resourceMetadata: {
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        resource_name: 'Vitals for AI',
      },
    });
    providers.set(origin, provider);
  }
  return provider;
}

// A deployment that names its public host treats every other address reaching it as retired.
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const url = new URL(request.url);
    if (env.PUBLIC_HOST && url.hostname !== env.PUBLIC_HOST && !LOCAL_HOSTS.has(url.hostname)) {
      return new Response(`This address is no longer in use. Connect at https://${env.PUBLIC_HOST}/mcp instead.`, {
        status: 410,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }
    return providerFor(url.origin).fetch(request, env, ctx);
  },
};
