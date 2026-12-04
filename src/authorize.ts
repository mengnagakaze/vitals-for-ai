// The OAuth authorization page. There is no web sign-in: the page shows a pairing code, the
// user confirms it in the phone app, and the app hands this browser the data key.
//
// The key reaches the browser encrypted to a key pair that lives only in this page, so what the
// server stores for the pairing is unreadable to it. The browser then posts the key back over
// TLS, where it goes straight into the connection's encrypted props.

import type { ConsentDescription } from '@cloudflare/workers-oauth-provider';
import qrcode from 'qrcode-generator';
import { b64uDecode, dataKeyId, randomPairingCode, randomToken, sha256Hex } from './crypto';
import { PAIRING_TTL_SECONDS, SCOPE, SCOPE_WRITE, isSection, isWriteKind, type ConnectionProps, type Env } from './env';
import type { Store } from './store';

export const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

const STYLE = `
:root{color-scheme:light dark;--accent:#e8435d;--line:color-mix(in srgb,currentColor 14%,transparent);--soft:color-mix(in srgb,currentColor 6%,transparent)}
*{box-sizing:border-box}
body{font:16px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC",system-ui,sans-serif;max-width:26rem;margin:0 auto;padding:2rem 1.25rem 3rem;-webkit-font-smoothing:antialiased}
.brand{display:flex;align-items:center;gap:.5rem;font-size:.85rem;font-weight:600;opacity:.7;margin-bottom:1.5rem}
.brand span{width:1.4rem;height:1.4rem;border-radius:.4rem;background:var(--accent);display:inline-block}
h1{font-size:1.5rem;line-height:1.25;letter-spacing:-.01em;margin:0 0 .5rem}
p{margin:.5rem 0}
.lead{opacity:.8}
.panel{background:var(--soft);border-radius:1.25rem;padding:1.25rem;margin:1.25rem 0;text-align:center}
.steps{text-align:left;font-size:.9rem;opacity:.85;margin:0 0 1rem;padding-left:1.2rem}
.qr svg{width:12rem;height:12rem;border-radius:1rem;display:block;margin:0 auto}
.or{font-size:.8rem;opacity:.6;margin:1rem 0 .4rem}
.code{font:600 clamp(1.3rem,7vw,1.9rem)/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;white-space:nowrap}
.note{font-size:.82rem;opacity:.65}
.warn{background:color-mix(in srgb,#f5a623 22%,transparent);padding:.75rem 1rem;border-radius:.9rem;font-size:.9rem}
.open[hidden]{display:none}
.open{display:block;text-align:center;font-weight:600;padding:.9rem;border-radius:.9rem;background:var(--accent);color:#fff;text-decoration:none;margin:1.25rem 0 0}
#status{display:flex;align-items:center;justify-content:center;gap:.5rem;font-weight:600;margin:1.25rem 0}
#status::before{content:"";width:.55rem;height:.55rem;border-radius:50%;background:var(--accent);animation:pulse 1.4s ease-in-out infinite}
@keyframes pulse{50%{opacity:.25}}
@media(prefers-reduced-motion:reduce){#status::before{animation:none}}
form{text-align:center}
button{font:inherit;padding:.6rem 1.4rem;border-radius:.8rem;border:1px solid var(--line);background:none;color:inherit;cursor:pointer}`;

export function htmlPage(body: string, status = 200, headers = new Headers(), scriptNonce?: string, lang = 'en'): Response {
  headers.set('Content-Type', 'text/html; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'DENY');
  // No form-action directive on purpose: browsers apply it to the redirect that follows a form
  // post, which would block the hop back to the AI client.
  headers.set(
    'Content-Security-Policy',
    [
      "default-src 'none'",
      scriptNonce ? `script-src 'nonce-${scriptNonce}'` : "script-src 'none'",
      "style-src 'unsafe-inline'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
    ].join('; '),
  );
  return new Response(
    `<!doctype html><html lang="${lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>${STYLE}</style>${body}</html>`,
    { status, headers },
  );
}

const displayCode = (code: string) => `${code.slice(0, 4)}-${code.slice(4)}`;

/** The link the phone app registers for; scanning or tapping it opens the approval screen. */
const appLink = (code: string) => `nagakazehealth://pair?code=${code}`;

/** A QR code as inline SVG, always black on white so it scans in dark mode too. */
function qrSvg(text: string): string {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const size = qr.getModuleCount();
  const quiet = 4;
  let path = '';
  for (let row = 0; row < size; row++) {
    for (let column = 0; column < size; column++) {
      if (qr.isDark(row, column)) path += `M${column + quiet} ${row + quiet}h1v1h-1z`;
    }
  }
  const box = size + quiet * 2;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${box} ${box}" role="img" aria-label="Pairing QR code" shape-rendering="crispEdges"><rect width="${box}" height="${box}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
}

type Language = 'en' | 'zh';

/** Chinese for browsers that ask for it first, English otherwise. */
function pickLanguage(request: Request): Language {
  const first = (request.headers.get('Accept-Language') ?? '').split(',')[0].trim().toLowerCase();
  return first.startsWith('zh') ? 'zh' : 'en';
}

const TEXT = {
  en: {
    brand: 'Vitals for AI',
    title: (name: string) => `Connect ${name}`,
    heading: (name: string) => `Let ${name} read your health summaries?`,
    published: (domain: string) => `Published by <strong>${domain}</strong>.`,
    unverified: 'This app registered itself; its name is not verified.',
    sentTo: (host: string) => `Access will be sent to <strong>${host}</strong>.`,
    loopback:
      '<strong>This sends access to an app on your computer.</strong> Continue only if you just started connecting from it.',
    open: 'Open in Vitals for AI',
    step1: 'Open Vitals for AI on your iPhone and tap <strong>Add connection</strong>.',
    step2: 'Scan this code, choose what to share, and approve.',
    orCode: 'Or enter this code in the app',
    note: 'Only approve a code you see on your own screen, in a connection you just started. Whatever the AI reads is sent to its provider; disconnecting later cannot erase copies it already has.',
    cancel: 'Cancel',
    preparing: 'Preparing…',
    waiting: 'Waiting for approval in the app…',
    expired: 'This code expired. Go back to the AI app and connect again.',
    declined: 'Declined in the app.',
    finishing: 'Approved. Finishing…',
    failed: 'Something went wrong. Go back to the AI app and connect again.',
  },
  zh: {
    brand: 'Vitals for AI',
    title: (name: string) => `连接 ${name}`,
    heading: (name: string) => `允许 ${name} 读取你的健康汇总？`,
    published: (domain: string) => `由 <strong>${domain}</strong> 发布。`,
    unverified: '这个应用是自行注册的，名称未经验证。',
    sentTo: (host: string) => `访问权限将发送到 <strong>${host}</strong>。`,
    loopback: '<strong>访问权限将发送给你电脑上的一个应用。</strong>只有当你刚刚从它发起连接时才继续。',
    open: '在 Vitals for AI 中打开',
    step1: '在 iPhone 上打开 Vitals for AI，点<strong>添加连接</strong>。',
    step2: '扫描这个二维码，选择要分享的内容，然后批准。',
    orCode: '或者在 app 里输入这个代码',
    note: '只批准显示在你自己屏幕上、由你刚刚发起的连接。AI 读取的内容会发送给它的提供商；之后断开连接无法清除它已经拿到的副本。',
    cancel: '取消',
    preparing: '正在准备…',
    waiting: '等待在 app 中批准…',
    expired: '代码已过期。请回到 AI 应用重新连接。',
    declined: '已在 app 中拒绝。',
    finishing: '已批准，正在完成…',
    failed: '出了点问题。请回到 AI 应用重新连接。',
  },
} as const;

function pairingPage(
  details: ConsentDescription,
  handle: string,
  pairingId: string,
  code: string,
  nonce: string,
  lang: Language,
) {
  const t = TEXT[lang];
  const name = escapeHtml(details.clientName);
  const origin = details.clientDomain ? t.published(escapeHtml(details.clientDomain)) : t.unverified;
  // The page script only needs the status lines.
  const messages = JSON.stringify({
    waiting: t.waiting, expired: t.expired, declined: t.declined, finishing: t.finishing, failed: t.failed,
  }).replace(/</g, '\\u003c');
  return `<title>${t.title(name)}</title>
<div class="brand"><span></span>${t.brand}</div>
<h1>${t.heading(name)}</h1>
<p class="lead">${origin} ${t.sentTo(escapeHtml(details.redirectHost))}</p>
${details.redirectIsLoopback ? `<p class="warn">${t.loopback}</p>` : ''}
<a class="open" id="open" href="${appLink(code)}" hidden>${t.open}</a>
<div class="panel">
  <ol class="steps">
    <li>${t.step1}</li>
    <li>${t.step2}</li>
  </ol>
  <div class="qr">${qrSvg(appLink(code))}</div>
  <p class="or">${t.orCode}</p>
  <div class="code" id="code" aria-label="Pairing code">${displayCode(code)}</div>
</div>
<p id="status" role="status">${t.preparing}</p>
<p class="note">${t.note}</p>
<form method="post" id="form">
  <input type="hidden" name="handle" value="${escapeHtml(handle)}">
  <input type="hidden" name="pairing" value="${escapeHtml(pairingId)}">
  <input type="hidden" name="data_key" id="data_key" value="">
  <input type="hidden" name="decision" id="decision" value="deny">
  <button type="submit">${t.cancel}</button>
</form>
<script nonce="${nonce}">
(async () => {
  const pairing = ${JSON.stringify(pairingId)}, code = ${JSON.stringify(code)};
  const text = ${messages};
  const status = document.getElementById('status'), form = document.getElementById('form');
  const enc = (s) => new TextEncoder().encode(s);
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
  const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), (c) => c.charCodeAt(0));
  const finish = (decision) => { document.getElementById('decision').value = decision; form.submit(); };
  if (/iPhone|iPad|iPod/.test(navigator.userAgent)) document.getElementById('open').hidden = false;
  try {
    // This key pair never leaves the page; the phone encrypts the data key to it.
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const publicKey = b64u(await crypto.subtle.exportKey('raw', pair.publicKey));
    const sent = await fetch('/pair/' + pairing + '/key', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ public_key: publicKey }) });
    if (!sent.ok) throw new Error('setup');
    status.textContent = text.waiting;
    for (;;) {
      await new Promise((r) => setTimeout(r, 2000));
      const res = await fetch('/pair/' + pairing, { cache: 'no-store' });
      if (res.status === 404) { status.textContent = text.expired; return; }
      if (!res.ok) continue;
      const state = await res.json();
      if (state.status === 'denied') { status.textContent = text.declined; return finish('deny'); }
      if (state.status !== 'approved') continue;
      status.textContent = text.finishing;
      const w = state.wrapped_key;
      const peer = await crypto.subtle.importKey('raw', unb64u(w.epk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256);
      const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc('health-mcp pairing v1|' + code) }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const dataKey = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(w.nonce), additionalData: enc(code) }, key, unb64u(w.ciphertext));
      document.getElementById('data_key').value = b64u(dataKey);
      return finish('approve');
    }
  } catch (e) {
    status.textContent = text.failed;
  }
})();
</script>`;
}

/** GET /authorize: validate the request, open a pairing, show its code. */
export async function showAuthorize(request: Request, env: Env, store: Store): Promise<Response> {
  const oauth = env.OAUTH_PROVIDER;
  const authRequest = await oauth.parseAuthRequest(request);
  const details = await oauth.describeConsent(authRequest);
  const consent = await oauth.beginConsent(authRequest);

  const pairingId = randomToken(24);
  const code = randomPairingCode();
  await store.createPairing({
    id: pairingId,
    code,
    // Ties this pairing to this consent form, so an approved pairing cannot finish another one.
    handleHash: await sha256Hex(consent.handle),
    clientName: details.clientName.slice(0, 120),
    clientDomain: details.clientDomain?.slice(0, 200) ?? null,
    redirectHost: details.redirectHost.slice(0, 200),
    browserKey: null,
    status: 'pending',
    userId: null,
    wrappedKey: null,
    keyId: null,
    sections: null,
    write: null,
    expiresAt: Math.floor(Date.now() / 1000) + PAIRING_TTL_SECONDS,
  });

  const nonce = randomToken(16);
  const lang = pickLanguage(request);
  return htmlPage(pairingPage(details, consent.handle, pairingId, code, nonce, lang), 200, consent.headers, nonce, lang);
}

/** POST /authorize: the page submits here once the app has decided. */
export async function finishAuthorize(request: Request, env: Env, store: Store): Promise<Response> {
  const oauth = env.OAUTH_PROVIDER;
  const form = await request.formData();
  const handle = String(form.get('handle') ?? '');
  const pairing = await store.pairingById(String(form.get('pairing') ?? ''));

  if (form.get('decision') !== 'approve') {
    if (pairing) await store.deletePairing(pairing.id);
    const denied = await oauth.denyConsent(request, handle);
    return new Response(null, { status: 302, headers: denied.headers });
  }

  const refuse = (message: string) => htmlPage(`<h1>Cannot connect</h1><p>${escapeHtml(message)}</p>`, 400);
  if (!pairing || pairing.handleHash !== (await sha256Hex(handle))) {
    return refuse('This page expired. Go back to the AI app and connect again.');
  }
  if (pairing.status !== 'approved' || !pairing.userId || !pairing.keyId || !pairing.sections) {
    return refuse('This connection was not approved in the app.');
  }

  // The key must be the one the app vouched for; a mangled or swapped key stops here.
  const dataKeyText = String(form.get('data_key') ?? '');
  const dataKey = b64uDecode(dataKeyText);
  if (!dataKey || dataKey.length !== 32 || (await dataKeyId(dataKey)) !== pairing.keyId) {
    return refuse('The key from the app did not arrive intact. Connect again.');
  }

  const write = (pairing.write ?? []).filter(isWriteKind);
  const approved = await oauth.approveConsent(request, handle, {
    scope: write.length > 0 ? [SCOPE, SCOPE_WRITE] : [SCOPE],
  });
  const props: ConnectionProps = {
    userId: pairing.userId,
    dataKey: dataKeyText,
    keyId: pairing.keyId,
    sections: pairing.sections.filter(isSection),
    write,
    clientName: pairing.clientName,
  };
  const { redirectTo } = await oauth.completeAuthorization({
    request: approved.request,
    userId: pairing.userId,
    // Readable by the server, shown in the app's connection list. Nothing secret goes here.
    metadata: {
      client_name: pairing.clientName,
      client_domain: pairing.clientDomain,
      sections: props.sections,
      write,
      key_id: pairing.keyId,
    },
    scope: approved.request.scope,
    props,
  });
  await store.deletePairing(pairing.id);

  approved.headers.set('Location', redirectTo);
  return new Response(null, { status: 302, headers: approved.headers });
}

/** The page's own endpoints. The pairing id is a 192-bit secret known only to that page. */
export async function handlePairingPoll(request: Request, store: Store, path: string): Promise<Response> {
  const match = path.match(/^\/pair\/([A-Za-z0-9_-]{16,64})(\/key)?$/);
  const reply = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
    });
  if (!match) return reply({ error: 'not_found' }, 404);

  if (match[2] && request.method === 'POST') {
    const body = (await request.json().catch(() => null)) as { public_key?: unknown } | null;
    const key = typeof body?.public_key === 'string' ? b64uDecode(body.public_key) : null;
    // Uncompressed P-256 point: 0x04 followed by two 32-byte coordinates.
    if (!key || key.length !== 65 || key[0] !== 4) return reply({ error: 'bad_key' }, 400);
    const stored = await store.setPairingBrowserKey(match[1], body!.public_key as string);
    return stored ? reply({ ok: true }) : reply({ error: 'not_found' }, 404);
  }

  if (!match[2] && request.method === 'GET') {
    const pairing = await store.pairingById(match[1]);
    if (!pairing) return reply({ error: 'not_found' }, 404);
    return reply({
      status: pairing.status,
      wrapped_key: pairing.status === 'approved' ? pairing.wrappedKey : null,
    });
  }

  return reply({ error: 'method_not_allowed' }, 405);
}
