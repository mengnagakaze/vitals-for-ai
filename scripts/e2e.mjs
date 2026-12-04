#!/usr/bin/env node
// End-to-end check against a running server. Plays three parts at once: the phone app, the
// browser showing the authorization page, and the AI client speaking OAuth and MCP.
//
//   node scripts/e2e.mjs [base-url] [dev-secret]

import { createHash, randomBytes } from 'node:crypto';
import { Phone, b64u, lastDates, newBrowserKeyPair, newDataKey, syntheticDay, unwrapDataKey } from './lib.mjs';

const BASE = (process.argv[2] ?? 'http://localhost:8787').replace(/\/$/, '');
const SECRET = process.argv[3] ?? process.env.HEALTH_DEV_SECRET ?? 'local-dev-secret';
const REDIRECT = 'http://localhost:9999/callback';
const RESOURCE = `${BASE}/mcp`;
const RUN = randomBytes(3).toString('hex');

let passed = 0;
function check(name, condition, detail = '') {
  if (!condition) {
    console.error(`FAIL  ${name}  ${typeof detail === 'string' ? detail : JSON.stringify(detail).slice(0, 400)}`);
    process.exit(1);
  }
  passed++;
  console.log(`ok    ${name}`);
}

async function http(method, url, { headers = {}, form, json } = {}) {
  const init = { method, headers: { ...headers }, redirect: 'manual' };
  if (form) {
    init.body = new URLSearchParams(form).toString();
    init.headers['Content-Type'] = 'application/x-www-form-urlencoded';
  } else if (json !== undefined) {
    init.body = JSON.stringify(json);
    init.headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(url, init);
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {}
  return { status: res.status, headers: res.headers, text, data };
}

// --- the AI client ---------------------------------------------------------------------

async function registerClient(name) {
  const res = await http('POST', `${BASE}/oauth/register`, {
    json: {
      client_name: name,
      redirect_uris: [REDIRECT],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    },
  });
  return res.data.client_id;
}

/** Opens the authorization page the way a browser would and returns what the page holds. */
async function openAuthorizePage(clientId) {
  const verifier = b64u(randomBytes(48));
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const query = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, scope: 'health:read',
    state: 'st-1', code_challenge: challenge, code_challenge_method: 'S256', resource: RESOURCE,
  });
  const res = await http('GET', `${BASE}/authorize?${query}`);
  if (res.status !== 200) throw new Error(`authorize page: ${res.status} ${res.headers.get('location') ?? res.text.slice(0, 200)}`);
  const field = (name) => res.text.match(new RegExp(`name="${name}" value="([^"]*)"`))[1];
  return {
    clientId,
    verifier,
    page: res,
    handle: field('handle'),
    pairing: field('pairing'),
    code: res.text.match(/const pairing = "[^"]+", code = "([A-Z0-9]+)"/)[1],
    cookie: res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '),
    browser: await newBrowserKeyPair(),
  };
}

const postBrowserKey = (session) =>
  http('POST', `${BASE}/pair/${session.pairing}/key`, { json: { public_key: session.browser.publicKey } });

const submit = (session, fields, cookie = session.cookie) =>
  http('POST', `${BASE}/authorize`, {
    headers: { Cookie: cookie, Origin: BASE },
    form: { handle: session.handle, pairing: session.pairing, decision: 'approve', data_key: '', ...fields },
  });

async function exchange(session, location) {
  const code = new URL(location).searchParams.get('code');
  const res = await http('POST', `${BASE}/oauth/token`, {
    form: { grant_type: 'authorization_code', client_id: session.clientId, code, redirect_uri: REDIRECT, resource: RESOURCE, code_verifier: session.verifier },
  });
  return res.data;
}

/** The whole happy path: page, browser key, phone approval, key hand-over, tokens. */
async function connect(phone, clientName, sections, write = []) {
  const session = await openAuthorizePage(await registerClient(clientName));
  await postBrowserKey(session);
  await phone.approve(session.code, sections, write);
  const state = (await http('GET', `${BASE}/pair/${session.pairing}`)).data;
  const dataKey = await unwrapDataKey(session.browser.pair, state.wrapped_key, session.code);
  const done = await submit(session, { data_key: b64u(dataKey) });
  if (done.status !== 302) throw new Error(`finish: ${done.status} ${done.text.slice(0, 200)}`);
  return exchange(session, done.headers.get('location'));
}

async function mcp(token, method, params) {
  const res = await http('POST', RESOURCE, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json, text/event-stream' },
    json: { jsonrpc: '2.0', id: 1, method, params },
  });
  return { status: res.status, reply: res.data };
}

async function tool(token, name, args = {}) {
  const { status, reply } = await mcp(token, 'tools/call', { name, arguments: args });
  const result = reply?.result;
  const text = result?.content?.[0]?.text ?? '';
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {}
  return { status, isError: result?.isError === true, text, data, reply };
}

const toolNames = async (token) => (await mcp(token, 'tools/list')).reply.result.tools.map((t) => t.name).sort();

// =========================================================================================

const dates = lastDates(40);
const [first, last] = [dates[0], dates[dates.length - 1]];

// --- sign-in and upload ------------------------------------------------------------------
{
  const res = await http('POST', `${BASE}/v1/auth/dev`, { json: { secret: 'wrong', name: 'x' } });
  check('wrong dev secret is refused', res.status === 401);
  const apple = await http('POST', `${BASE}/v1/auth/apple`, { json: { identity_token: 'a.b.c' } });
  check('Apple sign-in refuses a bogus token', apple.status === 401 || apple.status === 503, apple.status);
  const anon = await http('PUT', `${BASE}/v1/days`, { json: { key_id: 'k', days: [] } });
  check('upload without a session is refused', anon.status === 401);
}

const alice = new Phone(BASE);
await alice.loginDev(SECRET, `alice-${RUN}`);
check('phone signs in', alice.session?.startsWith('hs_') && alice.userId?.startsWith('u_'));

await alice.uploadDays(dates.map(syntheticDay));
const me = await alice.me();
check('40 encrypted days stored', me.days === 40 && me.first_date === first && me.last_date === last, me);

{
  const bad = async (days) => (await alice.call('PUT', '/v1/days', { key_id: 'k', days })).status;
  check('upload with an impossible date is refused', (await bad([{ date: '2026-02-31', nonce: b64u(randomBytes(12)), ciphertext: b64u(randomBytes(40)) }])) === 400);
  check('upload with a bad date is refused', (await bad([{ date: '2026-13-45', nonce: b64u(randomBytes(12)), ciphertext: b64u(randomBytes(40)) }])) === 400);
  check('upload with a short nonce is refused', (await bad([{ date: first, nonce: b64u(randomBytes(8)), ciphertext: b64u(randomBytes(40)) }])) === 400);
  check('upload with empty ciphertext is refused', (await bad([{ date: first, nonce: b64u(randomBytes(12)), ciphertext: b64u(randomBytes(16)) }])) === 400);
}

// --- pairing: the guarded steps ----------------------------------------------------------
const session = await openAuthorizePage(await registerClient('E2E <b>Client</b>'));
{
  const csp = session.page.headers.get('content-security-policy') ?? '';
  check('authorization page: escaped name, strict CSP, no framing',
    !session.page.text.includes('<b>Client</b>') && /script-src 'nonce-/.test(csp) && csp.includes("frame-ancestors 'none'"));
  check('pairing code is 8 unambiguous characters', /^[2-9A-HJKMNP-Z]{8}$/.test(session.code), session.code);

  const early = await alice.call('POST', `/v1/pairings/${session.code}/approve`, { wrapped_key: { epk: 'a', nonce: 'b', ciphertext: 'c' }, key_id: 'k', sections: ['sleep'] });
  check('approving before the page is ready is refused', early.status === 409, early);

  check('browser registers its key', (await postBrowserKey(session)).status === 200);
  check('browser key cannot be replaced', (await postBrowserKey(session)).status === 404);
  check('malformed browser key is refused', (await http('POST', `${BASE}/pair/${session.pairing}/key`, { json: { public_key: 'AAAA' } })).status === 400);

  const info = await alice.pairingInfo(session.code);
  check('phone sees who is asking', info.client_name === 'E2E <b>Client</b>' && info.redirect_host === 'localhost' && info.client_domain === null, info);
  check('unknown code is refused', (await alice.call('GET', '/v1/pairings/ZZZZZZZZ')).status === 404);
  check('pairing lookups need a session', (await http('GET', `${BASE}/v1/pairings/${session.code}`)).status === 401);
  check('unknown section is refused', (await alice.call('POST', `/v1/pairings/${session.code}/approve`, { wrapped_key: { epk: 'a', nonce: 'b', ciphertext: 'c' }, key_id: 'k', sections: ['dna'] })).status === 400);

  const pending = await submit(session, { data_key: b64u(alice.dataKey) });
  check('page cannot finish before the phone approves', pending.status === 400);

  await alice.approve(session.code, ['activity', 'sleep', 'workouts']);
  check('a code works once', (await alice.call('GET', `/v1/pairings/${session.code}`)).status === 404);
}

const state = (await http('GET', `${BASE}/pair/${session.pairing}`)).data;
const handedKey = await unwrapDataKey(session.browser.pair, state.wrapped_key, session.code);
check('browser recovers exactly the phone\'s data key', Buffer.from(handedKey).equals(Buffer.from(alice.dataKey)));
{
  const stranger = await newBrowserKeyPair();
  const stolen = await unwrapDataKey(stranger.pair, state.wrapped_key, session.code).catch(() => null);
  check('another key pair cannot unwrap the data key', stolen === null);

  check('a swapped data key is refused', (await submit(session, { data_key: b64u(newDataKey()) })).status === 400);
  check('finishing without the browser cookie is refused', (await submit(session, { data_key: b64u(handedKey) }, '')).status === 400);

  const other = await openAuthorizePage(session.clientId);
  const crossed = await http('POST', `${BASE}/authorize`, {
    headers: { Cookie: other.cookie, Origin: BASE },
    form: { handle: other.handle, pairing: session.pairing, decision: 'approve', data_key: b64u(handedKey) },
  });
  check('an approved pairing cannot finish a different authorization', crossed.status === 400);
}

const finished = await submit(session, { data_key: b64u(handedKey) });
const callback = new URL(finished.headers.get('location') ?? 'http://invalid');
check('approval redirects back with code, state and iss',
  finished.status === 302 && callback.searchParams.has('code') && callback.searchParams.get('state') === 'st-1' && callback.searchParams.get('iss') === BASE);
check('pairing is gone once used', (await http('GET', `${BASE}/pair/${session.pairing}`)).status === 404);

const tokens = await exchange(session, callback.href);
check('tokens issued for this resource', tokens.access_token && tokens.refresh_token && tokens.resource === RESOURCE, tokens);
const access = tokens.access_token;

// --- reading through MCP -----------------------------------------------------------------
{
  const init = await mcp(access, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '0' } });
  check('MCP initialize', init.status === 200 && init.reply.result.serverInfo.name === 'vitals-for-ai', init);
  check('tools match what was shared', JSON.stringify(await toolNames(access)) === JSON.stringify(['health_daily', 'health_overview', 'health_sleep', 'health_workouts']));

  const overview = await tool(access, 'health_overview');
  const latest = overview.data.latest_day;
  check('overview returns the latest day, decrypted', latest.date === last && latest.activity.steps === syntheticDay(last).activity.steps, overview.text.slice(0, 300));
  check('overview withholds unshared sections', latest.heart === undefined && latest.body === undefined && JSON.stringify(overview.data.not_shared) === '["heart","body","nutrition"]');
  check('overview averages cover the 7 days before', overview.data.previous_days.averages.activity.steps.days === 7 && overview.data.previous_days.averages.heart === undefined);

  const daily = await tool(access, 'health_daily', { start_date: dates[10], end_date: dates[14] });
  check('daily returns the requested range', daily.data.days_with_data === 5 && daily.data.days[0].date === dates[10]);
  check('daily values match what the phone uploaded', JSON.stringify(daily.data.days[2].sleep) === JSON.stringify(syntheticDay(dates[12]).sleep));

  const sneaky = await tool(access, 'health_daily', { start_date: dates[10], end_date: dates[11], sections: ['heart', 'sleep'] });
  check('asking for an unshared section does not reveal it', sneaky.data.days.every((d) => d.heart === undefined && d.sleep !== undefined));

  const beyond = await tool(access, 'health_daily', { start_date: '2020-01-01', end_date: '2020-01-10' });
  check('a range with no data is empty, not an error', !beyond.isError && beyond.data.days_with_data === 0);
  check('over-long range is refused', (await tool(access, 'health_daily', { start_date: '2026-01-01', end_date: '2026-06-01' })).isError);
  check('impossible date is refused', (await tool(access, 'health_daily', { start_date: '2026-02-31', end_date: '2026-03-01' })).isError);

  const sleep = await tool(access, 'health_sleep', { start_date: first, end_date: last });
  check('sleep history covers all nights with averages', sleep.data.nights_with_data === 40 && sleep.data.averages.asleep_min.days === 40);

  const workouts = await tool(access, 'health_workouts', { start_date: first, end_date: last });
  const expected = dates.flatMap((d) => syntheticDay(d).workouts).length;
  check('workout history lists every workout', workouts.data.count === expected && expected > 0, { got: workouts.data.count, expected });

  check('bogus token is refused', (await mcp('nope', 'tools/list')).status === 401);

  const refreshed = await http('POST', `${BASE}/oauth/token`, { form: { grant_type: 'refresh_token', client_id: session.clientId, refresh_token: tokens.refresh_token } });
  const viaRefresh = await tool(refreshed.data.access_token, 'health_overview');
  check('data key survives a token refresh', refreshed.status === 200 && viaRefresh.data.latest_day.date === last, refreshed.data);
}

// --- a second connection with a different share ------------------------------------------
const heartOnly = (await connect(alice, 'Heart Only Client', ['heart'])).access_token;
{
  check('narrower connection gets fewer tools', JSON.stringify(await toolNames(heartOnly)) === JSON.stringify(['health_daily', 'health_overview']));
  const daily = await tool(heartOnly, 'health_daily', { start_date: dates[10], end_date: dates[10] });
  const day = daily.data.days[0];
  check('narrower connection sees only its section', day.heart.resting_hr_bpm > 0 && day.sleep === undefined && day.activity === undefined);
}

// --- writing: logging nutrition ------------------------------------------------------------
{
  check('a read-only connection has no write tool', !(await toolNames(access)).includes('log_nutrition'));
  const blocked = await tool(access, 'log_nutrition', { description: 'x', protein_g: 1, fat_g: 1, carbs_g: 1 });
  check('calling the write tool without permission fails', blocked.isError || blocked.reply?.error, blocked.text);
  check('unknown write permission is refused at approval', await (async () => {
    const s = await openAuthorizePage(session.clientId);
    await postBrowserKey(s);
    const r = await alice.call('POST', `/v1/pairings/${s.code}/approve`, { wrapped_key: { epk: 'a', nonce: 'b', ciphertext: 'c' }, key_id: 'k', sections: ['sleep'], write: ['everything'] });
    return r.status === 400;
  })());

  const writer = await connect(alice, 'Food Logger', ['nutrition'], ['nutrition']);
  check('write access is reflected in the granted scope', writer.scope.split(' ').sort().join(' ') === 'health:read health:write', writer.scope);
  const w = writer.access_token;
  check('a connection allowed to write gets the tool', (await toolNames(w)).includes('log_nutrition'));

  const logged = await tool(w, 'log_nutrition', { description: 'Beef noodle soup', protein_g: 32.26, fat_g: 18, carbs_g: 75, eaten_at: `${last}T12:30` });
  check('logging returns a queued entry with derived energy',
    logged.data.status === 'queued' && logged.data.logged.energy_kcal === Math.round(32.26 * 4 + 75 * 4 + 18 * 9) && logged.data.logged.energy_estimated === true && logged.data.logged.protein_g === 32.3, logged.text);
  const explicit = await tool(w, 'log_nutrition', { description: 'Protein shake', protein_g: 25, fat_g: 2, carbs_g: 5, energy_kcal: 150 });
  check('explicit energy is kept', explicit.data.logged.energy_kcal === 150 && explicit.data.logged.energy_estimated === false && explicit.data.logged.eaten_at === null);

  check('all-zero entry is refused', (await tool(w, 'log_nutrition', { description: 'air', protein_g: 0, fat_g: 0, carbs_g: 0 })).isError);
  check('absurd amount is refused', await (async () => { const r = await tool(w, 'log_nutrition', { description: 'x', protein_g: 5000, fat_g: 0, carbs_g: 0 }); return r.isError || !!r.reply?.error; })());
  check('impossible time is refused', (await tool(w, 'log_nutrition', { description: 'x', protein_g: 1, fat_g: 1, carbs_g: 1, eaten_at: '2026-02-31T25:00' })).isError);
  check('far-future time is refused', (await tool(w, 'log_nutrition', { description: 'x', protein_g: 1, fat_g: 1, carbs_g: 1, eaten_at: '2031-01-01T12:00' })).isError);

  const queued = await alice.pendingWrites();
  check('the phone receives and decrypts both entries, in order',
    queued.length === 2 && queued[0].body.description === 'Beef noodle soup' && queued[0].body.kind === 'nutrition' &&
    queued[0].body.eaten_at === `${last}T12:30` && queued[0].body.client_name === 'Food Logger' && queued[1].body.description === 'Protein shake', queued);
  check('queued writes need a session', (await http('GET', `${BASE}/v1/commands`)).status === 401);

  await alice.ackWrites([queued[0].id]);
  const remaining = await alice.pendingWrites();
  check('acknowledged entries leave the queue', remaining.length === 1 && remaining[0].id === queued[1].id);
  await alice.ackWrites([remaining[0].id]);

  // --- goals: set by the AI, read and edited by the phone ---
  const names = await toolNames(w);
  check('a writing connection can read and set goals', names.includes('get_nutrition_goals') && names.includes('set_nutrition_goals'));
  check('a connection without nutrition has no goal tools', !(await toolNames(access)).some((n) => n.includes('goals')));
  check('no goals to begin with', (await tool(w, 'get_nutrition_goals')).data.goals === null && (await alice.goals()) === null);

  const set = await tool(w, 'set_nutrition_goals', { energy_kcal: 2000.4, protein_g: 120 });
  check('setting goals saves them with the AI app\'s name',
    set.data.status === 'saved' && set.data.goals.energy_kcal === 2000 && set.data.goals.protein_g === 120 && set.data.goals.fat_g === null && set.data.goals.updated_by === 'Food Logger', set.text);
  await tool(w, 'set_nutrition_goals', { fat_g: 60 });
  const kept = (await tool(w, 'get_nutrition_goals')).data.goals;
  check('a partial change keeps the other targets', kept.energy_kcal === 2000 && kept.protein_g === 120 && kept.fat_g === 60 && kept.carbs_g === null, kept);
  await tool(w, 'set_nutrition_goals', { protein_g: null });
  check('null removes one target', (await tool(w, 'get_nutrition_goals')).data.goals.protein_g === null);

  const onPhone = await alice.goals();
  check('the phone decrypts the goals the AI set', onPhone.energy_kcal === 2000 && onPhone.fat_g === 60 && onPhone.protein_g === undefined && onPhone.updated_by === 'Food Logger', onPhone);
  await alice.putGoals({ v: 1, energy_kcal: 1800, protein_g: 110, updated_at: Math.floor(Date.now() / 1000), updated_by: 'You' });
  const edited = (await tool(w, 'get_nutrition_goals')).data.goals;
  check('the AI sees goals the user edited on the phone', edited.energy_kcal === 1800 && edited.protein_g === 110 && edited.fat_g === null && edited.updated_by === 'You', edited);
  check('the overview carries the goals', (await tool(w, 'health_overview')).data.nutrition_goals?.energy_kcal === 1800);

  check('an empty goal change is refused', (await tool(w, 'set_nutrition_goals', {})).isError);
  check('an absurd goal is refused', await (async () => { const r = await tool(w, 'set_nutrition_goals', { energy_kcal: 99999 }); return r.isError || !!r.reply?.error; })());
  check('goals need a session', (await http('GET', `${BASE}/v1/goals`)).status === 401);
  check('malformed goals upload is refused', (await alice.call('PUT', '/v1/goals', { key_id: 'k', nonce: 'AAAA', ciphertext: 'AAAA' })).status === 400);

  const list = await alice.connections();
  check('connection list shows which may write', list.find((c) => c.client_name === 'Food Logger')?.write.join() === 'nutrition', list);
  await alice.revoke(list.find((c) => c.client_name === 'Food Logger').id);
  check('a revoked connection can no longer log', (await mcp(w, 'tools/list')).status === 401);
}

// --- connection list and revoke ----------------------------------------------------------
{
  const list = await alice.connections();
  check('phone lists both connections with what they share',
    list.length === 2 && list.some((c) => c.client_name === 'Heart Only Client' && c.sections.join() === 'heart'), list);
  check('connections report when they were last used', list.every((c) => typeof c.last_used_at === 'number' && c.last_used_at > 0), list);
  await alice.revoke(list.find((c) => c.client_name === 'Heart Only Client').id);
  check('revoked connection stops working', (await mcp(heartOnly, 'tools/list')).status === 401);
  check('the other connection keeps working', (await mcp(access, 'tools/list')).status === 200);
  check('one connection left', (await alice.connections()).length === 1);
}

// --- declining ---------------------------------------------------------------------------
{
  const declined = await openAuthorizePage(session.clientId);
  await postBrowserKey(declined);
  await alice.deny(declined.code);
  const poll = (await http('GET', `${BASE}/pair/${declined.pairing}`)).data;
  check('page learns the phone declined', poll.status === 'denied' && poll.wrapped_key === null);
  const back = await submit(declined, { decision: 'deny' });
  check('declining redirects back with access_denied', back.status === 302 && back.headers.get('location').includes('error=access_denied'));
}

// --- a second user -----------------------------------------------------------------------
const bob = new Phone(BASE);
await bob.loginDev(SECRET, `bob-${RUN}`);
await bob.uploadDays([{ ...syntheticDay(last), activity: { steps: 111 } }]);
{
  const bobWriter = (await connect(bob, 'Bob Logger', ['nutrition'], ['nutrition'])).access_token;
  await tool(bobWriter, 'log_nutrition', { description: 'Bob lunch', protein_g: 10, fat_g: 10, carbs_g: 10 });
  check("one user's queued writes never reach another user's phone", (await alice.pendingWrites()).length === 0 && (await bob.pendingWrites()).length === 1);

  check("one user's goals are not another's", (await tool(bobWriter, 'get_nutrition_goals')).data.goals === null && (await bob.goals()) === null);

  const overview = await tool(access, 'health_overview');
  check("one user's connection never sees another user's data", overview.data.latest_day.activity.steps === syntheticDay(last).activity.steps);

  const aliceConnection = (await alice.connections())[0].id;
  await bob.call('DELETE', `/v1/connections/${aliceConnection}`);
  check("a user cannot revoke someone else's connection", (await mcp(access, 'tools/list')).status === 200);

  const bobAccess = (await connect(bob, 'Bob Client', ['activity'])).access_token;
  const bobView = await tool(bobAccess, 'health_overview');
  check('each connection reads its own user', bobView.data.latest_day.activity.steps === 111 && bobView.data.previous_days === null, bobView.text.slice(0, 200));

  // --- wrong key cannot read ---
  // Bob re-uploads under a new key, as after moving to a new phone.
  bob.dataKey = newDataKey();
  await bob.uploadDays([{ ...syntheticDay(last), activity: { steps: 222 } }]);
  const stale = await tool(bobAccess, 'health_overview');
  check('after a key change the old connection is told to reconnect', stale.isError && /connect again/.test(stale.text), stale.text);
  const fresh = (await connect(bob, 'Bob Client 2', ['activity'])).access_token;
  check('a new connection reads the re-encrypted data', (await tool(fresh, 'health_overview')).data.latest_day.activity.steps === 222);

  // --- deleting the account ---
  await bob.deleteAccount();
  check('deleting the account cuts off its connections', (await mcp(fresh, 'tools/list')).status === 401);
  check('deleting the account ends its session', (await bob.call('GET', '/v1/me')).status === 401);
  check('other accounts are untouched', (await alice.me()).days === 40 && (await mcp(access, 'tools/list')).status === 200);
}

// --- guessing codes is rate limited --------------------------------------------------------
{
  const guesser = new Phone(BASE);
  await guesser.loginDev(SECRET, `guesser-${RUN}`);
  const statuses = [];
  for (let i = 0; i < 40; i++) statuses.push((await guesser.call('GET', '/v1/pairings/AAAAAAAA')).status);
  check('pairing-code guessing gets rate limited', statuses.includes(429), [...new Set(statuses)]);
  await guesser.deleteAccount();
}

await alice.deleteAccount();
console.log(`\nAll ${passed} checks passed against ${BASE}`);
