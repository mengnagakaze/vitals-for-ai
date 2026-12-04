#!/usr/bin/env node
// Stands in for the iOS app until it exists. State (session and data key) is kept in
// .phone-sim.json next to package.json; that file is test material and is gitignored.
//
//   node scripts/phone-sim.mjs login <base-url> [name]   sign in (asks for the dev secret)
//   node scripts/phone-sim.mjs upload [days]             encrypt and upload synthetic days (default 60)
//   node scripts/phone-sim.mjs status
//   node scripts/phone-sim.mjs pair <code> [sections]    approve a connection; sections comma-separated
//   node scripts/phone-sim.mjs pair <code> all nutrition   also let it log nutrition
//   node scripts/phone-sim.mjs writes                    show and acknowledge queued writes
//   node scripts/phone-sim.mjs deny <code>
//   node scripts/phone-sim.mjs connections
//   node scripts/phone-sim.mjs revoke <connection-id>
//   node scripts/phone-sim.mjs rotate-key [days]         new data key, re-upload, as a new phone would
//   node scripts/phone-sim.mjs delete-account

import { readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Phone, dataKeyId, lastDates, newDataKey, syntheticDay } from './lib.mjs';

const STATE_FILE = fileURLToPath(new URL('../.phone-sim.json', import.meta.url));
const ALL_SECTIONS = ['activity', 'heart', 'sleep', 'workouts', 'body', 'nutrition'];

const [command, ...args] = process.argv.slice(2);

function loadPhone() {
  if (!existsSync(STATE_FILE)) throw new Error('Not signed in. Run: node scripts/phone-sim.mjs login <base-url>');
  const state = JSON.parse(readFileSync(STATE_FILE, 'utf8'));
  return new Phone(state.base, state);
}

const save = (phone) => writeFileSync(STATE_FILE, JSON.stringify(phone.state(), null, 2), { mode: 0o600 });

/** Reads a secret without echoing it, so it stays out of the terminal scrollback. */
function askHidden(prompt) {
  if (process.env.HEALTH_DEV_SECRET) return Promise.resolve(process.env.HEALTH_DEV_SECRET);
  if (!process.stdin.isTTY) throw new Error('Set HEALTH_DEV_SECRET or run this in a terminal.');
  return new Promise((resolve) => {
    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    let value = '';
    const onData = (chunk) => {
      for (const char of chunk.toString('utf8')) {
        if (char === '\r' || char === '\n') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off('data', onData);
          process.stdout.write('\n');
          return resolve(value);
        }
        if (char === '\u0003') process.exit(130);
        if (char === '\u007f') value = value.slice(0, -1);
        else value += char;
      }
    };
    process.stdin.on('data', onData);
  });
}

const upload = async (phone, count) => {
  const dates = lastDates(count);
  await phone.uploadDays(dates.map(syntheticDay));
  console.log(`Uploaded ${dates.length} encrypted days (${dates[0]} to ${dates[dates.length - 1]}).`);
};

try {
  switch (command) {
    case 'login': {
      const [base, name = 'tester'] = args;
      if (!base) throw new Error('Usage: login <base-url> [name]');
      const previous = existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, 'utf8')) : {};
      // Keep the data key when signing in to the same server again, as a phone would.
      const phone = new Phone(base, previous.base === base.replace(/\/$/, '') ? { dataKey: previous.dataKey } : {});
      const userId = await phone.loginDev(await askHidden('Dev secret: '), name);
      save(phone);
      console.log(`Signed in as ${userId}. Data key id: ${await dataKeyId(phone.dataKey)}`);
      break;
    }
    case 'upload': {
      const phone = loadPhone();
      await upload(phone, Number(args[0] ?? 60));
      break;
    }
    case 'status': {
      const phone = loadPhone();
      console.log({ server: phone.base, local_key_id: await dataKeyId(phone.dataKey), ...(await phone.me()) });
      break;
    }
    case 'pair': {
      const phone = loadPhone();
      if (!args[0]) throw new Error('Usage: pair <code> [sections]');
      const sections = args[1] && args[1] !== 'all' ? args[1].split(',') : ALL_SECTIONS;
      const write = args[2] ? args[2].split(',') : [];
      const info = await phone.approve(args[0], sections, write);
      const who = info.client_domain ? `${info.client_name} (${info.client_domain})` : `${info.client_name} (unverified name)`;
      console.log(`Approved ${who}, sending access to ${info.redirect_host}. Shared: ${sections.join(', ')}`);
      break;
    }
    case 'writes': {
      const phone = loadPhone();
      const writes = await phone.pendingWrites();
      if (writes.length === 0) console.log('Nothing queued.');
      for (const w of writes) console.log(w.id, JSON.stringify(w.body));
      await phone.ackWrites(writes.map((w) => w.id));
      break;
    }
    case 'deny': {
      await loadPhone().deny(args[0]);
      console.log('Denied.');
      break;
    }
    case 'connections': {
      const list = await loadPhone().connections();
      if (list.length === 0) console.log('No connections.');
      for (const c of list) {
        console.log(`${c.id}  ${c.client_name}  [${c.sections.join(', ')}]  since ${new Date(c.created_at * 1000).toISOString()}`);
      }
      break;
    }
    case 'revoke': {
      await loadPhone().revoke(args[0]);
      console.log('Revoked.');
      break;
    }
    case 'rotate-key': {
      const phone = loadPhone();
      phone.dataKey = newDataKey();
      save(phone);
      await upload(phone, Number(args[0] ?? 60));
      console.log(`New data key id: ${await dataKeyId(phone.dataKey)}. Existing connections must connect again.`);
      break;
    }
    case 'delete-account': {
      await loadPhone().deleteAccount();
      rmSync(STATE_FILE);
      console.log('Account, data and connections deleted.');
      break;
    }
    default:
      console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 16).join('\n').replace(/^\/\/ ?/gm, ''));
  }
} catch (error) {
  console.error(`Error: ${error.message}`);
  process.exit(1);
}
