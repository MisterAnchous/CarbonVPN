import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { Writable } from 'node:stream';
import worker from './worker.mjs';
import { exportRows } from './export.mjs';

const event = {
  schema: 1, id: 'a'.repeat(32), session: 'b'.repeat(32), seq: 1, minute: 1, elapsedMs: 1,
  kind: 'Launch', area: 'None', failure: 'None', value: 0, screen: 'none', version: '1.2.3',
  windows: 1, arch: 'X64', dotnet: 8, webview: 1, memoryMb: 0, threads: 1,
  elevated: false, service: false, customFolder: false, bundled: false, mode: 'unknown',
  running: false, proxy: false, enabled: false, confirmed: false, direct: false, blocked: false,
  error: false, guardEnabled: false, guard: 'off', foreignVpn: false, adapters: 0, online: 0,
  wifi: false, ethernet: false, fakeIp: false, ipv6: false, hotspot: false, fragment: false,
  ech: false, mux: false, providerRules: false, profiles: 0, unreadable: 0, servers: 0,
  tunnels: 0, killSwitches: 0, warnings: 0
};
const client = '23456789ABCD';
const batch = { client, batch: 'c'.repeat(32), events: [event] };
function setup() {
  const db = new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8'));
  const DB = {
    prepare(sql) {
      const statement = db.prepare(sql);
      const run = (...args) => {
        statement.run(...args);
        return { success: true };
      };
      return { run, bind: (...args) => ({ run: () => run(...args) }) };
    }
  };
  const allowed = { limit: async () => ({ success: true }) };
  const env = { DB, GLOBAL: allowed, CLIENT: allowed };
  return { db, env };
}
const send = (env, body) => worker.fetch(new Request('https://example.test/v1/events', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }), env);
test('valid event, retry deduplication, forbidden field and write failure', async () => {
  const { db, env } = setup();
  assert.equal((await send(env, batch)).status, 204);
  assert.equal((await send(env, batch)).status, 204);
  assert.equal(db.prepare('SELECT count(*) AS n FROM reports').get().n, 1);
  assert.equal((await send(env, { ...batch, events: [{ ...event, ip: 'example' }] })).status, 400);
  assert.equal((await send(env, { ...batch, events: Array(21).fill(event) })).status, 400);
  env.DB.prepare = () => { throw Error('unavailable'); };
  assert.equal((await send(env, batch)).status, 503);
  db.close();
});
test('retention cleanup', async () => {
  const { db, env } = setup();
  await send(env, batch);
  db.prepare('UPDATE reports SET received = unixepoch() / 60 - 43200').run();
  await worker.scheduled({}, env);
  assert.equal(db.prepare('SELECT count(*) AS n FROM reports').get().n, 0);
  db.close();
});
test('no public reads, oversized batches, free text or writes over quota', async () => {
  const { db, env } = setup();
  const reply = await worker.fetch(new Request('https://example.test/v1/events'), env);
  assert.equal(reply.status, 404);
  const events = Array.from({ length: 20 }, (_, i) => ({ ...event, id: i.toString(16).padStart(32, '0') }));
  assert.equal((await send(env, { ...batch, events })).status, 204);
  assert.equal((await send(env, { ...batch, events: [...events, event] })).status, 400);
  assert.equal((await send(env, { ...batch, events: [{ ...event, screen: 'private' }] })).status, 400);
  assert.equal((await send(env, { ...batch, extra: 'x'.repeat(32768) })).status, 400);
  env.CLIENT = { limit: async () => ({ success: false }) };
  assert.equal((await send(env, batch)).status, 429);
  assert.equal(db.prepare('SELECT count(*) AS n FROM reports').get().n, 20);
  db.close();
});
test('export paginates, filters and emits JSONL', async () => {
  const { db } = setup();
  const insert = db.prepare('INSERT INTO reports(client,event_id,received,payload) VALUES(?,?,?,?)');
  for (let i = 0; i < 201; i++) insert.run(client, String(i), 123, JSON.stringify(event));
  insert.run('23456789ABCE', 'other', 123, JSON.stringify(event));
  let data = ''; let queries = 0;
  const output = new Writable({ write(chunk, _encoding, done) { data += chunk; done(); } });
  await exportRows(client, sql => { queries++; return db.prepare(sql).all(); }, output);
  assert.equal(queries, 2);
  assert.equal(data.trim().split('\n').length, 201);
  assert.deepEqual(JSON.parse(data.split('\n')[0]), { client, received: 123, event });
  await assert.rejects(exportRows("' OR 1=1 --", () => [], output));
  await assert.rejects(exportRows('', () => { throw Error('offline'); }, output), /offline/);
  db.close();
});
