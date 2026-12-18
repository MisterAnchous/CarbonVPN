// Pass the synthetic request produced by ReportContractTests as the only argument.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import worker from './worker.mjs';

const body = readFileSync(process.argv[2], 'utf8');
let stored = false;
const limit = { limit: async () => ({ success: true }) };
const env = { GLOBAL: limit, CLIENT: limit, DB: { prepare: () => ({ bind: () => ({ run: async () => { stored = true; return { success: true }; } }) }) } };
const response = await worker.fetch(new Request('https://example.test/v1/events', {
  method: 'POST', headers: { 'content-type': 'application/json' }, body
}), env);
assert.equal(response.status, 204);
assert.equal(response.headers.get('x-carbon-batch'), JSON.parse(body).batch);
assert.ok(stored);
console.log('Synthetic client request accepted by Worker');
