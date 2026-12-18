// The same closed contract is used when exporting. No arbitrary text fields.
const integer = (max, min = 0) => n => Number.isSafeInteger(n) && n >= min && n <= max;
const flag = v => typeof v === 'boolean';
const oneOf = values => value => values.split(' ').includes(value);
const hex = v => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v);
export const clientId = v => typeof v === 'string' && /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{12}$/.test(v);
const count = integer(10000);
function matches(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === Object.keys(fields).length
    && Object.entries(fields).every(([key, check]) => Object.hasOwn(value, key) && check(value[key]));
}

const fields = {
  schema: n => n === 1,
  id: hex, session: hex, seq: integer(2147483647, 1),
  minute: integer(100000000), elapsedMs: integer(9007199254740991),
  kind: oneOf('Launch Enabled Exit Interrupted State Start Blocked Profiles CoreStart Route Ready StartFailed Stop CoreExit Network Suspend Resume UiOpen UiReady UiClose UiFailed BrowserExit RenderExit RenderHang WebFault PromiseFault UiStall DispatcherFault IpcFault IpcSlow Crash'),
  area: oneOf('None Connect Routing Import Settings Monitor Update Window Other'),
  failure: oneOf('None Timeout Cancelled Access Network IO Invalid State Other'),
  value: integer(2147483647, -2147483648),
  screen: oneOf('none dashboard tunnels radar settings'),
  version: v => typeof v === 'string' && /^[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$/.test(v),
  windows: integer(1000000), arch: oneOf('X64 Arm64 Other'), dotnet: integer(255),
  webview: integer(65535), memoryMb: integer(65536), threads: count,
  elevated: flag, service: flag, customFolder: flag, bundled: flag,
  mode: oneOf('tun proxy unknown'), running: flag, proxy: flag,
  enabled: flag, confirmed: flag, direct: flag, blocked: flag, error: flag,
  guardEnabled: flag, guard: oneOf('off connected locked checking error unknown'),
  foreignVpn: flag, adapters: count, online: count, wifi: flag, ethernet: flag,
  fakeIp: flag, ipv6: flag, hotspot: flag, fragment: flag, ech: flag, mux: flag,
  providerRules: flag, profiles: count, unreadable: count, servers: count,
  tunnels: count, killSwitches: count, warnings: count
};
export const validEvent = event => matches(event, fields);
const validBatch = body => matches(body, {
  client: clientId, batch: hex,
  events: rows => Array.isArray(rows) && rows.length > 0 && rows.length <= 20
    && rows.every(validEvent) && new Set(rows.map(r => r.id)).size === rows.length
});

const maxBytes = 32768;
async function readBody(request) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const data = new Uint8Array(maxBytes);
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, length)));
      if (value.length > maxBytes - length) { await reader.cancel(); return null; }
      data.set(value, length);
      length += value.length;
    }
  } catch { return null; }
}

const reply = (status, headers = {}) => new Response(null, { status, headers: { 'cache-control': 'no-store', ...headers } });
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/v1/events' || url.search || request.method !== 'POST') return reply(404);
    if (request.headers.get('content-type')?.split(';')[0] !== 'application/json') return reply(415);
    if (Number(request.headers.get('content-length')) > maxBytes) return reply(413);
    try {
      if (!(await env.GLOBAL.limit({ key: 'reports' })).success) return reply(429);
      const body = await readBody(request);
      if (!validBatch(body)) return reply(400);
      if (!(await env.CLIENT.limit({ key: body.client })).success) return reply(429);
      // One atomic statement, including retries after an acknowledgement was lost.
      const result = await env.DB.prepare(`
        INSERT INTO reports(client, event_id, received, payload)
        SELECT ?, json_extract(value, '$.id'), unixepoch() / 60, value
        FROM json_each(?) WHERE true ON CONFLICT(client, event_id) DO NOTHING
      `).bind(body.client, JSON.stringify(body.events)).run();
      return result.success ? reply(204, { 'x-carbon-batch': body.batch }) : reply(503);
    } catch { return reply(503); }
  },
  async scheduled(_event, env) {
    await env.DB.prepare('DELETE FROM reports WHERE received <= unixepoch() / 60 - 43200').run();
  }
};
