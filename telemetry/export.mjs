import { spawnSync } from 'node:child_process';
import { open, rename } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import { clientId, validEvent } from './worker.mjs';

export async function exportRows(id, query, output) {
  if (id && !clientId(id)) throw new Error('Неверный ID клиента');
  const filter = id ? ` AND client = '${id}'` : '';
  let cursor = 0;
  let count = 0;
  for (;;) {
    const rows = await query(
      `SELECT seq, client, received, payload FROM reports WHERE seq > ${cursor}${filter} ORDER BY seq LIMIT 200`
    );
    for (const row of rows) {
      const event = JSON.parse(row.payload);
      if (!Number.isSafeInteger(row.seq) || row.seq <= cursor || !Number.isSafeInteger(row.received)
          || !clientId(row.client) || (id && id !== row.client) || !validEvent(event)) {
        throw new Error('Неожиданный формат отчёта. Проверьте версию приёмника.');
      }
      const line = JSON.stringify({ client: row.client, received: row.received, event }) + '\n';
      await output.write(line);
      cursor = row.seq;
      count++;
    }
    if (rows.length < 200) return count;
  }
}

function queryD1(sql) {
  const result = spawnSync(process.execPath, [
    'node_modules/wrangler/bin/wrangler.js', 'd1', 'execute', 'carbonvpn-reports',
    '--remote', '--json', '--command', sql
  ], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, timeout: 90000 });
  if (result.status !== 0) throw new Error('Cloudflare D1 недоступна. Проверьте вход и соединение.');
  const response = JSON.parse(result.stdout)[0];
  if (!response?.success || !Array.isArray(response.results)) throw new Error('Ошибка чтения Cloudflare D1');
  return response.results;
}

async function main() {
  let id = process.argv[2];
  if (id === undefined) {
    const input = createInterface({ input: process.stdin, output: process.stdout });
    try { id = await input.question('Вставьте ID или нажмите Enter для всех отчётов > '); }
    finally { input.close(); }
  }
  id = id.trim().toUpperCase();
  if (id && !clientId(id)) throw new Error('Неверный ID клиента');
  const filename = `reports-${new Date().toISOString().replace(/[:.]/g, '-')}.jsonl`;
  const temp = filename + '.tmp';
  const file = await open(temp, 'wx');
  let count;
  try { count = await exportRows(id, queryD1, { write: line => file.writeFile(line) }); }
  finally { await file.close(); }
  await rename(temp, filename);
  console.log(`Выгружено событий — ${count}. Файл — ${filename}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error('Выгрузка не завершена.', error.message);
    process.exitCode = 1;
  });
}
