import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiDir = path.resolve(__dirname, '..');
const localesDir = path.join(uiDir, 'src', 'i18n', 'locales');

const localeFiles = {
  ru: path.join(localesDir, 'ru.ts'),
  en: path.join(localesDir, 'en.ts'),
  'zh-CN': path.join(localesDir, 'zh-CN.ts'),
};

function parseLocaleFile(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  const entries = new Map();
  const duplicates = [];

  // Match 'key': 'value' or multi-line 'key':\n 'value'
  const pairRegex = /'([^']+)'\s*:\s*\n?\s*'((?:\\.|[^'\\])*)'/g;
  let match;
  while ((match = pairRegex.exec(content)) !== null) {
    const [, key, rawValue] = match;
    if (entries.has(key)) {
      duplicates.push(key);
    }
    const unescaped = rawValue.replace(/\\'/g, "'").replace(/\\n/g, '\n').replace(/\\\\/g, '\\');
    entries.set(key, unescaped);
  }
  return { entries, duplicates };
}

function extractPlaceholders(value) {
  const found = new Set();
  const regex = /\{([a-zA-Z0-9_]+)\}/g;
  let m;
  while ((m = regex.exec(value)) !== null) {
    found.add(m[1]);
  }
  return [...found].sort();
}

const errors = [];
const parsed = {};

for (const [lang, filePath] of Object.entries(localeFiles)) {
  if (!fs.existsSync(filePath)) {
    errors.push(`Missing locale file: ${filePath}`);
    continue;
  }
  const res = parseLocaleFile(filePath);
  parsed[lang] = res.entries;
  if (res.entries.size === 0) {
    errors.push(`Locale "${lang}" parsed 0 keys.`);
  }
  if (res.duplicates.length > 0) {
    errors.push(`Locale "${lang}" has duplicate keys: ${res.duplicates.join(', ')}`);
  }
  for (const [k, v] of res.entries) {
    if (!v.trim()) {
      errors.push(`Locale "${lang}" has empty value for key "${k}"`);
    }
  }
}

const baseKeys = [...(parsed.ru?.keys() ?? [])].sort();
for (const lang of ['en', 'zh-CN']) {
  const target = parsed[lang];
  if (!target) continue;
  const targetKeys = [...target.keys()].sort();
  const missing = baseKeys.filter((k) => !target.has(k));
  const extra = targetKeys.filter((k) => !parsed.ru.has(k));

  if (missing.length > 0) {
    errors.push(`Locale "${lang}" is missing ${missing.length} keys: ${missing.slice(0, 10).join(', ')}`);
  }
  if (extra.length > 0) {
    errors.push(`Locale "${lang}" has ${extra.length} extra keys: ${extra.slice(0, 10).join(', ')}`);
  }

  for (const key of baseKeys) {
    if (!target.has(key)) continue;
    const ruPlaceholders = extractPlaceholders(parsed.ru.get(key));
    const langPlaceholders = extractPlaceholders(target.get(key));
    if (ruPlaceholders.join(',') !== langPlaceholders.join(',')) {
      errors.push(
        `Placeholder mismatch for "${key}" in "${lang}": expected [${ruPlaceholders.join(', ')}], got [${langPlaceholders.join(', ')}]`,
      );
    }
  }
}

// Verify all t('...') / translate('...') calls in ui/src point to valid keys
function walk(dir, out = []) {
  for (const item of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, item.name);
    if (item.isDirectory()) walk(full, out);
    else if (/\.(ts|tsx)$/.test(item.name)) out.push(full);
  }
  return out;
}

const srcFiles = walk(path.join(uiDir, 'src'));
const keyCallRegex = /\b(?:t|translate)\(\s*'([^']+)'/g;
const cyrillicRegex = /[\u0400-\u04FF]/;
const cyrillicAllowList = new Map([
  ['src/utils/formatters.ts', (line) => line.includes('lower.includes(')],
  ['src/demoActions.ts', (line) => line.includes('мост|bridge|авто|auto|balancer|балансир')],
  ['src/ping.tsx', (line) => line.includes('Список серверов обновлён')],
  [
    'src/components/DashboardView.tsx',
    (line) =>
      line.includes('Режим LTE активен: выбранный узел') ||
      line.includes('Выбранный адаптер '),
  ],
]);

for (const file of srcFiles) {
  const rel = path.relative(uiDir, file).replace(/\\/g, '/');
  const content = fs.readFileSync(file, 'utf8');
  let m;
  while ((m = keyCallRegex.exec(content)) !== null) {
    if (!parsed.ru.has(m[1])) {
      errors.push(`Unknown translation key "${m[1]}" referenced in ${rel}`);
    }
  }
  if (!rel.startsWith('src/i18n/') && rel !== 'src/mockState.ts') {
    const allowLine = cyrillicAllowList.get(rel);
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!cyrillicRegex.test(line)) continue;
      if (line.trim().startsWith('//')) continue;
      if (allowLine && allowLine(line)) continue;
      errors.push(`Unexpected untranslated Cyrillic in ${rel}:${i + 1}: ${line.trim().slice(0, 80)}`);
    }
  }
}

if (errors.length > 0) {
  console.error('i18n parity check FAILED:');
  for (const err of errors) console.error(' - ' + err);
  process.exit(1);
}

console.log(`i18n parity check OK: ${baseKeys.length} keys verified across ru, en, zh-CN.`);
