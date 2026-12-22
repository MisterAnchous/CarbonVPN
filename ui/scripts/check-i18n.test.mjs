import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { validate } from './check-i18n.mjs';

test('UI, reports, typed calls and narrowly scoped host messages', t => {
  const ui = fs.mkdtempSync(path.join(os.tmpdir(), 'carbon-i18n-'));
  t.after(() => fs.rmSync(ui, { recursive: true, force: true }));
  function write(name, text) {
    const file = path.join(ui, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, 'utf8');
  }
  write('tsconfig.json', '{"compilerOptions":{"noLib":true},"include":["src"]}');
  const dir = 'src/i18n/locales/';
  write(dir + 'ru.ts', `export const ru = { 'x.ok': '{n} из {n}', label: "Текст" } as const;`);
  write(dir + 'en.ts', `export const en = { "x.ok": "{n} of {n}", label: "OK" };`);
  write(dir + 'zh-CN.ts', "export const zhCN = { 'x.ok': `{n}/{n}`, label: '好' };");
  write(dir + 'reports.ts', `export const words = { ru: {yes:'Да'}, en: {yes:'Yes'}, "zh-CN": {yes:"好"} };`);
  const component = 'src/utils/formatters.ts';
  write(component, `lower.includes('москва'); t("label"); translate('x.ok'); // пример`);
  assert.equal(validate(ui), 3);
  write(dir + 'en.ts', `export const en = { "x.ok": "{n}", label: 'Текст', "extra": 'unexpected' };`);
  write(dir + 'zh-CN.ts', `export const zhCN = { 'x.ok': "{a.b}", label: "%s", extra: "%d" };`);
  write(dir + 'reports.ts', `export const words = { ru: {yes:'Да'}, en: {}, "zh-CN": {yes:' '} };`);
  write(component, [
    "lower.includes('москва'); const ui = 'Посторонний текст';",
    't("noDouble"); translate(`noTemplate`); t(a ? "label" : "noConditional");',
    "declare const k: 'x.ok' | 'noDynamic'; t(k);",
    "declare const suffix: string; t(`nosuch.${suffix}`);",
  ].join('\n'));
  assert.throws(() => validate(ui), error => {
    for (const fragment of [
      'Placeholder mismatch in UI en', 'Extra key UI en', 'Untranslated Cyrillic in UI en',
      'Unsupported placeholder in UI zh-CN "x.ok"', 'Unsupported placeholder in UI zh-CN "label"',
      'Missing key reports en', 'Empty key or value reports zh-CN', 'Untranslated Cyrillic in utils/formatters.ts',
      'noDouble', 'noTemplate', 'noConditional', 'noDynamic', 'Unknown translation template',
    ]) assert.ok(error.message.includes(fragment), fragment + '\n' + error.message);
    return true;
  });
  write(dir + 'en.ts', `export const en = { label: 'A', "label": "B" };`);
  assert.throws(() => validate(ui), /Duplicate locale key/);
});
