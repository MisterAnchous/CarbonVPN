import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';

const languages = { ru: 'ru', en: 'en', 'zh-CN': 'zhCN' };
const cyrillic = /\p{Script=Cyrillic}/u;

function unwrap(node) {
  while (ts.isAsExpression(node) || ts.isParenthesizedExpression(node) || ts.isSatisfiesExpression(node)) {
    node = node.expression;
  }
  return node;
}

function declaration(file, name) {
  for (const statement of file.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const item of statement.declarationList.declarations) {
      if (item.name.getText() === name && item.initializer) return item.initializer;
    }
  }
  throw new Error(`Missing dictionary ${name} in ${file.fileName}`);
}

function entries(node, objects = false) {
  const obj = unwrap(node);
  if (!ts.isObjectLiteralExpression(obj)) throw new Error('Expected dictionary object literal');
  const result = new Map();
  for (const item of obj.properties) {
    if (!ts.isPropertyAssignment(item) || !(ts.isStringLiteralLike(item.name) || ts.isIdentifier(item.name))) {
      throw new Error(`Unsupported locale entry ${item.getText()}`);
    }
    const key = item.name.text;
    if (result.has(key)) throw new Error(`Duplicate locale key "${key}"`);
    const value = unwrap(item.initializer);
    if (!objects && !ts.isStringLiteralLike(value)) throw new Error(`Expected literal value for "${key}"`);
    result.set(key, objects ? entries(value) : value.text);
  }
  return result;
}

function checkDictionaries(dicts, scope, errors) {
  const base = dicts.get('ru');
  if (!base?.size) throw new Error(`Empty ${scope} base dictionary`);
  for (const lang of Object.keys(languages)) {
    const target = dicts.get(lang);
    if (!target) throw new Error(`Missing ${scope} dictionary for ${lang}`);
    for (const key of new Set([...base.keys(), ...target.keys()])) {
      const label = `${scope} ${lang} "${key}"`;
      if (!base.has(key)) errors.push(`Extra key ${label}`);
      else if (!target.has(key)) errors.push(`Missing key ${label}`);
      else {
        const value = target.get(key);
        if (!key.trim() || !value.trim()) errors.push(`Empty key or value ${label}`);
        const text = key === 'advanced.regionalDnsRu' ? value.replaceAll('.рф', '') : value;
        if (lang !== 'ru' && cyrillic.test(text)) errors.push(`Untranslated Cyrillic in ${label}`);
        const slots = (s) => (s.match(/\{\w+\}/g) ?? []).sort().join(',');
        if (/[{}]|%[sd]|\$\{/.test(value.replace(/(?<!\$)\{\w+\}/g, ''))) {
          errors.push(`Unsupported placeholder in ${label}`);
        }
        if (slots(value) !== slots(base.get(key))) errors.push(`Placeholder mismatch in ${label}`);
      }
    }
  }
  for (const lang of dicts.keys()) if (!Object.hasOwn(languages, lang)) errors.push(`Unknown language ${lang}`);
  return base;
}

// Exact input comparisons with provider names and diagnostic messages from the host.
function isInput(file, node) {
  if (file === 'ping.tsx' && node.text === 'Список серверов обновлён' &&
      ts.isArrayLiteralExpression(node.parent) && ts.isNewExpression(node.parent.parent) &&
      node.parent.parent.parent.name?.getText() === 'CATALOG_RELOAD_REASONS') return true;
  if (!ts.isCallExpression(node.parent) || node.parent.arguments[0] !== node) return false;
  const call = node.parent.expression.getText();
  if (file === 'utils/formatters.ts') return call === 'lower.includes';
  return file === 'components/DashboardView.tsx' &&
    ((call === 'warning.startsWith' && ['Режим LTE активен: выбранный узел', 'Выбранный адаптер '].includes(node.text)) ||
      (call === 'warning.endsWith' && node.text === 'используется автоопределение интерфейса.'));
}

export function validate(uiDir) {
  const src = path.join(uiDir, 'src');
  const config = ts.readConfigFile(path.join(uiDir, 'tsconfig.json'), ts.sys.readFile);
  if (config.error) throw new Error(config.error.messageText);
  const { fileNames, options } = ts.parseJsonConfigFileContent(config.config, ts.sys, uiDir);
  const program = ts.createProgram(fileNames, options);
  const checker = program.getTypeChecker();
  function locale(name, variable) {
    const file = program.getSourceFile(path.join(src, 'i18n', 'locales', name + '.ts'));
    if (!file) throw new Error(`Missing locale file ${name}`);
    if (file.parseDiagnostics.length) throw new Error(`Invalid locale syntax in ${name}`);
    return declaration(file, variable);
  }
  const errors = [];
  const dicts = new Map(Object.entries(languages).map(([name, v]) => [name, entries(locale(name, v))]));
  const keys = checkDictionaries(dicts, 'UI', errors);
  const reports = checkDictionaries(entries(locale('reports', 'words'), true), 'reports', errors);
  const checkedTypes = new Set();

  function checkKey(arg, where) {
    const node = unwrap(arg);
    if (ts.isConditionalExpression(node)) {
      checkKey(node.whenTrue, where);
      checkKey(node.whenFalse, where);
      return;
    }
    const type = checker.getTypeAtLocation(node);
    if (type.isUnion()) {
      if (checkedTypes.has(type)) return;
      checkedTypes.add(type);
    }
    for (const part of type.isUnion() ? type.types : [type]) {
      if (part.isStringLiteral()) {
        if (!keys.has(part.value)) errors.push(`Unknown translation key "${part.value}" in ${where}`);
      } else if (ts.isTemplateExpression(node)) {
        if (![...keys.keys()].some(k => k.startsWith(node.head.text) && k.endsWith(node.templateSpans.at(-1).literal.text))) {
          errors.push(`Unknown translation template in ${where}`);
        }
      } else {
        errors.push(`Unbounded translation key in ${where}`);
      }
    }
  }

  for (const file of program.getSourceFiles()) {
    const rel = path.relative(src, file.fileName).replaceAll('\\', '/');
    if (file.isDeclarationFile || rel.startsWith('../')) continue;
    const checkText = !rel.startsWith('i18n/') && rel !== 'mockState.ts';
    function visit(node) {
      const location = () => rel + ':' + (file.getLineAndCharacterOfPosition(node.getStart()).line + 1);
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
          ['t', 'translate'].includes(node.expression.text) && node.arguments.length) {
        checkKey(node.arguments[0], location());
      }
      if (checkText && (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node) || ts.isJsxText(node)) &&
          cyrillic.test(node.text) && !isInput(rel, node)) errors.push(`Untranslated Cyrillic in ${location()}`);
      ts.forEachChild(node, visit);
    }
    visit(file);
  }
  if (errors.length) throw new Error(errors.join('\n'));
  return keys.size + reports.size;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const count = validate(fileURLToPath(new URL('../', import.meta.url)));
    console.log(`i18n parity check OK: ${count} keys verified across ru, en, zh-CN.`);
  } catch (error) {
    console.error('i18n parity check FAILED:\n' + error.message);
    process.exitCode = 1;
  }
}
