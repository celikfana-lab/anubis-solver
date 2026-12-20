'use strict';

const vscode = require('vscode');
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const HASS_LANG = 'hass';
const SOURCE = 'hassasm';

// Kept in sync with the encoder table in ../hass_tables.inc.
const MNEMONICS = [
  'ATOM', 'ATOMG', 'ATOMS', 'B2R', 'BAR', 'BMMA', 'BMOV', 'BMSK', 'BPT',
  'BRA', 'BREAK', 'BREV', 'BRX', 'BRXU', 'BSSY', 'BSYNC', 'CALL', 'CCTL',
  'CS2R', 'DADD', 'DEPBAR', 'DFMA', 'DMUL', 'DSETP', 'ERRBAR', 'EXIT', 'F2F',
  'F2I', 'FADD', 'FCHK', 'FFMA', 'FLO', 'FMNMX', 'FMUL', 'FRND', 'FSEL',
  'FSET', 'FSETP', 'FSWZADD', 'HADD2', 'HFMA2', 'HMMA', 'HMUL2', 'HSET2',
  'HSETP2', 'I2F', 'I2I', 'I2IP', 'IABS', 'IADD3', 'IDP', 'IMAD', 'IMMA',
  'IMNMX', 'ISETP', 'LD', 'LDC', 'LDG', 'LDL', 'LDS', 'LDSM', 'LEA', 'LEPC',
  'LOP3', 'MATCH', 'MEMBAR', 'MOV', 'MOVM', 'MUFU', 'NANOSLEEP', 'NOP', 'P2R',
  'PLOP3', 'POPC', 'PRMT', 'QSPC', 'R2P', 'R2UR', 'RED', 'RET', 'S2R', 'S2UR',
  'SEL', 'SGXT', 'SHF', 'SHFL', 'ST', 'STG', 'STL', 'STS', 'SULD', 'SUST',
  'TEX', 'TLD', 'TLD4', 'TXD', 'TXQ', 'UBREV', 'UFLO', 'UIADD3', 'UIMAD',
  'UISETP', 'ULDC', 'ULEA', 'ULOP3', 'UMOV', 'UP2UR', 'UPLOP3', 'UPOPC',
  'UPRMT', 'USEL', 'USGXT', 'USHF', 'VABSDIFF4', 'VOTE', 'VOTEU', 'WARPSYNC',
  'YIELD'
];
const MNEMONIC_SET = new Set(MNEMONICS);

const SPECIAL_REGISTERS = [
  'SR_CLOCKLO', 'SR_CTAID.X', 'SR_CTAID.Y', 'SR_CTAID.Z', 'SR_EQMASK',
  'SR_GEMASK', 'SR_GLOBALTIMERLO', 'SR_GTMASK', 'SR_LANEID', 'SR_LEMASK',
  'SR_LTMASK', 'SR_PM0', 'SR_PM1', 'SR_PM2', 'SR_PM3', 'SR_TID.X',
  'SR_TID.Y', 'SR_TID.Z', 'SR_VIRTID', 'SR_VIRTUALSMID'
];

const COMMON_MODIFIERS = [
  'AND', 'CTA', 'CONSTANT', 'E', 'EQ', 'F16', 'F32', 'F64', 'FTZ', 'GE', 'GPU',
  'GT', 'HI', 'L', 'LE', 'LO', 'LT', 'LUT', 'MOV', 'NE', 'R', 'RM', 'RN', 'RP',
  'RZ', 'S16', 'S32', 'S64', 'S8', 'STRONG', 'SYS', 'U', 'U16', 'U32', 'U64',
  'U8', 'WIDE', '128', '64', 'reuse'
];

const DIRECTIVES = [
  { label: '.kernel', insert: '.kernel ', detail: 'Kernel entry symbol name' },
  { label: '.regs', insert: '.regs ', detail: 'Declared register count (SM75 needs highest GPR + 3)' },
  { label: '.param', insert: '.param ', detail: 'Kernel parameter size in bytes (multiple of 4)' }
];

const DIRECTIVE_HELP = {
  '.kernel': '**`.kernel NAME`**\n\nSets the kernel entry symbol name. Required once per HASS file.',
  '.regs': '**`.regs N`**\n\nDeclares the register count. On SM75 this must be at least the highest GPR used + 3. Omit it to let the assembler compute that value.',
  '.param': '**`.param SIZE`**\n\nAdds a kernel parameter of `SIZE` bytes (multiple of 4). Parameters start at `c[0x0][0x160]`. Several sizes may be comma-separated.'
};

const CONTROL_HELP = [
  '**HASS control code**',
  '',
  '`[B<wait6>:R<read>:W<write>:<Y|->:S<stall>]`',
  '',
  '- `B`: wait mask; a digit at position 0..5 waits on that scoreboard (e.g. `B-1----` waits on barrier 1).',
  '- `R`: read barrier `-` (none) or `0`..`5`.',
  '- `W`: write barrier `-` (none) or `0`..`5`.',
  '- `Y`: yield enabled; `-`: no yield.',
  '- `S`: stall `00`..`15`.',
  '',
  'If omitted, the default is `[B------:R-:W-:-:S11]`.'
].join('\n');

let diagnostics;
let outputChannel;
let nextRunId = 0;
const runSeq = new Map();
const timers = new Map();
const running = new Map();
const warnedMissing = new Set();

function isHassExtension(fileName) {
  return /\.(s|hass)$/i.test(fileName || '');
}

function looksLikeHass(doc) {
  if (!doc) return false;
  const text = doc.getText().slice(0, 8192);
  return /^[ \t]*\.kernel\b/m.test(text);
}

function isHassDocument(doc) {
  if (!doc) return false;
  if (doc.languageId === HASS_LANG) return true;
  return isHassExtension(doc.fileName) && looksLikeHass(doc);
}

function isExecutableFile(p) {
  try {
    if (!p) return false;
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    if (process.platform !== 'win32') fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findOnPath(name) {
  if (!name) return null;
  if (path.isAbsolute(name) || name.includes('/') || name.includes('\\')) {
    const p = path.resolve(name);
    return isExecutableFile(p) ? p : null;
  }
  const pathEnv = process.env.PATH || '';
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const names = process.platform === 'win32'
    ? [name, name + '.exe', name + '.cmd', name + '.bat']
    : [name];
  for (const dir of dirs) {
    for (const candidateName of names) {
      const candidate = path.join(dir, candidateName);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}

function resolveAssembler(doc) {
  const cfg = vscode.workspace.getConfiguration('hass', doc ? doc.uri : undefined);
  const configured = String(cfg.get('assemblerPath') || '').trim();
  const exeName = process.platform === 'win32' ? 'hassasm.exe' : 'hassasm';

  if (configured) {
    let p = configured;
    if (p.startsWith('~')) p = path.join(os.homedir(), p.slice(1));
    if (path.isAbsolute(p)) {
      if (isExecutableFile(p)) return p;
      if (process.platform === 'win32' && isExecutableFile(p + '.exe')) return p + '.exe';
      return null;
    }
    if (p.includes('/') || p.includes('\\')) {
      const candidates = [];
      const folder = doc ? vscode.workspace.getWorkspaceFolder(doc.uri) : undefined;
      if (folder) candidates.push(path.resolve(folder.uri.fsPath, p));
      for (const wf of vscode.workspace.workspaceFolders || []) {
        candidates.push(path.resolve(wf.uri.fsPath, p));
      }
      for (const c of candidates) if (isExecutableFile(c)) return c;
      if (process.platform === 'win32') {
        for (const c of candidates) if (isExecutableFile(c + '.exe')) return c + '.exe';
      }
      return null;
    }
    return findOnPath(p) || (process.platform === 'win32' ? findOnPath(p + '.exe') : null);
  }

  const candidates = [
    path.resolve(__dirname, '..', exeName),
    path.resolve(__dirname, '..', 'hassasm')
  ];
  for (const folder of vscode.workspace.workspaceFolders || []) {
    const root = folder.uri.fsPath;
    candidates.push(path.join(root, 'sassasm', exeName));
    candidates.push(path.join(root, 'sassasm', 'hassasm'));
    candidates.push(path.join(root, exeName));
    candidates.push(path.join(root, 'hassasm'));
  }
  for (const c of candidates) if (isExecutableFile(c)) return c;
  return findOnPath(exeName);
}

function makeDiagnostic(doc, line, message) {
  const text = String(message || 'HASS error');
  let range;
  try {
    const lineCount = Math.max(1, doc.lineCount);
    const lineIndex = Math.max(0, Math.min(Number.isFinite(line) ? line : 0, lineCount - 1));
    range = doc.lineAt(lineIndex).range;
  } catch {
    range = new vscode.Range(0, 0, 0, 0);
  }
  const diag = new vscode.Diagnostic(range, text, vscode.DiagnosticSeverity.Error);
  diag.source = SOURCE;
  return diag;
}

function parseAssemblerErrors(text) {
  const errors = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    let m = /^(.*?):(\d+): error: (.*)$/.exec(line);
    if (m) {
      errors.push({ line: Math.max(0, parseInt(m[2], 10) - 1), message: m[3] });
      continue;
    }
    m = /^(.*?): error: (.*)$/.exec(line);
    if (m) {
      errors.push({ line: 0, message: m[2] });
    }
  }
  return errors;
}

function applyDiagnostics(doc, errors, fallback) {
  const list = [];
  for (const err of errors) {
    list.push(makeDiagnostic(doc, err.line, err.message));
  }
  if (list.length === 0 && fallback) {
    list.push(makeDiagnostic(doc, 0, fallback));
  }
  diagnostics.set(doc.uri, list);
}

function reportMissingAssembler(doc, showPopup) {
  const message = 'hassasm executable not found. Build it with "make" in sassasm/ or set "hass.assemblerPath".';
  try {
    diagnostics.set(doc.uri, [makeDiagnostic(doc, 0, message)]);
  } catch {
    // Ignore a diagnostic update if the document has already gone away.
  }
  if (showPopup || !warnedMissing.has('missing')) {
    warnedMissing.add('missing');
    vscode.window.showWarningMessage('HASS: ' + message);
  }
}

function runCheck(doc, showResult) {
  if (!doc || doc.isClosed) return;
  if (!isHassDocument(doc)) {
    diagnostics.delete(doc.uri);
    return;
  }

  const key = doc.uri.toString();
  const seq = ++nextRunId;
  runSeq.set(key, seq);

  const previous = running.get(key);
  if (previous) {
    try { previous.proc.kill(); } catch { /* ignore */ }
  }

  const assembler = resolveAssembler(doc);
  if (!assembler) {
    reportMissingAssembler(doc, showResult);
    return;
  }

  let file = doc.fileName;
  let tempFile = null;
  if (doc.isUntitled || doc.isDirty || !file || !fs.existsSync(file)) {
    try {
      tempFile = path.join(
        os.tmpdir(),
        `hass-check-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.s`
      );
      fs.writeFileSync(tempFile, doc.getText(), 'utf8');
      file = tempFile;
    } catch (e) {
      diagnostics.set(doc.uri, [makeDiagnostic(doc, 0, `Could not create temporary HASS file: ${e.message}`)]);
      return;
    }
  }

  let child;
  try {
    child = cp.spawn(assembler, ['--check', file], { windowsHide: true });
  } catch (e) {
    if (tempFile) {
      try { fs.unlinkSync(tempFile); } catch { /* ignore */ }
    }
    const message = `Failed to start hassasm: ${e.message}`;
    diagnostics.set(doc.uri, [makeDiagnostic(doc, 0, message)]);
    if (showResult) vscode.window.showErrorMessage('HASS: ' + message);
    return;
  }

  running.set(key, { proc: child, tempFile });
  let stdout = '';
  let stderr = '';
  let finished = false;
  let timeout = null;

  const cleanup = () => {
    if (timeout) {
      clearTimeout(timeout);
      timeout = null;
    }
    if (tempFile) {
      try { fs.unlinkSync(tempFile); } catch { /* ignore */ }
    }
  };

  const isCurrent = () => runSeq.get(key) === seq;

  const finish = (code, signal, spawnError) => {
    if (finished) return;
    finished = true;
    cleanup();
    const active = running.get(key);
    if (active && active.proc === child) running.delete(key);
    if (!isCurrent()) return;

    if (spawnError) {
      const message = `Failed to run hassasm (${assembler}): ${spawnError.message}. Build it with "make" in sassasm/ or set "hass.assemblerPath".`;
      diagnostics.set(doc.uri, [makeDiagnostic(doc, 0, message)]);
      if (showResult) vscode.window.showErrorMessage('HASS: ' + message);
      return;
    }

    const errors = parseAssemblerErrors(stderr + '\n' + stdout);
    if (code === 0 && errors.length === 0) {
      diagnostics.set(doc.uri, []);
      if (showResult) vscode.window.showInformationMessage('HASS: no problems found.');
      return;
    }

    let fallback = null;
    if (errors.length === 0) {
      const raw = (stderr || stdout).trim();
      fallback = raw || `hassasm --check exited with code ${code}${signal ? ` (${signal})` : ''}`;
    }
    applyDiagnostics(doc, errors, fallback);
    if (showResult) vscode.window.showErrorMessage('HASS: problems were found — see the Problems panel.');
  };

  child.stdout.on('data', (d) => { stdout += d.toString(); });
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  child.on('error', (err) => finish(null, null, err));
  child.on('close', (code, signal) => finish(code, signal, null));
  timeout = setTimeout(() => {
    try { child.kill(); } catch { /* ignore */ }
    stderr += '\nhassasm --check timed out after 10 seconds';
  }, 10000);
}

function scheduleCheck(doc, delay) {
  if (!doc || doc.isClosed || !isHassDocument(doc)) return;
  const key = doc.uri.toString();
  const old = timers.get(key);
  if (old) clearTimeout(old);
  const timer = setTimeout(() => {
    timers.delete(key);
    runCheck(doc, false);
  }, Math.max(0, delay));
  timers.set(key, timer);
}

async function maybeAutoLanguage(doc) {
  if (!doc || doc.isClosed) return doc;
  if (doc.languageId === HASS_LANG) return doc;
  if (!isHassExtension(doc.fileName)) return doc;
  const cfg = vscode.workspace.getConfiguration('hass', doc.uri);
  if (!cfg.get('autoSetLanguage', true)) return doc;
  if (!looksLikeHass(doc)) return doc;
  try {
    const updated = await vscode.languages.setTextDocumentLanguage(doc, HASS_LANG);
    return updated || doc;
  } catch {
    return doc;
  }
}

function handleDocumentActivity(doc, delay) {
  if (!doc) return;
  maybeAutoLanguage(doc).then((updated) => {
    if (isHassDocument(updated)) {
      scheduleCheck(updated, delay);
    } else {
      diagnostics.delete(updated.uri);
    }
  });
}

function directiveCompletionItems() {
  return DIRECTIVES.map((d) => {
    const item = new vscode.CompletionItem(d.label, vscode.CompletionItemKind.Keyword);
    item.insertText = d.insert;
    item.detail = d.detail;
    item.documentation = DIRECTIVE_HELP[d.label] || '';
    return item;
  });
}

function predicateCompletionItems() {
  const names = ['@P0', '@!P0', '@P1', '@!P1', '@P2', '@!P2', '@P3', '@!P3',
    '@PT', '@!PT', '@UP0', '@!UP0', '@UP1', '@!UP1', '@UPT', '@!UPT'];
  return names.map((label) => new vscode.CompletionItem(label, vscode.CompletionItemKind.Variable));
}

function registerCompletionItems(prefix) {
  const items = [];
  const add = (label, kind, detail) => {
    const item = new vscode.CompletionItem(label, kind);
    if (detail) item.detail = detail;
    items.push(item);
  };
  const gp = vscode.CompletionItemKind.Variable;
  if (prefix.startsWith('UR')) {
    for (let i = 0; i < 64; i++) add(`UR${i}`, gp, 'uniform register');
    add('URZ', vscode.CompletionItemKind.Constant, 'uniform zero register');
  } else if (prefix.startsWith('UP')) {
    for (let i = 0; i < 8; i++) add(`UP${i}`, gp, 'uniform predicate');
    add('UPT', vscode.CompletionItemKind.Constant, 'uniform true predicate');
  } else if (prefix.startsWith('R')) {
    for (let i = 0; i < 64; i++) add(`R${i}`, gp, 'general-purpose register');
    add('RZ', vscode.CompletionItemKind.Constant, 'zero register');
  } else if (prefix.startsWith('SBSET')) {
    for (const v of [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63]) add(`SBSET${v}`, gp, 'scoreboard set');
  } else if (prefix.startsWith('SR')) {
    for (const sr of SPECIAL_REGISTERS) add(sr, vscode.CompletionItemKind.Constant, 'special register');
  } else if (prefix.startsWith('SB')) {
    for (let i = 0; i < 6; i++) add(`SB${i}`, gp, 'scoreboard');
  } else if (prefix.startsWith('P')) {
    for (let i = 0; i < 8; i++) add(`P${i}`, gp, 'predicate');
    add('PT', vscode.CompletionItemKind.Constant, 'true predicate');
  } else if (prefix.startsWith('B')) {
    for (let i = 0; i < 16; i++) add(`B${i}`, gp, 'barrier');
  }
  return items;
}

function controlCompletionItems(document, position) {
  const line = document.lineAt(position.line).text;
  const nextChar = position.character < line.length ? line.charAt(position.character) : '';
  const suffix = nextChar === ']' ? '' : ']';
  const templates = [
    { label: '[B------:R-:W-:-:S11]', snippet: 'B${1:------}:R${2:-}:W${3:-}:${4:-}:S${5:11}', detail: 'default: no yield, stall 11' },
    { label: '[B------:R-:W-:Y:S15]', snippet: 'B${1:------}:R${2:-}:W${3:-}:${4:Y}:S${5:15}', detail: 'yield enabled, stall 15' },
    { label: '[B0-----:R-:W0:-:S06]', snippet: 'B${1:0}-----:R${2:-}:W${3:0}:${4:-}:S${5:06}', detail: 'wait barrier 0 / write barrier 0' },
    { label: '[B-1----:R-:W-:-:S11]', snippet: 'B${1:-}1----:R${2:-}:W${3:-}:${4:-}:S${5:11}', detail: 'wait barrier 1' }
  ];
  return templates.map((t) => {
    const item = new vscode.CompletionItem(t.label, vscode.CompletionItemKind.Snippet);
    item.insertText = new vscode.SnippetString(t.snippet + suffix);
    item.detail = t.detail;
    return item;
  });
}

function mnemonicCompletionItems() {
  return MNEMONICS.map((m) => {
    const item = new vscode.CompletionItem(m, vscode.CompletionItemKind.Keyword);
    item.detail = 'SM75 SASS instruction';
    item.documentation = 'Run "HASS: Check Current File" or save to validate modifiers and operands with hassasm.';
    return item;
  });
}

function labelCompletionItems(document) {
  const labels = new Set();
  const text = document.getText();
  const re = /^[ \t]*([A-Za-z_.$@][A-Za-z0-9_.$@]*):/gm;
  let m;
  while ((m = re.exec(text)) !== null) labels.add(m[1]);
  return Array.from(labels).map((name) => {
    const item = new vscode.CompletionItem(name, vscode.CompletionItemKind.Reference);
    item.detail = 'label';
    return item;
  });
}

function modifierCompletionItems(tokenBeforeDot) {
  return COMMON_MODIFIERS.map((mod) => {
    const full = tokenBeforeDot + '.' + mod;
    const item = new vscode.CompletionItem('.' + mod, vscode.CompletionItemKind.Property);
    item.insertText = full;
    item.filterText = full;
    item.detail = 'instruction modifier';
    return item;
  });
}

const completionProvider = {
  provideCompletionItems(document, position) {
    const line = document.lineAt(position.line).text;
    const before = line.slice(0, position.character);
    if (before.includes('//') || before.includes('#')) return [];

    const trimmed = before.trimStart();

    // Backtick label reference: complete labels defined in this document.
    const labelMatch = /`(\(?)[A-Za-z0-9_.$@]*$/.exec(before);
    if (labelMatch) {
      const needsParen = labelMatch[1] === '(';
      const items = labelCompletionItems(document);
      for (const item of items) {
        item.insertText = item.label + (needsParen ? ')' : '');
      }
      return items;
    }

    // Inside an open control code at the start of a line.
    if (trimmed.startsWith('[') && before.lastIndexOf('[') > before.lastIndexOf(']')) {
      return controlCompletionItems(document, position);
    }

    // A line that already has a directive and its argument.
    if (/^\s*\.(kernel|regs|param)\b/.test(before)) return [];

    // A bare directive prefix, e.g. ".ke".
    if (/^\s*\.(?:[A-Za-z0-9_]*)$/.test(before)) {
      return directiveCompletionItems();
    }

    // A predicate at line start or after whitespace.
    if (/(^|\s)@[!A-Za-z0-9_]*$/.test(before)) {
      return predicateCompletionItems();
    }

    // A modifier after a known mnemonic, e.g. IMAD.W or IMAD.WIDE.U.
    const tokenMatch = /([A-Za-z][A-Za-z0-9_.]*)$/.exec(before);
    if (tokenMatch && tokenMatch[1].includes('.')) {
      const token = tokenMatch[1];
      const lastDot = token.lastIndexOf('.');
      const base = token.slice(0, lastDot).split('.')[0];
      if (MNEMONIC_SET.has(base)) {
        return modifierCompletionItems(token.slice(0, lastDot));
      }
    }

    // Registers and scoreboards after they have started.
    const wordMatch = /([A-Za-z0-9_]+)$/.exec(before);
    const prefix = wordMatch ? wordMatch[1] : '';
    if (/^(?:R|UR|UP|P|B|SB|SBSET|SR)/.test(prefix)) {
      return registerCompletionItems(prefix);
    }

    // Otherwise offer mnemonics and directives.
    return mnemonicCompletionItems().concat(directiveCompletionItems());
  }
};

const documentSymbolProvider = {
  provideDocumentSymbols(document) {
    const symbols = [];
    for (let i = 0; i < document.lineCount; i++) {
      const line = document.lineAt(i);
      const text = line.text;
      let m = /^\s*\.kernel\s+([A-Za-z_][A-Za-z0-9_.$@]*)/.exec(text);
      if (m) {
        const sym = new vscode.DocumentSymbol(
          m[1],
          'kernel',
          vscode.SymbolKind.Function,
          line.range,
          line.range
        );
        symbols.push(sym);
        continue;
      }
      m = /^\s*([A-Za-z_.$@][A-Za-z0-9_.$@]*):/.exec(text);
      if (m) {
        const sym = new vscode.DocumentSymbol(
          m[1],
          'label',
          vscode.SymbolKind.Key,
          line.range,
          line.range
        );
        symbols.push(sym);
      }
    }
    return symbols;
  }
};

const hoverProvider = {
  provideHover(document, position) {
    const line = document.lineAt(position.line).text;

    const ctrl = /^(\s*)(\[B[0-5-]{6}:[^\]]*\])/.exec(line);
    if (ctrl) {
      const start = ctrl[1].length;
      const end = start + ctrl[2].length;
      if (position.character >= start && position.character <= end) {
        return new vscode.Hover(CONTROL_HELP);
      }
    }

    for (const name of Object.keys(DIRECTIVE_HELP)) {
      let idx = line.indexOf(name);
      while (idx >= 0) {
        const end = idx + name.length;
        if (position.character >= idx && position.character <= end) {
          return new vscode.Hover(DIRECTIVE_HELP[name]);
        }
        idx = line.indexOf(name, end);
      }
    }

    const wordRange = document.getWordRangeAtPosition(position, /[A-Za-z][A-Za-z0-9_]*/);
    if (wordRange) {
      const word = document.getText(wordRange);
      if (MNEMONIC_SET.has(word)) {
        const md = new vscode.MarkdownString();
        md.appendMarkdown('**`' + word + '`** — SM75 SASS instruction.\n\n');
        md.appendMarkdown('The HASS checker validates operand and modifier forms with `hassasm --check`.');
        return new vscode.Hover(md, wordRange);
      }
    }
    return undefined;
  }
};

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection('hass');
  outputChannel = vscode.window.createOutputChannel('HASS');
  context.subscriptions.push(diagnostics, outputChannel);

  context.subscriptions.push(
    vscode.languages.registerCompletionItemProvider(
      { language: HASS_LANG },
      completionProvider,
      '.', '@', '[', '`'
    ),
    vscode.languages.registerDocumentSymbolProvider(
      { language: HASS_LANG },
      documentSymbolProvider
    ),
    vscode.languages.registerHoverProvider(
      { language: HASS_LANG },
      hoverProvider
    )
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('hass.checkFile', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('HASS: no active editor.');
        return;
      }
      const doc = await maybeAutoLanguage(editor.document);
      if (!isHassDocument(doc)) {
        vscode.window.showWarningMessage('HASS: the current file is not recognized as HASS (use a .s file with a .kernel directive).');
        return;
      }
      runCheck(doc, true);
    }),

    vscode.commands.registerCommand('hass.assembleFile', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('HASS: no active editor.');
        return;
      }
      const doc = await maybeAutoLanguage(editor.document);
      if (!isHassDocument(doc)) {
        vscode.window.showWarningMessage('HASS: the current file is not recognized as HASS.');
        return;
      }
      if (doc.isUntitled || !doc.fileName || !isHassExtension(doc.fileName)) {
        vscode.window.showWarningMessage('HASS: save the source as a .s file before assembling.');
        return;
      }
      if (doc.isDirty) {
        const saved = await doc.save();
        if (!saved) {
          vscode.window.showWarningMessage('HASS: the file could not be saved.');
          return;
        }
      }
      const assembler = resolveAssembler(doc);
      if (!assembler) {
        reportMissingAssembler(doc, true);
        return;
      }
      const out = /\.hass$/i.test(doc.fileName)
        ? doc.fileName.replace(/\.hass$/i, '.cubin')
        : doc.fileName.replace(/\.s$/i, '.cubin');
      outputChannel.appendLine(`> ${assembler} "${doc.fileName}" -o "${out}"`);
      cp.execFile(assembler, [doc.fileName, '-o', out], { windowsHide: true }, (error, stdout, stderr) => {
        if (stdout) outputChannel.append(stdout);
        if (stderr) outputChannel.append(stderr);
        if (error) {
          const text = (stderr || stdout || error.message || '').trim();
          const first = text ? text.split(/\r?\n/)[0] : error.message;
          outputChannel.show(true);
          vscode.window.showErrorMessage('HASS assembly failed: ' + first);
          runCheck(doc, false);
        } else {
          vscode.window.showInformationMessage('HASS: assembled ' + path.basename(out));
          runCheck(doc, false);
        }
      });
    }),

    vscode.commands.registerCommand('hass.setLanguage', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      try {
        const updated = await vscode.languages.setTextDocumentLanguage(editor.document, HASS_LANG);
        runCheck(updated, false);
      } catch (e) {
        vscode.window.showErrorMessage('HASS: could not set language mode: ' + e.message);
      }
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      handleDocumentActivity(doc, 0);
    }),
    vscode.workspace.onDidChangeTextDocument((event) => {
      const doc = event.document;
      if (event.contentChanges.length === 0) return;
      const cfg = vscode.workspace.getConfiguration('hass', doc.uri);
      const checkOnType = cfg.get('checkOnType', true);
      maybeAutoLanguage(doc).then((updated) => {
        if (!isHassDocument(updated)) {
          diagnostics.delete(updated.uri);
          return;
        }
        if (checkOnType) scheduleCheck(updated, 250);
      });
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const cfg = vscode.workspace.getConfiguration('hass', doc.uri);
      if (!cfg.get('checkOnSave', true)) return;
      maybeAutoLanguage(doc).then((updated) => {
        if (isHassDocument(updated)) scheduleCheck(updated, 0);
      });
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      const timer = timers.get(key);
      if (timer) clearTimeout(timer);
      timers.delete(key);
      const active = running.get(key);
      if (active) {
        try { active.proc.kill(); } catch { /* ignore */ }
        running.delete(key);
      }
      runSeq.delete(key);
      diagnostics.delete(doc.uri);
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (!event.affectsConfiguration('hass')) return;
      warnedMissing.clear();
      for (const doc of vscode.workspace.textDocuments) {
        handleDocumentActivity(doc, 0);
      }
    })
  );

  // Documents that were already open when the extension activated.
  for (const doc of vscode.workspace.textDocuments) {
    handleDocumentActivity(doc, 0);
  }
}

function deactivate() {
  for (const timer of timers.values()) clearTimeout(timer);
  timers.clear();
  for (const active of running.values()) {
    try { active.proc.kill(); } catch { /* ignore */ }
  }
  running.clear();
  if (diagnostics) diagnostics.clear();
}

module.exports = { activate, deactivate };
