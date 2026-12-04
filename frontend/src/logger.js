// Registro de eventos do navegador (chaves, cofre, mensagens, grupos, rede).
//
// Fica SÓ na memória desta aba (últimas MAX_ENTRIES linhas) e some ao recarregar a
// página. Nada daqui é enviado ao servidor nem gravado no disco. Mesmo assim,
// todo dado passa por `sanitize`, então o log nunca contém:
//   - chave privada, palavra-passe, chave do cofre (campos com nome de segredo
//     viram [REDACTADO]);
//   - texto de mensagem (texto claro e texto cifrado viram só o tamanho).
// O que aparece: nomes de usuário, chaves PÚBLICAS (encurtadas), fingerprints,
// tamanhos, algoritmos e o resultado de cada passo.
//
// Categorias: vault (cofre local), key (ciclo de vida das chaves), auth (entrada
// no servidor), msg (mensagens), group (grupos), trust (contatos e fingerprints),
// net (conexão e eventos trocados com o servidor), ui (ações do usuário).

const MAX_ENTRIES = 1000;

// LOGS LIGADOS/DESLIGADOS. Desligados por padrão: sem o botão "Logs", sem registrar
// nada e sem espelhar no console. Para ligar, no .env do frontend:
//   VITE_ENABLE_LOGS=true
// (reinicie o `npm run dev`; o Vite só lê o .env na inicialização).
//
// MODO DEMONSTRAÇÃO (também desligado por padrão). Com VITE_DEMO_SHOW_PRIVATE_KEYS=true
// as chaves PRIVADAS aparecem nos logs deste navegador, para explicar o funcionamento
// numa apresentação, e isso já liga os logs. Só vale para campos que o código marca
// de propósito com `demoSecret(...)`. Palavras-passe e texto de mensagens continuam
// sempre ocultos. Nunca use com contas reais.
// VITE_ENABLE_LOGS=false desliga tudo, inclusive o modo demonstração.
let envLogs;
let envDemo = false;
try {
  envLogs = import.meta.env?.VITE_ENABLE_LOGS;
  envDemo = import.meta.env?.VITE_DEMO_SHOW_PRIVATE_KEYS === 'true';
} catch { /* sem ambiente */ }
let logsEnabled = envLogs === 'false' ? false : envLogs === 'true' || envDemo;
let revealPrivateKeys = logsEnabled && envDemo;

export const isLogsEnabled = () => logsEnabled;
export function setLogsEnabled(value) {
  logsEnabled = Boolean(value);
  if (!logsEnabled) revealPrivateKeys = false; // sem logs não há o que revelar
}
export const isDemoMode = () => logsEnabled && revealPrivateKeys;
export function setDemoMode(value) { revealPrivateKeys = Boolean(value); }
// Devolve o segredo SÓ no modo demonstração. Fora dele devolve undefined: o valor
// nem chega ao logger.
export const demoSecret = value => (isDemoMode() ? value : undefined);
const DEMO_FIELD = /^demo(Old|New)?PrivateKey$/;

export const CATEGORIES = {
  vault: 'Cofre',
  key: 'Chaves',
  auth: 'Autenticação',
  msg: 'Mensagens',
  group: 'Grupos',
  trust: 'Confiança',
  net: 'Rede',
  ui: 'Ações',
};

const SECRET_NAME = /priv|pass(word|phrase)?$|^pass|secret|seed|mnemonic|session.?key|token|authorization|cookie|^key$|rawkey/i;
const CONTENT_NAME = /^(ciphertext|wrappedKey|plaintext|text|body|content|draft)$/i;
const HEX = /^[0-9a-f]+$/i;

const shortHex = value => `${value.slice(0, 8)}…${value.slice(-6)}`;

// Campos `math*` carregam VALORES PÚBLICOS de cálculo (parâmetros da curva, ponto
// gerador, chave pública, hash). Saem inteiros, sem o encurtamento de hexadecimais.
// Nunca use este prefixo com algo secreto (o nome com "priv" continua oculto).
const MATH_FIELD = /^math(?!.*priv)/i;

function sanitizeValue(key, value, depth) {
  if (MATH_FIELD.test(key) && typeof value === 'string') return value;
  if (revealPrivateKeys && DEMO_FIELD.test(key) && typeof value === 'string') return value;
  if (SECRET_NAME.test(key)) return '[REDACTADO]';
  if (typeof value === 'string') {
    if (CONTENT_NAME.test(key)) {
      return HEX.test(value) && value.length % 2 === 0
        ? `[${value.length / 2} bytes cifrados]`
        : `[${value.length} caracteres omitidos]`;
    }
    if (value.length > 24 && HEX.test(value)) return `${shortHex(value)} (${Math.floor(value.length / 2)} bytes)`;
    return value.length > 200 ? `${value.slice(0, 200)}… (${value.length} caracteres)` : value;
  }
  if (typeof value === 'function') return '[função]';
  if (typeof value === 'bigint') return '[bigint]';
  if (value && typeof value === 'object') return sanitize(value, depth + 1);
  return value;
}

export function sanitize(data, depth = 0) {
  if (data == null) return data;
  if (depth > 4) return '[…]';
  if (data instanceof Error) return { name: data.name, message: data.message };
  if (data instanceof Uint8Array || data instanceof ArrayBuffer) return `[${data.byteLength} bytes]`;
  if (Array.isArray(data)) {
    const items = data.slice(0, 20).map(item => sanitizeValue('', item, depth));
    return data.length > 20 ? [...items, `… +${data.length - 20} itens`] : items;
  }
  if (typeof data !== 'object') return sanitizeValue('', data, depth);
  const out = {};
  for (const [key, value] of Object.entries(data)) {
    if (value !== undefined) out[key] = sanitizeValue(key, value, depth); // campos vazios (ex.: modo demonstração desligado) nem aparecem
  }
  return out;
}

let entries = [];
let counter = 0;
const listeners = new Set();
let mirrorToConsole = true;

function emit() {
  for (const listener of listeners) {
    try { listener(); } catch { /* um ouvinte com defeito não derruba o app */ }
  }
}

function write(level, category, event, message, data) {
  if (!logsEnabled) return null; // desligado: nada é montado, guardado nem impresso
  const entry = {
    id: ++counter,
    time: new Date().toISOString(),
    level, category, event, message,
    data: data === undefined ? undefined : sanitize(data),
  };
  // Nova referência a cada entrada: serve de "snapshot" para useSyncExternalStore.
  entries = entries.length >= MAX_ENTRIES ? [...entries.slice(1), entry] : [...entries, entry];

  if (mirrorToConsole && typeof console !== 'undefined') {
    const fn = level === 'error' ? console.error : level === 'warn' ? console.warn : level === 'debug' ? console.debug : console.info;
    fn(`[chat-ecc] ${category}/${event} — ${message}`, entry.data ?? '');
  }
  emit();
  return entry;
}

export const log = {
  debug: (category, event, message, data) => write('debug', category, event, message, data),
  info: (category, event, message, data) => write('info', category, event, message, data),
  warn: (category, event, message, data) => write('warn', category, event, message, data),
  error: (category, event, message, data) => write('error', category, event, message, data),
};

export const getLogs = () => entries;
export function clearLogs() { entries = []; emit(); }
export function subscribeLogs(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
export function setConsoleMirror(value) { mirrorToConsole = Boolean(value); }

const pad = (n, size = 2) => String(n).padStart(size, '0');
function clock(iso) {
  const d = new Date(iso);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

function formatData(data) {
  if (data === undefined || data === null) return '';
  if (typeof data !== 'object') return String(data);
  return Object.entries(data)
    .map(([key, value]) => `${key}=${typeof value === 'object' ? JSON.stringify(value) : value}`)
    .join(' ');
}

export function formatEntry(entry) {
  const detail = formatData(entry.data);
  return `${clock(entry.time)} ${entry.level.toUpperCase().padEnd(5)} ${entry.category.padEnd(6)} ${entry.event.padEnd(24)} ${entry.message}${detail ? `  ${detail}` : ''}`;
}

export const logsToText = list => list.map(formatEntry).join('\n');
export const logsToJSONL = list => list.map(entry => JSON.stringify(entry)).join('\n');
