// Módulo de logs do servidor.
//
// Cada evento é uma linha legível no console e uma linha JSON (JSONL) em
// logs/chat-ecc.log. Categorias:
//
//   server  início, banco de dados, esquema
//   conn    conexões e desconexões de sockets
//   auth    desafio, criação de conta, login
//   key     ciclo de vida das chaves (criação, login, troca, consulta)
//   req     toda requisição recebida e o seu resultado
//   msg     mensagens diretas (sem conteúdo)
//   group   grupos, convites e mensagens de grupo (sem conteúdo)
//
// REGRA DE OURO: o log nunca contém segredo. O servidor não conhece chave privada
// nem texto de mensagem, mas mesmo assim tudo passa por `sanitize`:
//   - campos com nome de segredo (privateKey, password, ...) viram [REDACTADO];
//   - texto cifrado e chaves embrulhadas viram só o tamanho em bytes;
//   - outros valores hexadecimais longos (chaves públicas, assinaturas, IV) são
//     encurtados para o início e o fim.
//
// Configuração por variáveis de ambiente:
//   LOG_LEVEL  debug | info | warn | error   (padrão: info)
//   LOG_FILE   false para não gravar arquivo  (padrão: grava)
//   LOG_DIR    pasta dos logs                 (padrão: backend/logs)
//   LOG_COLOR  false para desligar as cores
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };
const MAX_FILE_BYTES = 5 * 1024 * 1024;

const SECRET_NAME = /priv|pass(word|phrase)?$|^pass|secret|seed|mnemonic|session.?key|token|authorization|cookie/i;
const CONTENT_NAME = /^(ciphertext|wrappedKey|plaintext|text|body|content|draft)$/i;
const HEX = /^[0-9a-f]+$/i;

function shortHex(value) {
    return `${value.slice(0, 8)}…${value.slice(-6)}`;
}

function sanitizeValue(key, value, depth) {
    if (SECRET_NAME.test(key)) return '[REDACTADO]';
    if (typeof value === 'string') {
        if (CONTENT_NAME.test(key)) {
            return HEX.test(value) && value.length % 2 === 0 ? `[${value.length / 2} bytes cifrados]` : `[${value.length} caracteres omitidos]`;
        }
        if (value.length > 24 && HEX.test(value)) return `${shortHex(value)} (${Math.floor(value.length / 2)} bytes)`;
        return value.length > 200 ? `${value.slice(0, 200)}… (${value.length} caracteres)` : value;
    }
    if (typeof value === 'function') return '[função]';
    if (value && typeof value === 'object') return sanitize(value, depth + 1);
    return value;
}

function sanitize(data, depth = 0) {
    if (data == null) return data;
    if (depth > 4) return '[…]';
    if (data instanceof Error) return { name: data.name, message: data.message };
    if (Array.isArray(data)) {
        const items = data.slice(0, 20).map(item => sanitizeValue('', item, depth));
        return data.length > 20 ? [...items, `… +${data.length - 20} itens`] : items;
    }
    if (typeof data !== 'object') return sanitizeValue('', data, depth);
    const out = {};
    for (const [key, value] of Object.entries(data)) out[key] = sanitizeValue(key, value, depth);
    return out;
}

// Mesmo formato do fingerprint mostrado na interface (SHA-256 da chave pública,
// 40 primeiros hex em grupos de 4). Serve para comparar logs com a tela.
function fingerprint(publicKeyHex) {
    try {
        const digest = crypto.createHash('sha256').update(Buffer.from(publicKeyHex, 'hex')).digest('hex').slice(0, 40);
        return digest.match(/.{4}/g).join(' ');
    } catch {
        return '(inválido)';
    }
}

const COLORS = { debug: '\x1b[90m', info: '\x1b[36m', warn: '\x1b[33m', error: '\x1b[31m' };
const CATEGORY_COLORS = { key: '\x1b[35m', auth: '\x1b[34m', msg: '\x1b[32m', group: '\x1b[32m', conn: '\x1b[90m', req: '\x1b[90m', server: '\x1b[1m' };
const RESET = '\x1b[0m';

function createLogger(options = {}) {
    const env = options.env || process.env;
    const state = {
        level: LEVELS[String(env.LOG_LEVEL || 'info').toLowerCase()] ?? LEVELS.info,
        toFile: String(env.LOG_FILE ?? 'true').toLowerCase() !== 'false',
        color: String(env.LOG_COLOR ?? '').toLowerCase() === 'false' ? false : Boolean(process.stdout.isTTY),
        dir: env.LOG_DIR || path.join(__dirname, '..', 'logs'),
        quiet: Boolean(options.quiet),
        sink: options.sink || null,
        stream: null,
        bytes: 0,
        file: null,
    };

    function openFile() {
        if (!state.toFile || state.stream) return;
        try {
            fs.mkdirSync(state.dir, { recursive: true });
            state.file = path.join(state.dir, 'chat-ecc.log');
            try { state.bytes = fs.statSync(state.file).size; } catch { state.bytes = 0; }
            state.stream = fs.createWriteStream(state.file, { flags: 'a' });
            state.stream.on('error', () => { state.toFile = false; state.stream = null; });
        } catch {
            state.toFile = false;
        }
    }

    function rotateIfNeeded() {
        if (!state.stream || state.bytes < MAX_FILE_BYTES) return;
        try {
            state.stream.end();
            state.stream = null;
            fs.renameSync(state.file, `${state.file}.1`);
            state.bytes = 0;
            openFile();
        } catch {
            state.toFile = false;
        }
    }

    function format(entry) {
        const time = entry.time.slice(11, 23);
        const level = entry.level.toUpperCase().padEnd(5);
        const cat = entry.category.padEnd(6);
        const event = entry.event.padEnd(22);
        const pairs = entry.data ? Object.entries(entry.data).filter(([, v]) => v !== undefined) : [];
        const detail = pairs.length
            ? ' ' + pairs.map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' ')
            : '';
        if (!state.color) return `${time} ${level} ${cat} ${event} ${entry.message}${detail}`;
        return `${time} ${COLORS[entry.level]}${level}${RESET} ${CATEGORY_COLORS[entry.category] || ''}${cat}${RESET} ${event} ${entry.message}${COLORS.debug}${detail}${RESET}`;
    }

    function write(level, category, event, message, data) {
        if (LEVELS[level] < state.level) return;
        const entry = {
            time: new Date().toISOString(), level, category, event, message,
            data: data === undefined ? undefined : sanitize(data),
        };
        if (state.sink) state.sink(entry);
        if (!state.quiet) {
            const line = format(entry);
            (level === 'error' ? console.error : level === 'warn' ? console.warn : console.log)(line);
        }
        if (state.toFile) {
            openFile();
            if (state.stream) {
                const json = JSON.stringify(entry) + '\n';
                state.bytes += Buffer.byteLength(json);
                state.stream.write(json);
                rotateIfNeeded();
            }
        }
    }

    const api = {
        debug: (category, event, message, data) => write('debug', category, event, message, data),
        info: (category, event, message, data) => write('info', category, event, message, data),
        warn: (category, event, message, data) => write('warn', category, event, message, data),
        error: (category, event, message, data) => write('error', category, event, message, data),
        sanitize,
        fingerprint,
        isEnabled: level => LEVELS[level] >= state.level,
        // Apenas para testes e para o encerramento limpo.
        setLevel(name) { state.level = LEVELS[name] ?? state.level; },
        setSink(fn) { state.sink = fn; },
        setQuiet(value) { state.quiet = Boolean(value); },
        close() { try { state.stream?.end(); } catch { /* nada */ } state.stream = null; },
        get file() { openFile(); return state.file; },
    };
    return api;
}

module.exports = createLogger();
module.exports.createLogger = createLogger;
