const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();
const SALT_KEY = 'chat-ecc.salt'; // legado: sal compartilhado dos cofres v1
const DATA_KEY = 'chat-ecc.vault.v1';
const LOCAL_MESSAGES_PREFIX = 'chat-ecc.messages.v2:';

// PBKDF2-HMAC-SHA256: o OWASP recomenda >= 600.000 iterações. Cofres antigos
// (sem o campo `iter`) foram criados com 100.000 e continuam abrindo.
export const KDF_ITERATIONS = 600000;
const LEGACY_KDF_ITERATIONS = 100000;

export const MIN_PASSWORD_LENGTH = 12;

const COMMON_PASSWORDS = new Set([
  '123456789012', '1234567890123', 'password1234', 'passwordpassword', 'senhasenhasenha',
  'qwertyuiopas', 'qwertyuiop12', 'abcdefghijkl', 'abcdef123456', '111111111111',
  'administrator', 'iloveyou1234', 'minhasenha123', 'senha1234567', 'changeme1234',
]);

// Retorna uma mensagem de erro (pt-BR) ou null se a palavra-passe é aceitável.
export function validatePassword(password) {
  const value = String(password ?? '');
  const chars = Array.from(value);
  if (chars.length < MIN_PASSWORD_LENGTH) {
    return `A palavra-passe deve ter pelo menos ${MIN_PASSWORD_LENGTH} caracteres (use uma frase).`;
  }
  if (new Set(chars).size < 5) return 'Palavra-passe fraca: use caracteres mais variados.';
  if (/^\d+$/.test(value)) return 'Palavra-passe fraca: não use apenas números.';
  if (COMMON_PASSWORDS.has(value.toLowerCase())) return 'Palavra-passe muito comum. Escolha outra.';
  return null;
}

const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const fromHex = hex => new Uint8Array((hex.match(/.{1,2}/g) || []).map(b => parseInt(b, 16)));

export async function deriveAesKey(password, salt, iterations, usages) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw', ENCODER.encode(password), { name: 'PBKDF2' }, false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial, { name: 'AES-GCM', length: 256 }, false, usages
  );
}

function readPayload() {
  const raw = localStorage.getItem(DATA_KEY);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

// ---------------------------------------------------------------- identidade

export async function saveIdentitySecurely(identity, password) {
  // Sal novo a cada gravação, guardado junto do cofre.
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAesKey(password, salt, KDF_ITERATIONS, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, ENCODER.encode(JSON.stringify(identity)));

  const payload = {
    v: 2,
    iter: KDF_ITERATIONS,
    salt: toHex(salt),
    iv: toHex(iv),
    data: toHex(new Uint8Array(encrypted)),
  };
  localStorage.setItem(DATA_KEY, JSON.stringify(payload));
}

export async function loadIdentitySecurely(password) {
  const payload = readPayload();
  if (!payload) return null;

  try {
    const iterations = Number.isSafeInteger(payload.iter) ? payload.iter : LEGACY_KDF_ITERATIONS;
    const saltHex = payload.salt || localStorage.getItem(SALT_KEY);
    if (!saltHex) throw new Error('sal ausente');

    const key = await deriveAesKey(password, fromHex(saltHex), iterations, ['decrypt']);
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromHex(payload.iv) }, key, fromHex(payload.data)
    );
    return JSON.parse(DECODER.decode(decrypted));
  } catch (e) {
    console.error('Error decrypting identity:', e);
    throw new Error('Palavra-passe incorreta ou cofre corrompido.');
  }
}

export function hasSecureIdentity() {
  return localStorage.getItem(DATA_KEY) !== null;
}

// true se o cofre foi gravado com parâmetros mais fracos que os atuais.
export function vaultNeedsUpgrade() {
  const payload = readPayload();
  return Boolean(payload) && !(Number.isSafeInteger(payload.iter) && payload.iter >= KDF_ITERATIONS);
}

// ---------------------------------------------------------- histórico local

let messagesSaveQueue = Promise.resolve();
// A derivação PBKDF2 é cara: deriva-se uma vez por sessão/senha e reutiliza-se a
// chave (IV aleatório novo a cada gravação).
let messagesKeyCache = null;

export function saveMessagesSecurely(userID, messages, password) {
  const task = messagesSaveQueue.then(async () => {
    try {
      let cache = messagesKeyCache;
      if (!cache || cache.userID !== userID || cache.password !== password) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const key = await deriveAesKey(password, salt, KDF_ITERATIONS, ['encrypt', 'decrypt']);
        cache = messagesKeyCache = { userID, password, salt, iterations: KDF_ITERATIONS, key };
      }

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, cache.key, ENCODER.encode(JSON.stringify(messages))
      );

      const payload = {
        v: 2,
        iter: cache.iterations,
        salt: Array.from(cache.salt),
        iv: Array.from(iv),
        data: Array.from(new Uint8Array(encrypted)),
      };
      localStorage.setItem(`${LOCAL_MESSAGES_PREFIX}${userID}`, JSON.stringify(payload));
    } catch (e) {
      console.error('Erro ao cifrar mensagens locais:', e);
    }
  });

  messagesSaveQueue = task;
  return task;
}

export async function loadMessagesSecurely(userID, password) {
  try {
    const saved = localStorage.getItem(`${LOCAL_MESSAGES_PREFIX}${userID}`);
    if (!saved) return [];
    const payload = JSON.parse(saved);

    const salt = new Uint8Array(payload.salt);
    const iterations = Number.isSafeInteger(payload.iter) ? payload.iter : LEGACY_KDF_ITERATIONS;
    const key = await deriveAesKey(password, salt, iterations, ['encrypt', 'decrypt']);
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(payload.iv) }, key, new Uint8Array(payload.data)
    );

    // Só reaproveita a chave se já estiver nos parâmetros atuais; um histórico
    // legado (100k) é regravado com chave nova na próxima gravação.
    if (iterations >= KDF_ITERATIONS) {
      messagesKeyCache = { userID, password, salt, iterations, key };
    }
    return JSON.parse(DECODER.decode(decrypted));
  } catch (e) {
    console.error('Falha ao decifrar histórico local. Senha incorreta ou dados corrompidos.');
    return [];
  }
}
