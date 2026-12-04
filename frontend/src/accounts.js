// Contas locais (cofre v3).
//
// Cada conta tem o seu próprio cofre no localStorage. A palavra-passe NUNCA é
// guardada: ela só serve para derivar (PBKDF2-SHA256, 600 mil iterações) uma chave
// AES-GCM não extraível, mantida em memória durante a sessão.
//
//   chat-ecc.v3.accounts          -> ["alice", "bob"]   (nomes não são segredo)
//   chat-ecc.v3.meta:<id>         -> { v, iter, salt, iv, data }  identidade cifrada
//   chat-ecc.v3.messages:<id>     -> { iv, data }                 histórico cifrado
//   chat-ecc.v3.trust:<id>        -> { iv, data }                 pins/vistos cifrados
//
// Cada blob usa AAD "<finalidade>|<id>": um blob não pode ser trocado de conta
// nem de finalidade sem a decifragem falhar.
import {
  deriveAesKey, KDF_ITERATIONS, hasSecureIdentity, loadIdentitySecurely, loadMessagesSecurely,
} from './vault';
import { log } from './logger';

const ACCOUNTS_KEY = 'chat-ecc.v3.accounts';
const META = id => `chat-ecc.v3.meta:${id}`;
const MESSAGES = id => `chat-ecc.v3.messages:${id}`;
const TRUST = id => `chat-ecc.v3.trust:${id}`;

const LEGACY_KEYS = ['chat-ecc.vault.v1', 'chat-ecc.salt', 'chat-ecc.pins.v2', 'chat-ecc.seen.v2'];
const LEGACY_PINS = 'chat-ecc.pins.v2';
const LEGACY_SEEN = 'chat-ecc.seen.v2';
const LEGACY_MESSAGES = id => `chat-ecc.messages.v2:${id}`;

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

// Mesma política do servidor (backend/src/socket/utils/shared.js).
export const ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,31}$/;
export const ID_HINT = '3 a 32 caracteres: letras minúsculas, números, ponto, hífen ou sublinhado.';
export const normalizeUserID = value => String(value ?? '').trim().toLowerCase();
export function validateUserID(value) {
  const id = normalizeUserID(value);
  if (!ID_PATTERN.test(id)) return `Nome de usuário inválido. Use ${ID_HINT}`;
  return null;
}

const MAX_ITER = 5_000_000;
const validIter = n => Number.isSafeInteger(n) && n >= 100_000 && n <= MAX_ITER;

const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const fromHex = hex => new Uint8Array((String(hex).match(/.{1,2}/g) || []).map(b => parseInt(b, 16)));

function read(key) {
  try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch { return null; }
}
function write(key, value) {
  localStorage.setItem(key, JSON.stringify(value));
}

async function seal(session, purpose, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: ENCODER.encode(`${purpose}|${session.userID}`) },
    session.key,
    ENCODER.encode(JSON.stringify(value))
  );
  return { iv: toHex(iv), data: toHex(new Uint8Array(data)) };
}

async function open(session, purpose, blob) {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromHex(blob.iv), additionalData: ENCODER.encode(`${purpose}|${session.userID}`) },
    session.key,
    fromHex(blob.data)
  );
  return JSON.parse(DECODER.decode(plain));
}

// ------------------------------------------------------------------ contas

export function listAccounts() {
  const list = read(ACCOUNTS_KEY);
  return Array.isArray(list) ? list.filter(id => typeof id === 'string') : [];
}
export function accountExists(userID) {
  return listAccounts().includes(userID) && read(META(userID)) !== null;
}
function addAccount(userID) {
  const list = listAccounts();
  if (!list.includes(userID)) write(ACCOUNTS_KEY, [...list, userID].sort());
}
export function hasLegacyVault() {
  return hasSecureIdentity();
}

async function newSession(userID, password, iterations = KDF_ITERATIONS, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await deriveAesKey(password, salt, iterations, ['encrypt', 'decrypt']);
  return { userID, key, iter: iterations, salt };
}

async function writeMeta(session, identity) {
  const blob = await seal(session, 'identity', identity);
  write(META(session.userID), { v: 3, iter: session.iter, salt: toHex(session.salt), ...blob });
}

// Cria o cofre de uma conta nova. Falha se já existe uma conta local com o nome.
export async function createAccount(userID, password, identity) {
  if (accountExists(userID)) throw new Error('Já existe uma conta com este nome neste navegador.');
  const session = await newSession(userID, password);
  await writeMeta(session, { ...identity, userID });
  addAccount(userID);
  log.info('vault', 'vault_created', 'Cofre local criado: a palavra-passe passa pelo PBKDF2 e a identidade é cifrada com AES-256-GCM. A palavra-passe NÃO é guardada', {
    userID, kdf: 'PBKDF2-SHA256', iterations: session.iter, saltBytes: session.salt.length, cipher: 'AES-256-GCM',
    derivedKeyExtractable: false, storage: `localStorage (chat-ecc.v3.meta:${userID})`,
  });
  return session;
}

export async function unlockAccount(userID, password) {
  const meta = read(META(userID));
  if (!meta || meta.v !== 3 || !validIter(meta.iter)) throw new Error('Conta não encontrada neste navegador.');
  try {
    const session = await newSession(userID, password, meta.iter, fromHex(meta.salt));
    const identity = await open(session, 'identity', meta);
    if (identity?.userID !== userID) throw new Error('identidade inconsistente');
    log.info('vault', 'vault_unlocked', 'Cofre aberto: a palavra-passe derivou a chave AES (PBKDF2) e o GCM autenticou o conteúdo', { userID, iterations: meta.iter });
    return { session, identity };
  } catch {
    log.warn('vault', 'vault_unlock_failed', 'Não foi possível abrir o cofre (palavra-passe incorreta ou dados alterados)', { userID });
    throw new Error('Palavra-passe incorreta ou cofre corrompido.');
  }
}

export function removeAccount(userID) {
  log.info('vault', 'vault_removed', 'Cofre local da conta removido deste navegador', { userID });
  localStorage.removeItem(META(userID));
  localStorage.removeItem(MESSAGES(userID));
  localStorage.removeItem(TRUST(userID));
  write(ACCOUNTS_KEY, listAccounts().filter(id => id !== userID));
}

// Grava de novo a identidade (ex.: depois de trocar a chave).
export async function updateIdentity(session, identity) {
  await writeMeta(session, { ...identity, userID: session.userID });
}

// Troca a palavra-passe: nova chave, novo sal, e tudo é cifrado de novo.
export async function changePassword(session, identity, newPassword) {
  const history = await loadMessages(session);
  const trust = await loadTrust(session);
  const next = await newSession(session.userID, newPassword);
  await writeMeta(next, identity);
  await saveMessages(next, history);
  await saveTrust(next, trust);
  return next;
}

// ---------------------------------------------------------------- histórico

let messageQueue = Promise.resolve();
export function saveMessages(session, messages) {
  const task = messageQueue.then(async () => {
    try {
      write(MESSAGES(session.userID), await seal(session, 'messages', messages));
      log.debug('vault', 'history_saved', 'Histórico local regravado cifrado (novo IV a cada gravação)', { userID: session.userID, messages: messages.length });
    } catch (error) {
      console.error('Erro ao cifrar mensagens locais:', error);
    }
  });
  messageQueue = task;
  return task;
}

export async function loadMessages(session) {
  const blob = read(MESSAGES(session.userID));
  if (!blob) return [];
  try {
    const messages = await open(session, 'messages', blob);
    return Array.isArray(messages) ? messages : [];
  } catch {
    console.error('Falha ao decifrar o histórico local.');
    return [];
  }
}

// ---------------------------------------------------- confiança (pins/vistos)

let trustQueue = Promise.resolve();
export function saveTrust(session, trust) {
  const task = trustQueue.then(async () => {
    try {
      write(TRUST(session.userID), await seal(session, 'trust', trust));
    } catch (error) {
      console.error('Erro ao cifrar chaves fixadas:', error);
    }
  });
  trustQueue = task;
  return task;
}

export async function loadTrust(session) {
  const blob = read(TRUST(session.userID));
  if (!blob) return { pins: {}, seen: [] };
  try {
    const trust = await open(session, 'trust', blob);
    return { pins: trust?.pins ?? {}, seen: Array.isArray(trust?.seen) ? trust.seen : [] };
  } catch {
    return { pins: {}, seen: [] };
  }
}

// ----------------------------------------------------------------- migração

// Migra o cofre antigo (um único por navegador, formato v1/v2) para uma conta v3.
// Só aceita se o nome digitado for o da identidade guardada no cofre antigo.
export async function migrateLegacyAccount(userID, password) {
  if (!hasLegacyVault()) throw new Error('Nenhuma conta antiga encontrada neste navegador.');
  const legacy = await loadIdentitySecurely(password); // lança se a senha estiver errada
  if (!legacy?.userID) throw new Error('Cofre antigo sem identificador.');
  if (legacy.userID !== userID) {
    throw new Error('Este não é o nome de usuário da conta antiga guardada neste navegador.');
  }
  const idError = validateUserID(legacy.userID);
  if (idError || normalizeUserID(legacy.userID) !== legacy.userID) {
    throw new Error(`O nome antigo "${legacy.userID}" não atende à nova política. ${idError || ''} Crie uma conta nova.`);
  }

  const history = await loadMessagesSecurely(userID, password);
  const pins = read(LEGACY_PINS) || {};
  const seen = read(LEGACY_SEEN) || [];

  log.info('vault', 'legacy_migration', 'Migrando o cofre do formato antigo para o cofre v3 por conta', { userID, messages: history.length });
  const session = await createAccount(userID, password, legacy);
  try {
    await saveMessages(session, history);
    await saveTrust(session, { pins, seen });
  } catch (error) {
    removeAccount(userID);
    throw error;
  }

  for (const key of LEGACY_KEYS) localStorage.removeItem(key);
  localStorage.removeItem(LEGACY_MESSAGES(userID));
  return { session, identity: { ...legacy, userID } };
}

// ------------------------------------------------------------------- backup

// Arquivo de backup: identidade cifrada com a palavra-passe escolhida para o backup.
export async function exportBackup(identity, backupPassword) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAesKey(backupPassword, salt, KDF_ITERATIONS, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: ENCODER.encode(`backup|${identity.userID}`) },
    key,
    ENCODER.encode(JSON.stringify({ userID: identity.userID, privateKey: identity.privateKey, publicKey: identity.publicKey }))
  );
  return JSON.stringify({
    format: 'chat-ecc-backup', v: 1, userID: identity.userID, iter: KDF_ITERATIONS,
    salt: toHex(salt), iv: toHex(iv), data: toHex(new Uint8Array(data)),
  });
}

export async function importBackup(text, backupPassword) {
  let file;
  try { file = JSON.parse(text); } catch { throw new Error('Arquivo de backup inválido.'); }
  if (file?.format !== 'chat-ecc-backup' || file.v !== 1 || typeof file.userID !== 'string') {
    throw new Error('Arquivo de backup inválido.');
  }
  if (!validIter(file.iter)) throw new Error('Arquivo de backup inválido.');
  try {
    const key = await deriveAesKey(backupPassword, fromHex(file.salt), file.iter, ['decrypt']);
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromHex(file.iv), additionalData: ENCODER.encode(`backup|${file.userID}`) },
      key,
      fromHex(file.data)
    );
    const identity = JSON.parse(DECODER.decode(plain));
    if (identity.userID !== file.userID) throw new Error('inconsistente');
    log.info('key', 'backup_imported', 'Backup decifrado com a palavra-passe informada e conferido (AAD e nome da conta)', { userID: identity.userID, publicKey: identity.publicKey });
    return identity;
  } catch {
    log.warn('key', 'backup_import_failed', 'Backup recusado: palavra-passe incorreta ou arquivo alterado', { userID: file.userID });
    throw new Error('Palavra-passe do backup incorreta ou arquivo corrompido.');
  }
}
