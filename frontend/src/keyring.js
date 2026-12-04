// Fixação de chaves (TOFU) com estado de verificação, e deduplicação de mensagens.
//
// Os dados vivem em memória enquanto a conta está aberta e são gravados CIFRADOS
// (junto do cofre da conta) a cada alteração, através do callback `persist`.
// Nada é guardado em texto claro no localStorage.
//
// Cada contato tem: { key, verified }.
//  - key:      chave pública fixada na primeira vez que o usuário a aceitou.
//  - verified: true só depois de o usuário comparar o fingerprint com o contato
//              por outro canal (presencialmente, ligação...) e confirmar na UI.
// Uma chave nova ou alterada NUNCA nasce verificada.
import { log } from './logger';

const MAX_SEEN = 2000;

let pins = {};
let seen = new Set();
let persist = null;

function normalize(entry) {
  if (!entry) return null;
  if (typeof entry === 'string') return { key: entry, verified: false };
  if (typeof entry.key === 'string') return { key: entry.key, verified: entry.verified === true };
  return null;
}

function changed() {
  if (persist) persist({ pins, seen: [...seen] });
}

// Liga o chaveiro a uma conta aberta. `data` é o que foi decifrado do cofre.
export function attachKeyring(data, onChange) {
  pins = {};
  for (const [userID, entry] of Object.entries(data?.pins || {})) {
    const pin = normalize(entry);
    if (pin) pins[userID] = pin;
  }
  seen = new Set(Array.isArray(data?.seen) ? data.seen : []);
  persist = typeof onChange === 'function' ? onChange : null;
}

// Esvazia a memória ao sair/bloquear (nada de uma conta vaza para a próxima).
export function detachKeyring() {
  pins = {};
  seen = new Set();
  persist = null;
}

export function getPin(userID) {
  return normalize(pins[userID]);
}

// Só consulta, não grava. status: 'new' | 'same' | 'changed'.
export function checkKey(userID, publicKey) {
  const pin = getPin(userID);
  if (!pin) return { status: 'new', verified: false };
  if (pin.key !== publicKey) return { status: 'changed', verified: pin.verified };
  return { status: 'same', verified: pin.verified };
}

// Fixa a chave de um contato novo (sempre como não verificada).
export function pinKey(userID, publicKey) {
  if (!normalize(pins[userID])) {
    pins[userID] = { key: publicKey, verified: false };
    log.info('trust', 'key_pinned', `Chave de ${userID} fixada neste navegador (primeiro contato, ainda não verificada)`, { userID, publicKey });
    changed();
  }
}

// O usuário aceitou uma chave diferente: a verificação anterior deixa de valer.
export function acceptNewKey(userID, publicKey) {
  log.warn('trust', 'key_changed_accepted', `Nova chave de ${userID} aceita pelo usuário; a verificação anterior deixa de valer`, {
    userID, oldPublicKey: pins[userID]?.key, newPublicKey: publicKey,
  });
  pins[userID] = { key: publicKey, verified: false };
  changed();
}

export function markVerified(userID, publicKey) {
  const pin = normalize(pins[userID]);
  if (!pin || pin.key !== publicKey) return false;
  pins[userID] = { key: pin.key, verified: true };
  log.info('trust', 'key_verified', `Chave de ${userID} marcada como verificada`, { userID, publicKey: pin.key });
  changed();
  return true;
}

export function getVerifiedMap() {
  const map = {};
  for (const [userID, entry] of Object.entries(pins)) {
    map[userID] = normalize(entry)?.verified === true;
  }
  return map;
}

export function forgetPin(userID) {
  log.info('trust', 'key_forgotten', `Chave fixada de ${userID} esquecida`, { userID });
  delete pins[userID];
  changed();
}

export function alreadySeen(messageId) {
  if (seen.has(messageId)) return true;
  seen.add(messageId);
  if (seen.size > MAX_SEEN) {
    seen = new Set([...seen].slice(-MAX_SEEN));
  }
  changed();
  return false;
}
