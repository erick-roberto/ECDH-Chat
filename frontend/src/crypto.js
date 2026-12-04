import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { hkdf } from '@noble/hashes/hkdf';

const Point = secp256k1.ProjectivePoint;
const CURVE_ORDER = secp256k1.CURVE.n;

function randomScalar() {
  const bytes = new Uint8Array(32);
  for (;;) {
    crypto.getRandomValues(bytes);
    let n = BigInt('0x' + bytesToHex(bytes));
    if (n > 0n && n < CURVE_ORDER) return n;
  }
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new Error('Hexadecimal inválido.');
  }
  return Uint8Array.from(hex.match(/.{2}/g) || [], b => parseInt(b, 16));
}
function bigintToBytes(n, length) {
  return hexToBytes(n.toString(16).padStart(length * 2, '0'));
}

const DIRECT_DOMAIN = 'chat-ecc/direct/v4';
const GROUP_DOMAIN = 'chat-ecc/group/v4';
const REGISTER_DOMAIN = 'chat-ecc/register/v1';
const GROUP_GRANT_DOMAIN = 'chat-ecc/group-grant/v1';
const KEY_ROTATION_DOMAIN = 'chat-ecc/key-rotation/v1';

function signedBytes(domain, fields) {
  return new TextEncoder().encode(`${domain}\n${JSON.stringify(fields)}`);
}
function signFields(domain, fields, privateKeyHex) {
  return secp256k1
    .sign(sha256(signedBytes(domain, fields)), hexToBytes(privateKeyHex))
    .toCompactHex();
}
function verifyFields(domain, fields, signatureHex, publicKeyHex) {
  try {
    return secp256k1.verify(signatureHex, sha256(signedBytes(domain, fields)), publicKeyHex);
  } catch {
    return false;
  }
}

export function newMessageId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function checkEnvelope(packet) {
  if (typeof packet.messageId !== 'string' || !/^[0-9a-f]{32}$/.test(packet.messageId)) {
    throw new Error('messageId inválido.');
  }
  if (!Number.isSafeInteger(packet.sentAt) || packet.sentAt <= 0) {
    throw new Error('sentAt inválido.');
  }
}

export function createIdentity() {
  const privateScalar = randomScalar();
  const privateKey = privateScalar.toString(16).padStart(64, '0');
  const publicKey = Point.BASE.multiply(privateScalar).toHex(true);
  return { privateKey, publicKey };
}

export const DIRECT_ALGORITHM = 'Hybrid-ECDHE-HKDF-AES256GCM-direct-v4';
export const GROUP_ALGORITHM = 'Hybrid-ECDHE-HKDF-AES256GCM-group-v4';
export const PROTOCOL_VERSION = 4;

// Tamanho do bloco de preenchimento: esconde o comprimento exato da mensagem.
const PAD_BLOCK = 256;
const MAX_PLAINTEXT_BYTES = 16 * 1024;
const WRAPPED_KEY_HEX_LENGTH = (12 + 32 + 16) * 2; // iv + chave + tag, em hex

const directFields = p => [
  p.version, p.algorithm, p.senderID, p.receiverID, p.messageId, p.sentAt, p.ePub, p.iv, p.ciphertext
];
const groupFields = p => [
  p.version, p.algorithm, p.groupID, p.senderID, p.receiverID, p.messageId, p.sentAt, p.ePub, p.iv, p.ciphertext, p.wrappedKey
];

// Dados autenticados (AAD) do AES-GCM: o cabeçalho fica preso ao texto cifrado,
// então trocar remetente, destinatário, grupo ou data invalida a decifragem.
const aad = fields => new TextEncoder().encode(JSON.stringify(fields));
const directAad = p => aad(['direct', p.version, p.algorithm, p.senderID, p.receiverID, p.messageId, p.sentAt, p.ePub]);
const groupAad = p => aad(['group', p.version, p.algorithm, p.groupID, p.senderID, p.messageId, p.sentAt, p.ePub]);
const wrapAad = p => aad(['wrap', p.version, p.algorithm, p.groupID, p.senderID, p.receiverID, p.messageId, p.sentAt, p.ePub]);

// Chave simétrica = HKDF-SHA256(coordenada x do segredo ECDH).
// O sal inclui as duas chaves públicas e o info identifica o uso (separação de contexto).
function deriveKey(privateKey, peerPublicHex, ePubHex, recipientPublicHex, usage) {
  const shared = secp256k1.getSharedSecret(privateKey, hexToBytes(peerPublicHex)).slice(1, 33);
  const salt = sha256(new Uint8Array([...hexToBytes(ePubHex), ...hexToBytes(recipientPublicHex)]));
  return hkdf(sha256, shared, salt, `chat-ecc/v4/${usage}`, 32);
}

async function aesKey(raw, usage) {
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [usage]);
}

function pad(text) {
  const body = new TextEncoder().encode(text);
  if (body.length > MAX_PLAINTEXT_BYTES) throw new Error('Mensagem grande demais.');
  const total = Math.ceil((4 + body.length) / PAD_BLOCK) * PAD_BLOCK;
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}
function unpad(bytes) {
  if (bytes.length < 4 || bytes.length % PAD_BLOCK !== 0) throw new Error('Preenchimento inválido.');
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
  if (length > bytes.length - 4) throw new Error('Preenchimento inválido.');
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4, 4 + length));
}

export async function encryptForRecipient(text, recipientPublicKeyHex, senderPrivateKeyHex, senderID, receiverID) {
  const ePriv = randomScalar();
  const ePub = Point.BASE.multiply(ePriv).toHex(true);
  const key = await aesKey(deriveKey(bigintToBytes(ePriv, 32), recipientPublicKeyHex, ePub, recipientPublicKeyHex, 'direct'), 'encrypt');
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const header = {
    version: PROTOCOL_VERSION,
    algorithm: DIRECT_ALGORITHM,
    senderID,
    receiverID,
    messageId: newMessageId(),
    sentAt: Date.now(),
    ePub,
  };
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: directAad(header) }, key, pad(text)
  );

  const unsigned = { ...header, iv: bytesToHex(iv), ciphertext: bytesToHex(new Uint8Array(cipherBuffer)) };
  const signature = signFields(DIRECT_DOMAIN, directFields(unsigned), senderPrivateKeyHex);
  return { ...unsigned, signature };
}

export async function decryptAndVerify(packet, recipientPrivateKeyHex, senderPublicKeyHex, expectedUserID) {
  if (!packet || packet.algorithm !== DIRECT_ALGORITHM) throw new Error('Algoritmo direto desconhecido.');
  if (packet.version !== PROTOCOL_VERSION) throw new Error('Versão do pacote não suportada.');
  if (expectedUserID && packet.receiverID !== expectedUserID) throw new Error('A mensagem não foi destinada a este usuário.');

  checkEnvelope(packet);

  if (!verifyFields(DIRECT_DOMAIN, directFields(packet), packet.signature, senderPublicKeyHex)) {
    throw new Error('Assinatura inválida. Mensagem descartada.');
  }

  const myPublic = publicFromPrivate(recipientPrivateKeyHex);
  const key = await aesKey(deriveKey(hexToBytes(recipientPrivateKeyHex), packet.ePub, packet.ePub, myPublic, 'direct'), 'decrypt');
  try {
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: hexToBytes(packet.iv), additionalData: directAad(packet) },
      key,
      hexToBytes(packet.ciphertext)
    );
    return { plaintext: unpad(new Uint8Array(plainBuffer)), messageId: packet.messageId, sentAt: packet.sentAt };
  } catch {
    throw new Error('Falha ao decifrar a mensagem (AES-GCM).');
  }
}

export async function encryptForGroup(text, groupID, recipients, senderPrivateKeyHex, senderID) {
  if (!Array.isArray(recipients) || recipients.length === 0) throw new Error('O grupo está vazio.');

  const header = {
    version: PROTOCOL_VERSION, algorithm: GROUP_ALGORITHM, groupID, senderID,
    messageId: newMessageId(), sentAt: Date.now(),
  };
  const ePriv = randomScalar();
  header.ePub = Point.BASE.multiply(ePriv).toHex(true);

  const messageKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: groupAad(header) }, await aesKey(messageKey, 'encrypt'), pad(text)
  );
  const ivHex = bytesToHex(iv);
  const ciphertextHex = bytesToHex(new Uint8Array(cipherBuffer));

  const encryptedBlocks = [];
  for (const recipient of recipients) {
    if (recipient.username === senderID) continue;
    const kek = await aesKey(deriveKey(bigintToBytes(ePriv, 32), recipient.publicKey, header.ePub, recipient.publicKey, 'group-wrap'), 'encrypt');
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: wrapIv, additionalData: wrapAad({ ...header, receiverID: recipient.username }) }, kek, messageKey
    );
    const wrappedKeyHex = bytesToHex(wrapIv) + bytesToHex(new Uint8Array(wrapped));

    const unsigned = {
      ...header, receiverID: recipient.username, iv: ivHex, ciphertext: ciphertextHex, wrappedKey: wrappedKeyHex,
    };
    encryptedBlocks.push({
      username: recipient.username,
      wrappedKey: wrappedKeyHex,
      signature: signFields(GROUP_DOMAIN, groupFields(unsigned), senderPrivateKeyHex),
    });
  }

  if (encryptedBlocks.length === 0) throw new Error('Não há outros membros.');
  return { ...header, iv: ivHex, ciphertext: ciphertextHex, encryptedBlocks };
}

export async function decryptGroupAndVerify(packet, recipientPrivateKeyHex, senderPublicKeyHex, expectedUserID) {
  if (!packet || packet.algorithm !== GROUP_ALGORITHM) throw new Error('Algoritmo de grupo desconhecido.');
  if (packet.version !== PROTOCOL_VERSION) throw new Error('Versão não suportada.');
  if (expectedUserID && packet.receiverID !== expectedUserID) throw new Error('Mensagem não destinada a você.');

  checkEnvelope(packet);

  if (!verifyFields(GROUP_DOMAIN, groupFields(packet), packet.signature, senderPublicKeyHex)) {
    throw new Error('Assinatura do grupo inválida.');
  }
  if (typeof packet.wrappedKey !== 'string' || packet.wrappedKey.length !== WRAPPED_KEY_HEX_LENGTH) {
    throw new Error('Chave embrulhada inválida.');
  }

  const myPublic = publicFromPrivate(recipientPrivateKeyHex);
  const kek = await aesKey(deriveKey(hexToBytes(recipientPrivateKeyHex), packet.ePub, packet.ePub, myPublic, 'group-wrap'), 'decrypt');
  const wrapBytes = hexToBytes(packet.wrappedKey);
  let messageKey;
  try {
    messageKey = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: wrapBytes.slice(0, 12), additionalData: wrapAad(packet) }, kek, wrapBytes.slice(12)
    ));
  } catch {
    throw new Error('Não foi possível abrir a chave da mensagem de grupo.');
  }

  try {
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: hexToBytes(packet.iv), additionalData: groupAad(packet) },
      await aesKey(messageKey, 'decrypt'),
      hexToBytes(packet.ciphertext)
    );
    return { plaintext: unpad(new Uint8Array(plainBuffer)), messageId: packet.messageId, sentAt: packet.sentAt };
  } catch {
    throw new Error('Falha ao decifrar mensagem de grupo (AES-GCM).');
  }
}

// A assinatura cobre o usuário, o desafio, o servidor (audience) e a intenção:
// um desafio assinado para "entrar" não serve para "criar conta" e vice-versa.
export function signRegistration(privateKeyHex, userID, nonce, audience, intent) {
  return signFields(REGISTER_DOMAIN, [userID, nonce, audience, intent], privateKeyHex);
}
export function newGroupID() { return newMessageId(); }
const sortedMembers = members => [...new Set(members)].sort();
export function signGroupGrant(privateKeyHex, groupID, members, createdBy) {
  return signFields(GROUP_GRANT_DOMAIN, [groupID, sortedMembers(members), createdBy], privateKeyHex);
}
export function signKeyRotation(privateKeyHex, userID, previousPublicKey, newPublicKey, nonce) {
  return signFields(KEY_ROTATION_DOMAIN, [userID, previousPublicKey, newPublicKey, nonce], privateKeyHex);
}
export function verifyGroupGrant(group, creatorPublicKey) {
  if (!group?.signature) return false;
  return verifyFields(GROUP_GRANT_DOMAIN, [group.groupID, sortedMembers(group.members), group.createdBy], group.signature, creatorPublicKey);
}
export function fingerprint(publicKeyHex) {
  const digest = bytesToHex(sha256(hexToBytes(publicKeyHex))).slice(0, 40);
  return digest.match(/.{4}/g).join(' ');
}
export function validatePrivateKey(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/i.test(hex)) {
    throw new Error('Chave privada inválida.');
  }
  const scalar = BigInt('0x' + hex);
  if (scalar <= 0n || scalar >= CURVE_ORDER) {
    throw new Error('Chave privada fora do intervalo da curva.');
  }
  return true;
}
// Passo a passo do cálculo da chave pública, para os logs didáticos. Devolve SÓ
// valores públicos (curva, ponto gerador, chave pública, hash). A chave privada
// entra apenas como entrada e não é devolvida.
export function explainKeyDerivation(privateKeyHex) {
  validatePrivateKey(privateKeyHex);
  const d = BigInt('0x' + privateKeyHex);
  const p = secp256k1.CURVE.p;
  const hex = value => value.toString(16).padStart(64, '0');
  const G = Point.BASE.toAffine();
  const Q = Point.BASE.multiply(d).toAffine();
  const compressed = Point.BASE.multiply(d).toHex(true);
  const mod = value => ((value % p) + p) % p;
  return {
    curve: 'secp256k1',
    p: hex(p), n: hex(CURVE_ORDER), a: '0', b: '7',
    Gx: hex(G.x), Gy: hex(G.y),
    Qx: hex(Q.x), Qy: hex(Q.y),
    onCurve: mod(Q.y * Q.y - Q.x * Q.x * Q.x - 7n) === 0n,
    yParity: Q.y % 2n === 0n ? 'par' : 'ímpar',
    prefix: compressed.slice(0, 2),
    compressed,
    sha256: bytesToHex(sha256(hexToBytes(compressed))),
    fingerprint: fingerprint(compressed),
  };
}
// Só para o modo demonstração: quantas operações a multiplicação d × G faz.
export function scalarCost(privateKeyHex) {
  const bits = BigInt('0x' + privateKeyHex).toString(2);
  return { bits: bits.length, doublings: bits.length - 1, additions: [...bits].filter(b => b === '1').length - 1 };
}
export function publicFromPrivate(hex) {
  validatePrivateKey(hex);
  return Point.BASE.multiply(BigInt('0x' + hex)).toHex(true);
}
