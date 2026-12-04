const { secp256k1 } = require('@noble/curves/secp256k1');
const { sha256 } = require('@noble/hashes/sha256');
const { users, publicKeys, groups } = require('../../state/runtimeState');

const MAX_GROUP_SIZE = 100;
const PROTOCOL_VERSION = 4;
const DIRECT_ALGORITHM = 'Hybrid-ECDHE-HKDF-AES256GCM-direct-v4';
const GROUP_ALGORITHM = 'Hybrid-ECDHE-HKDF-AES256GCM-group-v4';
const DIRECT_DOMAIN = 'chat-ecc/direct/v4';
const GROUP_DOMAIN = 'chat-ecc/group/v4';
const REGISTER_DOMAIN = 'chat-ecc/register/v1';
const GROUP_GRANT_DOMAIN = 'chat-ecc/group-grant/v1';
const KEY_ROTATION_DOMAIN = 'chat-ecc/key-rotation/v1';
const RATE_WINDOW_MS = 10_000;
const RATE_MAX_EVENTS = 40;

// O desafio de autenticação vale por pouco tempo e por uma única tentativa.
const NONCE_TTL_MS = 60_000;
// Amarra a assinatura a este servidor (um desafio assinado aqui não serve em outro).
const AUTH_AUDIENCE = process.env.AUTH_AUDIENCE || 'chat-ecc-server';

// Sala do Socket.IO com os sockets que já provaram posse da chave. Eventos de
// presença só são emitidos para ela (nunca para conexões não autenticadas).
const AUTH_ROOM = 'authenticated';

// Estado de cada membro num grupo. A lista `members` (assinada pelo criador)
// inclui todos; só quem está 'accepted' recebe/envia mensagens.
const GROUP_STATUS = Object.freeze({ ACCEPTED: 'accepted', INVITED: 'invited', LEFT: 'left' });

function reply(callback, data) {
    if (typeof callback === 'function') callback(data);
}

// Identificador canônico: minúsculas, 3 a 32 caracteres. Sem espaços nem maiúsculas,
// para que "Alice", "alice " e "аlice" (cirílico) não virem identidades parecidas.
const ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,31}$/;
function isValidID(value) {
    return typeof value === 'string' && ID_PATTERN.test(value);
}

const isHex = (value, length) =>
    typeof value === 'string' &&
    value.length > 0 &&
    value.length % 2 === 0 &&
    (length === undefined || value.length === length) &&
    /^[0-9a-f]+$/i.test(value);
const isPointHex = value => isHex(value, 66);
const isSignatureHex = value => isHex(value, 128);
const isMessageID = value => isHex(value, 32);
const isTimestamp = value => Number.isSafeInteger(value) && value > 0;

function isValidPublicKey(value) {
    if (!isPointHex(value)) return false;
    try {
        secp256k1.ProjectivePoint.fromHex(value);
        return true;
    } catch {
        return false;
    }
}

function verifySignature(domain, fields, signature, publicKey) {
    try {
        const bytes = new TextEncoder().encode(`${domain}\n${JSON.stringify(fields)}`);
        return secp256k1.verify(signature, sha256(bytes), publicKey);
    } catch {
        return false;
    }
}

function allowed(socket) {
    const now = Date.now();
    const hits = (socket.data.hits || []).filter(t => now - t < RATE_WINDOW_MS);
    hits.push(now);
    socket.data.hits = hits;
    return hits.length <= RATE_MAX_EVENTS;
}

const sortedMembers = members => [...new Set(members)].sort();

// Grupos antigos (sem estado persistido) contam como aceitos.
function memberStatus(group, userID) {
    return group?.status?.[userID] ?? GROUP_STATUS.ACCEPTED;
}

function acceptedMembers(group) {
    return group.members.filter(id => memberStatus(group, id) === GROUP_STATUS.ACCEPTED);
}

function emitUserList(io) {
    io.to(AUTH_ROOM).emit('user_list_update', onlineUserIDs());
}

function findSocketID(userID) {
    for (const [id, user] of users.entries()) {
        if (user.userID === userID) return id;
    }
    return null;
}

function onlineUserIDs() {
    return [...new Set(Array.from(users.values(), user => user.userID))];
}

module.exports = {
    users, publicKeys, groups,
    MAX_GROUP_SIZE, NONCE_TTL_MS, AUTH_AUDIENCE, ID_PATTERN, PROTOCOL_VERSION, DIRECT_ALGORITHM, GROUP_ALGORITHM,
    AUTH_ROOM, GROUP_STATUS, memberStatus, acceptedMembers, emitUserList,
    DIRECT_DOMAIN, GROUP_DOMAIN, REGISTER_DOMAIN, GROUP_GRANT_DOMAIN, KEY_ROTATION_DOMAIN,
    reply, isValidID, isHex, isPointHex, isSignatureHex, isMessageID, isTimestamp,
    isValidPublicKey, verifySignature, allowed, sortedMembers, findSocketID, onlineUserIDs,
};
