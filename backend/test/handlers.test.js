// Testes de lógica dos handlers do Socket.IO (autenticação, presença, grupos).
//
// Rodam SEM Postgres, SEM socket.io e SEM @noble instalados: esses três são
// substituídos por dublês (veja `Module._load` abaixo). O que é testado é o código
// real de src/socket/**; o que NÃO é testado aqui é criptografia real e SQL real
// (para isso use `npm run smoke` com o servidor e o banco de pé).
process.env.LOG_FILE = 'false'; // os testes não gravam arquivo de log
process.env.LOG_LEVEL = process.env.LOG_LEVEL || 'error';
const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('module');

// ---------- dublês -------------------------------------------------------------
const fakeSig = pub => (pub + pub).slice(0, 128); // 128 hex, "válida" só para essa chave
const pubOf = c => '02' + c.repeat(64).slice(0, 64);

const db = {};
function resetDb() {
    Object.assign(db, {
        raceCreate: false, deleteCalls: [], keys: new Map(), groupsPersisted: [], statusCalls: [], discardGroupCalls: [],
        persistUserPublicKey: async (u, k) => { db.keys.set(u, k); return { user_id: u, public_key: k }; },
        createUser: async (u, k) => { if (db.raceCreate || db.keys.has(u)) return null; db.keys.set(u, k); return { user_id: u, public_key: k }; },
        rotateUserKey: async (u, prev, k) => { if (db.keys.get(u) !== prev) return null; db.keys.set(u, k); return { user_id: u, public_key: k }; },
        getPersistedPublicKey: async u => (db.raceCreate ? null : db.keys.get(u) || null),
        loadPersistedGroups: async () => {},
        discardPendingMessages: async () => {},
        getPendingMessages: async () => [],
        markMessagesDelivered: async () => {},
        persistDirectMessage: async () => 1,
        getDirectHistory: async () => [],
        deleteCalls: [],
        deleteDirectConversation: async (u, p) => { db.deleteCalls.push(['conv', u, p]); return 3; },
        deleteAllMessagesOf: async u => { db.deleteCalls.push(['all', u]); return { count: 5, peers: ['bob', 'carol'] }; },
        persistGroup: async (id, g) => { db.groupsPersisted.push({ id, g: JSON.parse(JSON.stringify(g)) }); },
        persistGroupMessages: async packets => packets.map((packet, i) => ({ dbId: i + 1, packet })),
        setGroupMemberStatus: async (groupID, userID, status) => { db.statusCalls.push({ groupID, userID, status }); return true; },
        discardPendingGroupMessages: async (userID, groupID) => { db.discardGroupCalls.push({ userID, groupID }); },
    });
}
resetDb();

const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (request === '@noble/curves/secp256k1') {
        return {
            secp256k1: {
                verify: (sig, _hash, pub) => sig === fakeSig(pub),
                ProjectivePoint: { fromHex: h => { if (!/^[0-9a-f]{66}$/i.test(h)) throw new Error('ponto inválido'); return {}; } },
            },
        };
    }
    if (request === '@noble/hashes/sha256') return { sha256: x => x };
    if (request === '../../database' || request === '../database') return db;
    return origLoad.apply(this, arguments);
};

const setupSocket = require('../src/socket');
const shared = require('../src/socket/utils/shared');
const { users, publicKeys, groups, messageQueue } = require('../src/state/runtimeState');

class FakeSocket {
    constructor(io, id) { this.io = io; this.id = id; this.data = {}; this.handlers = new Map(); this.middlewares = []; this.rooms = new Set(); this.received = []; }
    on(ev, fn) { this.handlers.set(ev, fn); }
    join(room) { this.rooms.add(room); }
    emit(ev, ...args) { this.received.push({ ev, args }); }
    timeout() { return { emit: (ev, ...args) => { const cb = args.pop(); this.received.push({ ev, args }); cb(null, { success: true }); } }; }
    use(fn) { this.middlewares.push(fn); }
    // Passa pelos middlewares (como no Socket.IO real) antes de chamar o handler.
    call(ev, payload) {
        return new Promise(res => {
            const packet = [ev, payload, res];
            let i = 0;
            const next = () => (i < this.middlewares.length ? this.middlewares[i++](packet, next) : this.handlers.get(ev)(packet[1], packet[2]));
            next();
        });
    }
    events(ev) { return this.received.filter(r => r.ev === ev); }
    disconnect() { this.handlers.get('disconnect')?.(); this.io.sockets.delete(this.id); this.rooms.clear(); }
}
class FakeIO {
    constructor() { this.sockets = new Map(); this.n = 0; }
    on(_ev, cb) { this.onConnection = cb; }
    connect() { const s = new FakeSocket(this, `sock${++this.n}`); this.sockets.set(s.id, s); this.onConnection(s); return s; }
    to(target) {
        return {
            emit: (ev, ...args) => {
                const list = this.sockets.has(target) ? [this.sockets.get(target)] : [...this.sockets.values()].filter(s => s.rooms.has(target));
                list.forEach(s => s.emit(ev, ...args));
            },
        };
    }
    emit() { throw new Error('io.emit(): broadcast para TODOS os sockets, inclusive não autenticados'); }
}

function setup() {
    resetDb();
    users.clear(); publicKeys.clear(); groups.clear(); messageQueue.clear();
    const io = new FakeIO();
    setupSocket(io);
    return io;
}
// Cria a conta na primeira vez e entra nas seguintes (como faz a tela de login).
async function login(socket, userID, extra = {}) {
    const pub = extra.publicKey || pubOf(userID[0]);
    const ch = await socket.call('get_auth_challenge', {});
    assert.ok(ch.success && ch.nonce && ch.audience);
    const create = extra.create ?? !db.keys.has(userID);
    return socket.call('register_public_key', { userID, publicKey: pub, signature: fakeSig(pub), create, ...extra });
}
async function threeUsers() {
    const io = setup();
    const s = { alice: io.connect(), bob: io.connect(), carol: io.connect() };
    for (const id of Object.keys(s)) assert.equal((await login(s[id], id)).success, true, `login ${id}`);
    return { io, ...s };
}
const hex = (c, n) => c.repeat(n);
function groupMessage(groupID, from, to, extra = {}) {
    return {
        version: shared.PROTOCOL_VERSION, algorithm: shared.GROUP_ALGORITHM, groupID, senderID: from,
        messageId: hex('a', 32), sentAt: Date.now(), ePub: pubOf('e'), iv: hex('1', 24), ciphertext: hex('2', 40),
        encryptedBlocks: to.map(username => ({ username, wrappedKey: hex('3', 120), signature: fakeSig(pubOf(from[0])) })),
        ...extra,
    };
}
async function createGroup(creatorSocket, creator, members) {
    const groupID = hex('c', 32);
    const res = await creatorSocket.call('create_group', { groupID, members, signature: fakeSig(pubOf(creator[0])) });
    assert.equal(res.success, true, JSON.stringify(res));
    return res;
}

// ---------- C5: presença e diretório de chaves ----------------------------------
test('C5: user_list_update vai só para sockets autenticados', async () => {
    const io = setup();
    const lurker = io.connect(); // conectado, nunca se autentica
    const alice = io.connect();
    const bob = io.connect();

    await login(alice, 'alice');
    assert.equal(lurker.events('user_list_update').length, 0, 'não autenticado não recebe presença');
    assert.deepEqual(alice.events('user_list_update').at(-1).args[0], ['alice']);

    await login(bob, 'bob');
    assert.deepEqual(alice.events('user_list_update').at(-1).args[0].sort(), ['alice', 'bob']);
    assert.equal(lurker.events('user_list_update').length, 0);

    bob.disconnect();
    assert.deepEqual(alice.events('user_list_update').at(-1).args[0], ['alice']);
    assert.equal(lurker.events('user_list_update').length, 0, 'nem na desconexão de outro usuário');
});

test('C5: request_public_key exige autenticação (e o rate limit continua valendo antes)', async () => {
    const io = setup();
    const alice = io.connect();
    const lurker = io.connect();
    await login(alice, 'alice');

    const denied = await lurker.call('request_public_key', { targetUserID: 'alice' });
    assert.equal(denied.success, false);
    assert.equal(denied.publicKey, undefined, 'não vaza a chave');

    const ok = await alice.call('request_public_key', { targetUserID: 'alice' });
    assert.equal(ok.success, true);
    assert.equal(ok.publicKey, pubOf('a'));

    let limited = false;
    for (let i = 0; i < 60 && !limited; i++) {
        const r = await lurker.call('request_public_key', { targetUserID: 'alice' });
        if (/Muitas/.test(r.message || '')) limited = true;
    }
    assert.ok(limited, 'sockets não autenticados continuam sujeitos ao rate limit');
});

test('C5: autenticação por desafio continua exigindo assinatura válida e nonce de uso único', async () => {
    const io = setup();
    const s = io.connect();
    const pub = pubOf('a');
    const bad = await s.call('get_auth_challenge', {}).then(() => s.call('register_public_key', { userID: 'alice', publicKey: pub, signature: 'a'.repeat(128), create: true }));
    assert.equal(bad.success, false);
    assert.equal(s.rooms.has(shared.AUTH_ROOM), false, 'falha de autenticação não entra na sala de autenticados');
    const noChallenge = await s.call('register_public_key', { userID: 'alice', publicKey: pub, signature: fakeSig(pub), create: true });
    assert.equal(noChallenge.success, false, 'sem desafio ativo (nonce já consumido)');
    assert.equal((await login(s, 'alice')).success, true);
    assert.equal(s.rooms.has(shared.AUTH_ROOM), true);
});

// ---------- A: autenticidade (criar x entrar, IDs, nonce, sessão única) -------------
test('A: nome de usuário já usado não pode ser criado de novo; entrar na conta existente funciona', async () => {
    const io = setup();
    const first = io.connect(); const other = io.connect();
    assert.equal((await login(first, 'alice')).success, true);

    const taken = await login(other, 'alice', { create: true, publicKey: pubOf('d') });
    assert.equal(taken.success, false);
    assert.equal(taken.code, 'USERNAME_TAKEN');
    assert.equal(db.keys.get('alice'), pubOf('a'), 'chave original intacta');
    assert.equal(other.rooms.has(shared.AUTH_ROOM), false);
});

test('A: createUser atômico perdeu a corrida => USERNAME_TAKEN (sem sobrescrever)', async () => {
    const io = setup();
    const s = io.connect();
    db.raceCreate = true; // a checagem não vê o usuário, mas o INSERT atômico perde a corrida
    const r = await login(s, 'alice', { create: true });
    assert.equal(r.code, 'USERNAME_TAKEN');
    assert.equal(users.size, 0);
});

test('A: entrar numa conta inexistente => UNKNOWN_USER; criar exige intenção explícita', async () => {
    const io = setup();
    const s = io.connect();
    const r = await login(s, 'ghost', { create: false, publicKey: pubOf('d') });
    assert.equal(r.success, false);
    assert.equal(r.code, 'UNKNOWN_USER');
    assert.equal(db.keys.has('ghost'), false, 'login nunca cria conta');
});

test('A: entrar com chave diferente da conta é recusado (só rotação assinada troca a chave)', async () => {
    const io = setup();
    const a = io.connect(); const m = io.connect();
    await login(a, 'alice');
    const r = await login(m, 'alice', { create: false, publicKey: pubOf('e') });
    assert.equal(r.success, false);
    assert.equal(r.code, 'KEY_MISMATCH');
    assert.equal(db.keys.get('alice'), pubOf('a'));
});

test('A: rotação assinada pela chave atual funciona e usa troca atômica', async () => {
    const io = setup();
    const a = io.connect();
    await login(a, 'alice');
    const next = pubOf('f');
    const r = await login(io.connect(), 'alice', {
        create: false, publicKey: next, previousPublicKey: pubOf('a'), rotationSignature: fakeSig(pubOf('a')),
    });
    assert.equal(r.success, true);
    assert.equal(db.keys.get('alice'), next);
});

test('A: IDs fora da política são recusados (maiúsculas, espaços, curtos, unicode, longos)', async () => {
    const io = setup();
    for (const bad of ['Alice', 'alice ', 'al', 'аlice', ' alice', 'a'.repeat(33), 'a b c', '../etc', '-abc']) {
        const s = io.connect();
        const pub = pubOf('a');
        await s.call('get_auth_challenge', {});
        const r = await s.call('register_public_key', { userID: bad, publicKey: pub, signature: fakeSig(pub), create: true });
        assert.equal(r.success, false, `deveria recusar ${JSON.stringify(bad)}`);
        assert.equal(r.code, 'INVALID_PARAMS');
    }
    assert.equal(db.keys.size, 0);
});

test('A: desafio expira (60 s) e só vale uma vez', async () => {
    const io = setup();
    const s = io.connect();
    const pub = pubOf('a');
    await s.call('get_auth_challenge', {});
    s.data.nonceAt = Date.now() - 61_000;
    const late = await s.call('register_public_key', { userID: 'alice', publicKey: pub, signature: fakeSig(pub), create: true });
    assert.equal(late.code, 'CHALLENGE_EXPIRED');
    assert.equal(db.keys.has('alice'), false);

    await s.call('get_auth_challenge', {});
    assert.equal((await s.call('register_public_key', { userID: 'alice', publicKey: pub, signature: fakeSig(pub), create: true })).success, true);
    const replay = await s.call('register_public_key', { userID: 'alice', publicKey: pub, signature: fakeSig(pub), create: false });
    assert.equal(replay.success, false, 'nonce consumido');
});

test('A: o desafio informa o audience e a assinatura de assinatura inválida é recusada', async () => {
    const io = setup();
    const s = io.connect();
    const ch = await s.call('get_auth_challenge', {});
    assert.equal(ch.audience, shared.AUTH_AUDIENCE);
    const r = await s.call('register_public_key', { userID: 'alice', publicKey: pubOf('a'), signature: 'b'.repeat(128), create: true });
    assert.equal(r.code, 'BAD_SIGNATURE');
});

test('A: o mesmo socket não pode se autenticar como outro usuário', async () => {
    const io = setup();
    const s = io.connect();
    await login(s, 'alice');
    const r = await login(s, 'bobby');
    assert.equal(r.success, false);
    assert.equal(r.code, 'ALREADY_AUTHENTICATED');
    assert.equal(db.keys.has('bobby'), false);
    assert.equal(users.get(s.id).userID, 'alice');
});

test('A: sessão única — novo login encerra a anterior e avisa o dono', async () => {
    const io = setup();
    const first = io.connect(); const second = io.connect();
    await login(first, 'alice');
    assert.equal((await login(second, 'alice')).success, true);

    assert.equal(first.events('session_replaced').length, 1);
    assert.equal(io.sockets.has(first.id), false, 'primeira conexão encerrada');
    assert.equal([...users.values()].filter(u => u.userID === 'alice').length, 1);
    assert.equal(users.get(second.id).userID, 'alice');
});

// ---------- apagar histórico para os dois lados --------------------------------------
test('apagar conversa: remove no banco, avisa o outro lado online e recusa sem autenticação/ID inválido', async () => {
    const { alice, bob, carol } = await threeUsers();
    const res = await alice.call('delete_conversation', { peerID: 'bob' });
    assert.deepEqual(res, { success: true, deleted: 3 });
    assert.deepEqual(db.deleteCalls, [['conv', 'alice', 'bob']]);
    assert.deepEqual(bob.events('conversation_deleted').at(-1).args[0], { peerID: 'alice' });
    assert.equal(carol.events('conversation_deleted').length, 0, 'terceiros não são avisados');

    const lurker = alice.io.connect();
    assert.equal((await lurker.call('delete_conversation', { peerID: 'bob' })).success, false, 'sem autenticação');
    assert.equal((await alice.call('delete_conversation', { peerID: 'alice' })).success, false, 'não apaga consigo mesmo');
    assert.equal((await alice.call('delete_conversation', { peerID: 'Bob X' })).success, false, 'ID inválido');
    assert.equal(db.deleteCalls.length, 1, 'nada foi apagado nos casos recusados');
});

test('apagar conversa com contato offline: apaga no banco e não falha', async () => {
    const io = setup();
    const alice = io.connect();
    await login(alice, 'alice');
    const res = await alice.call('delete_conversation', { peerID: 'bobby' });
    assert.equal(res.success, true);
});

test('apagar todo o histórico: remove tudo do usuário e avisa cada contato online', async () => {
    const { alice, bob, carol } = await threeUsers();
    const res = await bob.call('delete_all_history', {});
    assert.deepEqual(res, { success: true, deleted: 5, peers: 2 });
    assert.deepEqual(db.deleteCalls, [['all', 'bob']]);
    assert.equal(alice.events('conversation_deleted').length, 0, 'só os pares devolvidos pelo banco são avisados');
    assert.deepEqual(carol.events('conversation_deleted').at(-1).args[0], { peerID: 'bob' });
});

// ---------- I6: grupos com consentimento -------------------------------------------
test('I6: criar grupo => criador aceito, demais convidados; convidado é notificado', async () => {
    const { alice, bob, carol } = await threeUsers();
    const res = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);

    assert.deepEqual(res.memberStatus, { alice: 'accepted', bob: 'invited', carol: 'invited' });
    assert.deepEqual(db.groupsPersisted[0].g.status, { alice: 'accepted', bob: 'invited', carol: 'invited' }, 'estado persistido');
    assert.equal(bob.events('group_created').at(-1).args[0].memberStatus.bob, 'invited');
    assert.equal(carol.events('group_created').length, 1);
});

test('I6: convidado não envia nem recebe até aceitar; grupo sem aceitos não aceita envio', async () => {
    const { alice, bob, carol } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);

    const noOne = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob', 'carol']));
    assert.equal(noOne.success, false);
    assert.match(noOne.message, /ninguém aceitou/);
    assert.equal(bob.events('receive_group_encrypted_message').length, 0);
    assert.equal(carol.events('receive_group_encrypted_message').length, 0);

    const fromInvited = await bob.call('send_group_encrypted_message', groupMessage(groupID, 'bob', ['alice', 'carol']));
    assert.equal(fromInvited.success, false);
    assert.match(fromInvited.message, /não faz parte/);
});

test('I6: aceitar convite habilita envio só para quem aceitou', async () => {
    const { alice, bob, carol } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);

    const acc = await bob.call('accept_group_invite', { groupID });
    assert.equal(acc.success, true);
    assert.equal(acc.memberStatus.bob, 'accepted');
    assert.deepEqual(db.statusCalls.at(-1), { groupID, userID: 'bob', status: 'accepted' });
    for (const s of [alice, bob, carol]) assert.equal(s.events('group_updated').at(-1).args[0].memberStatus.bob, 'accepted', 'todos são avisados');

    // carol ainda convidada: mensagem só para bob
    const sent = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob']));
    assert.equal(sent.success, true, JSON.stringify(sent));
    assert.equal(sent.delivered, 1);
    assert.equal(bob.events('receive_group_encrypted_message').length, 1);
    assert.equal(carol.events('receive_group_encrypted_message').length, 0, 'convidada não recebe');
});

test('I6: bloco para membro ainda convidado, ou faltando um aceito, devolve GROUP_MEMBERS_CHANGED com estado novo', async () => {
    const { alice, bob, carol } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);
    await bob.call('accept_group_invite', { groupID });

    const withInvited = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob', 'carol']));
    assert.equal(withInvited.success, false);
    assert.equal(withInvited.code, 'GROUP_MEMBERS_CHANGED');
    assert.equal(withInvited.group.memberStatus.carol, 'invited');
    assert.equal(carol.events('receive_group_encrypted_message').length, 0, 'nada vaza para a convidada');

    await carol.call('accept_group_invite', { groupID });
    const missing = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob']));
    assert.equal(missing.code, 'GROUP_MEMBERS_CHANGED', 'carol aceitou entre o estado do cliente e o envio');

    const both = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob', 'carol']));
    assert.equal(both.success, true);
    assert.equal(both.delivered, 2);
});

test('I6: aceite só vale com convite pendente e para membro do grupo', async () => {
    const { io, alice, bob } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob']);
    const dave = io.connect(); await login(dave, 'dave');

    assert.equal((await dave.call('accept_group_invite', { groupID })).success, false, 'não-membro');
    assert.equal((await alice.call('accept_group_invite', { groupID })).success, false, 'criador já está aceito');
    assert.equal((await bob.call('accept_group_invite', { groupID })).success, true);
    const again = await bob.call('accept_group_invite', { groupID });
    assert.equal(again.success, false);
    assert.match(again.message, /convite pendente/);
    assert.equal((await bob.call('accept_group_invite', { groupID: 'zz' })).success, false, 'id malformado');
    const lurker = io.connect();
    assert.equal((await lurker.call('accept_group_invite', { groupID })).success, false, 'não autenticado');
    assert.equal(db.statusCalls.length, 1, 'só o aceite legítimo foi persistido');
});

test('I6: recusar convite e sair do grupo; saída descarta pendentes e corta a entrega', async () => {
    const { alice, bob, carol } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);
    await bob.call('accept_group_invite', { groupID });

    // carol recusa sem nunca ter aceitado (já recebeu 1 atualização: o aceite do bob)
    const carolUpdatesBefore = carol.events('group_updated').length;
    const declined = await carol.call('leave_group', { groupID });
    assert.equal(declined.success, true);
    assert.deepEqual(db.statusCalls.at(-1), { groupID, userID: 'carol', status: 'left' });
    assert.deepEqual(db.discardGroupCalls.at(-1), { userID: 'carol', groupID }, 'pendentes do grupo descartados');
    assert.equal(alice.events('group_updated').at(-1).args[0].memberStatus.carol, 'left');

    // bob (aceito) sai depois de já participar
    assert.equal((await bob.call('leave_group', { groupID })).success, true);
    assert.equal(carol.events('group_updated').length, carolUpdatesBefore, 'quem saiu não recebe mais atualizações do grupo');
    const again = await bob.call('leave_group', { groupID });
    assert.equal(again.success, false);
    assert.match(again.message, /já saiu/);

    // com todos fora, alice (única aceita) não consegue enviar
    const alone = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob']));
    assert.equal(alone.success, false);
    assert.equal(bob.events('receive_group_encrypted_message').length, 0);
});

test('I6: quem saiu não reaparece com o grupo ao reconectar; quem tem convite pendente vê o convite', async () => {
    const { io, alice, bob, carol } = await threeUsers();
    const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);
    await bob.call('leave_group', { groupID }); // bob recusa

    bob.disconnect(); carol.disconnect();
    const bob2 = io.connect(); await login(bob2, 'bob');
    const carol2 = io.connect(); await login(carol2, 'carol');

    assert.deepEqual(bob2.events('your_groups').at(-1).args[0], [], 'bob saiu: não recebe o grupo');
    const mine = carol2.events('your_groups').at(-1).args[0];
    assert.equal(mine.length, 1);
    assert.equal(mine[0].memberStatus.carol, 'invited', 'carol continua com o convite pendente');
});

test('I6: grupos antigos (sem estado persistido) continuam funcionando como "aceitos"', async () => {
    const { alice, bob } = await threeUsers();
    const groupID = hex('d', 32);
    groups.set(groupID, { members: ['alice', 'bob'], createdBy: 'alice', signature: fakeSig(pubOf('a')) }); // sem `status`
    const sent = await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob']));
    assert.equal(sent.success, true, JSON.stringify(sent));
    assert.equal(bob.events('receive_group_encrypted_message').length, 1);
    assert.equal(shared.memberStatus(groups.get(groupID), 'bob'), 'accepted');
});


// ---------- logs: o que é registrado e o que nunca pode aparecer -------------------
const log = require('../src/logger');

async function captureLogs(fn) {
    const entries = [];
    log.setLevel('debug');
    log.setSink(entry => entries.push(entry));
    try { await fn(); } finally { log.setSink(null); log.setLevel('error'); }
    return entries;
}
const eventsOf = entries => entries.map(e => `${e.category}.${e.event}`);

test('LOG: criação de conta e login registram desafio, prova de posse e chave (com fingerprint)', async () => {
    const entries = await captureLogs(async () => {
        const io = setup();
        const a = io.connect();
        await login(a, 'alice');              // cria
        a.disconnect();
        await login(io.connect(), 'alice');   // entra
    });
    const names = eventsOf(entries);
    for (const expected of ['auth.challenge_issued', 'auth.signature_ok', 'key.key_registered', 'key.key_login', 'auth.authenticated', 'conn.connected', 'conn.disconnected', 'req.get_auth_challenge']) {
        assert.ok(names.includes(expected), `faltou ${expected}; houve: ${[...new Set(names)].join(', ')}`);
    }
    const registered = entries.find(e => e.event === 'key_registered');
    assert.match(registered.data.fingerprint, /^([0-9a-f]{4} ){9}[0-9a-f]{4}$/);
    assert.equal(registered.data.userID, 'alice');
});

test('LOG: troca de chave registra as duas impressões digitais e o descarte de pendentes', async () => {
    const entries = await captureLogs(async () => {
        const io = setup();
        await login(io.connect(), 'alice');
        await login(io.connect(), 'alice', {
            create: false, publicKey: pubOf('f'), previousPublicKey: pubOf('a'), rotationSignature: fakeSig(pubOf('a')),
        });
    });
    const rotated = entries.find(e => e.event === 'key_rotated');
    assert.ok(rotated, 'key_rotated');
    assert.notEqual(rotated.data.oldFingerprint, rotated.data.newFingerprint);
    assert.ok(eventsOf(entries).includes('key.rotation_verified'));
    assert.ok(eventsOf(entries).includes('key.pending_discarded'));
    assert.ok(eventsOf(entries).includes('auth.session_replaced'), 'a sessão antiga é encerrada');
});

test('LOG: falhas de autenticação aparecem com o código, e nada vaza segredo nem conteúdo', async () => {
    const entries = await captureLogs(async () => {
        const io = setup();
        const a = io.connect();
        await login(a, 'alice');
        const m = io.connect();
        await login(m, 'alice', { create: false, publicKey: pubOf('e') });   // KEY_MISMATCH
        await login(io.connect(), 'alice', { create: true, publicKey: pubOf('d') }); // USERNAME_TAKEN
    });
    const refused = entries.filter(e => e.category === 'req' && e.event === 'register_public_key' && e.data.out.success === false);
    assert.deepEqual(refused.map(e => e.data.out.code).sort(), ['KEY_MISMATCH', 'USERNAME_TAKEN']);
    const dump = JSON.stringify(entries);
    assert.doesNotMatch(dump, /privateKey|"password"|plaintext/i);
});

test('LOG: mensagens e grupos são registrados sem texto, só com metadados', async () => {
    const entries = await captureLogs(async () => {
        const { alice, bob, carol } = await threeUsers();
        const { groupID } = await createGroup(alice, 'alice', ['alice', 'bob', 'carol']);
        await bob.call('accept_group_invite', { groupID });
        await carol.call('leave_group', { groupID });
        await alice.call('send_group_encrypted_message', groupMessage(groupID, 'alice', ['bob']));
        await alice.call('delete_conversation', { peerID: 'bob' });
        await alice.call('request_public_key', { targetUserID: 'bob' });
    });
    const names = eventsOf(entries);
    for (const expected of ['group.group_created', 'group.invite_accepted', 'group.group_left', 'group.group_message', 'msg.conversation_deleted', 'key.key_lookup']) {
        assert.ok(names.includes(expected), `faltou ${expected}`);
    }
    const message = entries.find(e => e.event === 'group_message');
    assert.equal(message.data.ciphertextBytes, 20);
    assert.deepEqual(message.data.recipients, ['bob']);
    // O payload bruto do pacote nunca é gravado por inteiro: o texto cifrado vira "[N bytes cifrados]".
    const sent = entries.find(e => e.category === 'req' && e.event === 'send_group_encrypted_message');
    assert.match(JSON.stringify(sent.data.in), /bytes cifrados/);
    assert.doesNotMatch(JSON.stringify(entries), new RegExp(hex('2', 40)));
});
