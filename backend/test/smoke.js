const path = require('path');
const { pathToFileURL } = require('url');
const { io } = require('socket.io-client');

const URL = process.env.URL || 'http://localhost:3000';
const CRYPTO_PATH = path.resolve(__dirname, process.env.CRYPTO_PATH || '../../frontend/src/crypto.js');
const run = Date.now();
const name = n => `${n}_${run}`;

let failures = 0;
function check(label, condition) {
    console.log(`${condition ? 'OK   ' : 'FALHA'} ${label}`);
    if (!condition) failures++;
}

const connect = () =>
    new Promise((resolve, reject) => {
        const s = io(URL, { transports: ['websocket'] });
        s.on('connect', () => resolve(s));
        s.on('connect_error', reject);
    });
const emit = (socket, event, data) => new Promise(res => socket.emit(event, data, res));
const once = (socket, event, ms = 2000) =>
    new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('timeout esperando ' + event)), ms);
        socket.once(event, (...args) => { clearTimeout(t); resolve(args); });
    });
const never = (socket, event, ms = 500) =>
    new Promise(resolve => {
        let got = false;
        socket.once(event, () => (got = true));
        setTimeout(() => resolve(!got), ms);
    });
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
    const C = await import(pathToFileURL(CRYPTO_PATH).href);

    const ids = { alice: C.createIdentity(), bob: C.createIdentity(), carol: C.createIdentity() };
    const alice = name('alice'), bob = name('bob'), carol = name('carol');

    // Primeiro acesso de cada identidade = criar conta (create: true); depois, entrar.
    const created = new Set();
    const sign = (ident, userID, ch, create) =>
        C.signRegistration(ident.privateKey, userID, ch.nonce, ch.audience, create ? 'create' : 'login');
    async function login(socket, userID, ident, overrides = {}) {
        const ch = await emit(socket, 'get_auth_challenge', {});
        const create = overrides.create ?? !created.has(userID);
        const result = await emit(socket, 'register_public_key', {
            userID,
            publicKey: ident.publicKey,
            signature: sign(ident, userID, ch, create),
            create,
            ...overrides,
        });
        if (result.success) created.add(userID);
        return result;
    }

    let sAlice = await connect();
    const sBob = await connect();
    let sCarol = await connect();

    // Conexão que nunca se autentica: não pode ver presença nem o diretório de chaves.
    const sLurker = await connect();
    const lurkerQuiet = never(sLurker, 'user_list_update', 2500);

    let r = await login(sAlice, alice, ids.alice);
    check('alice autentica com a própria chave', r.success === true);
    r = await login(sBob, bob, ids.bob);
    check('bob autentica', r.success === true);
    check('socket não autenticado não recebe user_list_update', await lurkerQuiet);
    r = await emit(sLurker, 'request_public_key', { targetUserID: alice });
    check('request_public_key sem autenticação é recusado (não vaza a chave)', r.success === false && !r.publicKey);

    const sMallory = await connect();
    const evil = C.createIdentity();
    r = await login(sMallory, alice, ids.alice, {
        create: false,
        signature: C.signRegistration(evil.privateKey, alice, 'x'.repeat(64), 'chat-ecc-server', 'login'),
    });
    check('impersonar alice (sabendo só a chave pública) é recusado', r.success === false);

    const chTake = await emit(sMallory, 'get_auth_challenge', {});
    r = await emit(sMallory, 'register_public_key', {
        userID: alice, publicKey: evil.publicKey, create: true, signature: sign(evil, alice, chTake, true),
    });
    check('criar conta com nome já usado é recusado (USERNAME_TAKEN) sem trocar a chave', r.success === false && r.code === 'USERNAME_TAKEN');

    const chGhost = await emit(sMallory, 'get_auth_challenge', {});
    r = await emit(sMallory, 'register_public_key', {
        userID: name('fantasma'), publicKey: evil.publicKey, create: false, signature: sign(evil, name('fantasma'), chGhost, false),
    });
    check('entrar numa conta que não existe (UNKNOWN_USER) não cria a conta', r.success === false && r.code === 'UNKNOWN_USER');

    const chBadId = await emit(sMallory, 'get_auth_challenge', {});
    r = await emit(sMallory, 'register_public_key', {
        userID: 'Mallory X', publicKey: evil.publicKey, create: true, signature: sign(evil, 'Mallory X', chBadId, true),
    });
    check('nome fora da política (maiúscula/espaço) é recusado', r.success === false && r.code === 'INVALID_PARAMS');

    const sTwin = await connect();
    const replaced = once(sAlice, 'session_replaced', 3000).then(() => true, () => false);
    r = await login(sTwin, alice, ids.alice, { create: false });
    check('login da mesma conta em outra conexão é aceito...', r.success === true);
    check('...e a sessão anterior recebe session_replaced', await replaced);
    sTwin.disconnect();
    sAlice = await connect();
    r = await login(sAlice, alice, ids.alice, { create: false });
    check('alice volta a autenticar após o teste de sessão única', r.success === true);

    r = await emit(sMallory, 'register_public_key', {
        userID: alice, publicKey: ids.alice.publicKey, signature: 'a'.repeat(128), create: false,
    });
    check('registro sem desafio é recusado', r.success === false);

    const ch = await emit(sMallory, 'get_auth_challenge', {});
    const sig = sign(evil, alice, ch, false);
    r = await emit(sMallory, 'register_public_key', { userID: alice, publicKey: evil.publicKey, signature: sig, create: false });
    check('trocar a chave de alice é recusado (mesmo com assinatura válida da chave nova)', r.success === false);

    r = await emit(sMallory, 'register_public_key', { userID: alice, publicKey: evil.publicKey, signature: sig, create: false });
    check('nonce é de uso único (replay do registro falha)', r.success === false);

    r = await emit(sBob, 'request_public_key', { targetUserID: alice });
    check('chave pública de alice disponível', r.success && r.publicKey === ids.alice.publicKey);

    const pkt = await C.encryptForRecipient('Bom dia', ids.bob.publicKey, ids.alice.privateKey, alice, bob);
    let p = once(sBob, 'receive_encrypted_message');
    r = await emit(sAlice, 'send_encrypted_message', pkt);
    const [got] = await p;
    check('servidor encaminhou a mensagem direta', r.success && r.delivered);
    const dec = await C.decryptAndVerify(got, ids.bob.privateKey, ids.alice.publicKey, bob);
    check('bob decifra "Bom dia"', dec.plaintext === 'Bom dia');
    check('servidor não repassa campos extras', !('lixo' in got));

    r = await emit(sAlice, 'send_encrypted_message', { ...pkt, lixo: 'x', senderID: 'mallory' });
    check('senderID forjado é recusado', r.success === false);
    r = await emit(sAlice, 'send_encrypted_message', { ...pkt, iv: 'zz' });
    check('iv malformado é recusado', r.success === false);

    const tampered = {
        ...got,
        ciphertext: got.ciphertext.slice(0, -1) + (got.ciphertext.endsWith('0') ? '1' : '0'),
    };
    let rejected = false;
    try { await C.decryptAndVerify(tampered, ids.bob.privateKey, ids.alice.publicKey, bob); } catch { rejected = true; }
    check('pacote adulterado é descartado pelo destinatário', rejected);

    r = await emit(sMallory, 'send_encrypted_message', pkt);
    check('socket não autenticado não envia mensagem', r.success === false);

    r = await login(sCarol, carol, ids.carol);
    sCarol.disconnect();
    await sleep(300);
    const offPkt = await C.encryptForRecipient('offline', ids.carol.publicKey, ids.alice.privateKey, alice, carol);
    r = await emit(sAlice, 'send_encrypted_message', offPkt);
    check('mensagem para offline entra na fila', r.success && r.delivered === false);

    sCarol = await connect();
    const pending = once(sCarol, 'pending_messages');
    await login(sCarol, carol, ids.carol, { create: false });
    const [msgs, ack] = await pending;
    check('carol recebe a pendente ao reconectar', msgs.length === 1 && msgs[0].messageId === offPkt.messageId);
    if (typeof ack === 'function') ack({ success: true });
    await sleep(300);

    sCarol.disconnect();
    sCarol = await connect();
    const noPending = never(sCarol, 'pending_messages');
    await login(sCarol, carol, ids.carol, { create: false });
    check('fila vazia depois do ACK', await noPending);

    const members = [alice, bob, carol];
    const groupID = C.newGroupID();
    r = await emit(sAlice, 'create_group', {
        groupID, members, signature: C.signGroupGrant(ids.alice.privateKey, groupID, members, alice),
    });
    check('create_group com assinatura do criador', r.success && r.groupKeys.length === 3);
    const group = r;
    check('cliente valida a concessão do grupo', C.verifyGroupGrant(group, ids.alice.publicKey));
    check('concessão com membro extra (servidor malicioso) é rejeitada',
        !C.verifyGroupGrant({ ...group, members: [...group.members, 'intruso'] }, ids.alice.publicKey));

    const g2 = C.newGroupID();
    r = await emit(sAlice, 'create_group', {
        groupID: g2, members, signature: C.signGroupGrant(ids.bob.privateKey, g2, members, alice),
    });
    check('create_group com assinatura de outra chave é recusado', r.success === false);

    // ---- consentimento: convite / aceite ----
    check('convite: criador aceito, demais convidados',
        group.memberStatus[alice] === 'accepted' && group.memberStatus[bob] === 'invited' && group.memberStatus[carol] === 'invited');
    r = await emit(sAlice, 'send_group_encrypted_message',
        await C.encryptForGroup('antes do aceite', groupID, group.groupKeys, ids.alice.privateKey, alice));
    check('grupo sem nenhum aceite não encaminha mensagens', r.success === false);
    r = await emit(sBob, 'send_group_encrypted_message',
        await C.encryptForGroup('x', groupID, group.groupKeys, ids.bob.privateKey, bob));
    check('convidado não envia ao grupo antes de aceitar', r.success === false);
    r = await emit(sBob, 'accept_group_invite', { groupID });
    check('bob aceita o convite', r.success === true && r.memberStatus[bob] === 'accepted');
    r = await emit(sAlice, 'send_group_encrypted_message',
        await C.encryptForGroup('com carol ainda convidada', groupID, group.groupKeys, ids.alice.privateKey, alice));
    check('bloco para convidada pendente é recusado (GROUP_MEMBERS_CHANGED)', r.success === false && r.code === 'GROUP_MEMBERS_CHANGED');
    r = await emit(sCarol, 'accept_group_invite', { groupID });
    check('carol aceita o convite', r.success === true);
    r = await emit(sCarol, 'accept_group_invite', { groupID });
    check('aceitar de novo (sem convite pendente) é recusado', r.success === false);

    const pBob = once(sBob, 'receive_group_encrypted_message');
    const pCarol = once(sCarol, 'receive_group_encrypted_message');
    const aliceNothing = never(sAlice, 'receive_group_encrypted_message');
    const gp = await C.encryptForGroup('Oi grupo', groupID, group.groupKeys, ids.alice.privateKey, alice);
    r = await emit(sAlice, 'send_group_encrypted_message', gp);
    const [gBob] = await pBob;
    const [gCarol] = await pCarol;
    check('mensagem de grupo entregue', r.success && r.delivered === 2);
    check('bob decifra no grupo', (await C.decryptGroupAndVerify(gBob, ids.bob.privateKey, ids.alice.publicKey, bob)).plaintext === 'Oi grupo');
    check('carol decifra no grupo', (await C.decryptGroupAndVerify(gCarol, ids.carol.privateKey, ids.alice.publicKey, carol)).plaintext === 'Oi grupo');
    check('ciphertext compartilhado, wrappedKey distintos', gBob.ciphertext === gCarol.ciphertext && gBob.wrappedKey !== gCarol.wrappedKey);
    check('alice não recebe a própria mensagem', await aliceNothing);

    let domainRejected = false;
    try { await C.decryptGroupAndVerify({ ...gBob, algorithm: 'x' }, ids.bob.privateKey, ids.alice.publicKey, bob); } catch { domainRejected = true; }
    check('algoritmo inesperado é recusado', domainRejected);

    // ---- saída do grupo ----
    r = await emit(sCarol, 'leave_group', { groupID });
    check('carol sai do grupo', r.success === true);
    const carolQuiet = never(sCarol, 'receive_group_encrypted_message');
    r = await emit(sAlice, 'send_group_encrypted_message',
        await C.encryptForGroup('sem a carol', groupID, group.groupKeys.filter(k => k.username !== carol), ids.alice.privateKey, alice));
    check('depois da saída a mensagem vai só para quem ficou', r.success === true && r.delivered === 1);
    check('quem saiu não recebe mais mensagens do grupo', await carolQuiet);
    r = await emit(sAlice, 'send_group_encrypted_message',
        await C.encryptForGroup('com a carol', groupID, group.groupKeys, ids.alice.privateKey, alice));
    check('bloco para quem saiu é recusado', r.success === false && r.code === 'GROUP_MEMBERS_CHANGED');

    const dave = C.createIdentity();
    const sDave = await connect();
    await login(sDave, name('dave'), dave);
    r = await emit(sDave, 'send_group_encrypted_message', { ...gp, senderID: name('dave') });
    check('não-membro não envia ao grupo', r.success === false);

    const sSpam = await connect();
    let blocked = false;
    for (let i = 0; i < 60 && !blocked; i++) {
        const res = await emit(sSpam, 'request_public_key', { targetUserID: alice });
        if (!res.success && /Muitas/.test(res.message)) blocked = true;
    }
    check('rate limit bloqueia excesso de requisições', blocked);

    const rotated = C.createIdentity();
    const chBad = await emit(sBob, 'get_auth_challenge', {});
    r = await emit(sBob, 'register_public_key', {
        userID: bob,
        publicKey: rotated.publicKey,
        signature: sign(rotated, bob, chBad, false),
        create: false,
        previousPublicKey: ids.bob.publicKey,
        rotationSignature: C.signKeyRotation(rotated.privateKey, bob, ids.bob.publicKey, rotated.publicKey, chBad.nonce),
    });
    check('rotação sem a chave privada atual é recusada', r.success === false);

    const chRotate = await emit(sBob, 'get_auth_challenge', {});
    r = await emit(sBob, 'register_public_key', {
        userID: bob,
        publicKey: rotated.publicKey,
        signature: sign(rotated, bob, chRotate, false),
        create: false,
        previousPublicKey: ids.bob.publicKey,
        rotationSignature: C.signKeyRotation(ids.bob.privateKey, bob, ids.bob.publicKey, rotated.publicKey, chRotate.nonce),
    });
    check('rotação assinada pela chave atual é aceite', r.success === true);

    r = await emit(sAlice, 'request_public_key', { targetUserID: bob });
    check('chave pública atualizada após rotação', r.success && r.publicKey === rotated.publicKey);

    const aliceNext = C.createIdentity();
    const chAlice = await emit(sAlice, 'get_auth_challenge', {});
    r = await emit(sAlice, 'register_public_key', {
        userID: alice,
        publicKey: aliceNext.publicKey,
        signature: sign(aliceNext, alice, chAlice, false),
        create: false,
        previousPublicKey: ids.alice.publicKey,
        rotationSignature: C.signKeyRotation(ids.alice.privateKey, alice, ids.alice.publicKey, aliceNext.publicKey, chAlice.nonce),
    });
    check('criador de grupo não troca a chave sem recriar o grupo', r.success === false);

    [sAlice, sBob, sCarol, sMallory, sDave, sSpam, sLurker].forEach(s => s.disconnect());
    console.log(failures === 0 ? '\nTodos os testes passaram.' : `\n${failures} teste(s) falharam.`);
    process.exit(failures === 0 ? 0 : 1);
}

main().catch(err => { console.error('Erro no teste:', err); process.exit(1); });
