// Testa o que a camada de repositório ENVIA ao Postgres (texto SQL e parâmetros)
// e como ela interpreta as linhas devolvidas, usando um `pool` simulado.
// NÃO valida o SQL contra um Postgres real: rode `npm run smoke` com o banco de pé.
process.env.LOG_FILE = 'false'; // os testes não gravam arquivo de log
process.env.LOG_LEVEL = process.env.LOG_LEVEL || 'error';
const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('module');

const calls = [];
let nextRows = [];
let nextRowCount = 1;
const fakeClient = {
    query: async (sql, params) => { calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params }); return { rows: nextRows, rowCount: nextRowCount }; },
    release() {},
};
const fakePool = { query: fakeClient.query, connect: async () => fakeClient };

const origLoad = Module._load;
Module._load = function (request) {
    if (request === '../config/database') return { pool: fakePool };
    return origLoad.apply(this, arguments);
};

const userRepo = require('../src/repositories/userRepository');
const groupRepo = require('../src/repositories/groupRepository');
const messageRepo = require('../src/repositories/messageRepository');
const { groups } = require('../src/state/runtimeState');

const GID = 'c'.repeat(32);
const UUID = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
test.beforeEach(() => { calls.length = 0; nextRows = []; nextRowCount = 1; });

test('migração: adiciona a coluna status de forma idempotente, preservando grupos antigos como accepted', async () => {
    await groupRepo.ensureGroupSchema();
    assert.equal(calls.length, 1);
    assert.match(calls[0].sql, /ALTER TABLE group_members ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'accepted'/);
});

test('persistGroup grava o status de cada membro (criador aceito, convidados invited)', async () => {
    await groupRepo.persistGroup(GID, {
        members: ['alice', 'bob', 'carol'], createdBy: 'alice', signature: 's'.repeat(128),
        status: { alice: 'accepted', bob: 'invited', carol: 'invited' },
    });
    const inserts = calls.filter(c => /INSERT INTO group_members/.test(c.sql));
    assert.equal(inserts.length, 3);
    assert.match(inserts[0].sql, /group_id, user_id, joined_at, status/);
    assert.deepEqual(inserts.map(c => [c.params[1], c.params[2]]), [['alice', 'accepted'], ['bob', 'invited'], ['carol', 'invited']]);
    assert.deepEqual([calls[0].sql, calls.at(-1).sql], ['BEGIN', 'COMMIT']);
});

test('persistGroup sem status explícito mantém o comportamento antigo (accepted)', async () => {
    await groupRepo.persistGroup(GID, { members: ['alice', 'bob'], createdBy: 'alice', signature: 's' });
    const inserts = calls.filter(c => /INSERT INTO group_members/.test(c.sql));
    assert.deepEqual(inserts.map(c => c.params[2]), ['accepted', 'accepted']);
});

test('loadPersistedGroups lê o status; linha sem status (legado) vira accepted', async () => {
    nextRows = [
        { group_id: UUID, created_by: 'alice', signature: 'sig', user_id: 'alice', status: 'accepted' },
        { group_id: UUID, created_by: 'alice', signature: 'sig', user_id: 'bob', status: 'invited' },
        { group_id: UUID, created_by: 'alice', signature: 'sig', user_id: 'carol', status: 'left' },
        { group_id: UUID, created_by: 'alice', signature: 'sig', user_id: 'dave', status: null },
    ];
    await groupRepo.loadPersistedGroups();
    assert.match(calls[0].sql, /gm\.status/);
    assert.deepEqual(groups.get(GID).members, ['alice', 'bob', 'carol', 'dave']);
    assert.deepEqual(groups.get(GID).status, { alice: 'accepted', bob: 'invited', carol: 'left', dave: 'accepted' });
});

test('setGroupMemberStatus atualiza só (grupo, usuário) e informa se alguma linha mudou', async () => {
    assert.equal(await groupRepo.setGroupMemberStatus(GID, 'bob', 'accepted'), true);
    assert.match(calls[0].sql, /UPDATE group_members SET status = \$3 WHERE group_id = \$1::uuid AND user_id = \$2/);
    assert.deepEqual(calls[0].params, [UUID, 'bob', 'accepted']);

    nextRowCount = 0;
    assert.equal(await groupRepo.setGroupMemberStatus(GID, 'ghost', 'accepted'), false, 'nenhuma linha afetada');
});

test('discardPendingGroupMessages só mexe nas pendentes daquele destinatário naquele grupo', async () => {
    await messageRepo.discardPendingGroupMessages('bob', GID);
    assert.match(calls[0].sql, /WHERE receiver_id = \$1 AND group_id = \$2::uuid AND message_type = 'group' AND delivery_status = 'pending'/);
    assert.deepEqual(calls[0].params, ['bob', UUID]);
});

test('createUser usa INSERT ... ON CONFLICT DO NOTHING (nunca sobrescreve) e devolve null se já existe', async () => {
    nextRows = [{ user_id: 'alice', public_key: '02' + 'a'.repeat(64) }];
    const created = await userRepo.createUser('alice', '02' + 'a'.repeat(64));
    assert.deepEqual(created, nextRows[0]);
    assert.match(calls[0].sql, /INSERT INTO users .* ON CONFLICT \(user_id\) DO NOTHING RETURNING/);
    assert.doesNotMatch(calls[0].sql, /DO UPDATE/);

    nextRows = [];
    assert.equal(await userRepo.createUser('alice', '02' + 'b'.repeat(64)), null);
});

test('rotateUserKey só troca se a chave gravada ainda for a esperada (compare-and-swap)', async () => {
    nextRows = [{ user_id: 'alice', public_key: 'novo' }];
    assert.deepEqual(await userRepo.rotateUserKey('alice', 'antigo', 'novo'), nextRows[0]);
    assert.match(calls[0].sql, /UPDATE users SET public_key = \$3, updated_at = NOW\(\) WHERE user_id = \$1 AND public_key = \$2 RETURNING/);
    assert.deepEqual(calls[0].params, ['alice', 'antigo', 'novo']);

    nextRows = [];
    assert.equal(await userRepo.rotateUserKey('alice', 'desatualizado', 'novo'), null);
});

test('deleteDirectConversation apaga as duas direções, só mensagens diretas, e devolve a contagem', async () => {
    nextRowCount = 4;
    assert.equal(await messageRepo.deleteDirectConversation('alice', 'bob'), 4);
    assert.match(calls[0].sql, /DELETE FROM messages WHERE message_type = 'direct' AND \( \(sender_id = \$1 AND receiver_id = \$2\) OR \(sender_id = \$2 AND receiver_id = \$1\) \)/);
    assert.deepEqual(calls[0].params, ['alice', 'bob']);
});

test('deleteAllMessagesOf apaga tudo do usuário e devolve só os pares das conversas diretas', async () => {
    nextRows = [
        { message_type: 'direct', sender_id: 'alice', receiver_id: 'bob' },
        { message_type: 'direct', sender_id: 'carol', receiver_id: 'alice' },
        { message_type: 'direct', sender_id: 'bob', receiver_id: 'alice' },
        { message_type: 'group', sender_id: 'alice', receiver_id: 'dave' },
    ];
    nextRowCount = 4;
    const result = await messageRepo.deleteAllMessagesOf('alice');
    assert.match(calls[0].sql, /DELETE FROM messages WHERE sender_id = \$1 OR receiver_id = \$1 RETURNING/);
    assert.deepEqual(calls[0].params, ['alice']);
    assert.equal(result.count, 4);
    assert.deepEqual(result.peers.sort(), ['bob', 'carol'], 'grupo não entra nos pares; sem duplicatas');
});
