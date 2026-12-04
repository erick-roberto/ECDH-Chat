process.env.LOG_FILE = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createLogger } = require('../src/logger');

function capture(env = {}) {
    const entries = [];
    const log = createLogger({ env: { LOG_FILE: 'false', LOG_LEVEL: 'debug', ...env }, quiet: true, sink: e => entries.push(e) });
    return { log, entries };
}

test('sanitize: segredos viram [REDACTADO], inclusive aninhados', () => {
    const { log } = capture();
    const out = log.sanitize({
        userID: 'alice', privateKey: 'a'.repeat(64), password: 'x', newPassword: 'y', backupPassword: 'z',
        nested: { sessionKey: 'k', secret: 's', token: 't', list: [{ passphrase: 'p' }] },
    });
    assert.equal(out.userID, 'alice');
    for (const key of ['privateKey', 'password', 'newPassword', 'backupPassword']) assert.equal(out[key], '[REDACTADO]', key);
    assert.equal(out.nested.sessionKey, '[REDACTADO]');
    assert.equal(out.nested.secret, '[REDACTADO]');
    assert.equal(out.nested.token, '[REDACTADO]');
    assert.equal(out.nested.list[0].passphrase, '[REDACTADO]');
    assert.doesNotMatch(JSON.stringify(out), /a{64}/);
});

test('sanitize: conteúdo cifrado vira tamanho; hexadecimais longos são encurtados', () => {
    const { log } = capture();
    const out = log.sanitize({ ciphertext: 'ab'.repeat(50), wrappedKey: 'cd'.repeat(60), ePub: '02' + 'ef'.repeat(32), iv: '11'.repeat(12), plaintext: 'segredo', note: 'x'.repeat(300) });
    assert.equal(out.ciphertext, '[50 bytes cifrados]');
    assert.equal(out.wrappedKey, '[60 bytes cifrados]');
    assert.match(out.ePub, /^02efefef….{6} \(33 bytes\)$/);
    assert.equal(out.iv, '11'.repeat(12), 'IV curto fica inteiro');
    assert.equal(out.plaintext, '[7 caracteres omitidos]');
    assert.match(out.note, /… \(300 caracteres\)$/);
});

test('sanitize: tolera null, erros, ciclos profundos e listas longas', () => {
    const { log } = capture();
    assert.equal(log.sanitize(null), null);
    assert.deepEqual(log.sanitize(new Error('falhou')), { name: 'Error', message: 'falhou' });
    const deep = { a: { b: { c: { d: { e: { f: 1 } } } } } };
    assert.equal(log.sanitize(deep).a.b.c.d.e, '[…]');
    assert.equal(log.sanitize({ list: Array.from({ length: 30 }, (_, i) => i) }).list.length, 21);
});

test('fingerprint: igual ao da interface (SHA-256 da chave, 40 hex em grupos de 4)', () => {
    const { log } = capture();
    const pub = '02' + 'ab'.repeat(32);
    const expected = crypto.createHash('sha256').update(Buffer.from(pub, 'hex')).digest('hex').slice(0, 40).match(/.{4}/g).join(' ');
    assert.equal(log.fingerprint(pub), expected);
});

test('nível: abaixo do mínimo não é registrado', () => {
    const { log, entries } = capture({ LOG_LEVEL: 'warn' });
    log.debug('conn', 'a', 'x'); log.info('conn', 'b', 'x'); log.warn('conn', 'c', 'x'); log.error('conn', 'd', 'x');
    assert.deepEqual(entries.map(e => e.event), ['c', 'd']);
});

test('arquivo: grava uma linha JSON por evento, já sanitizada', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chat-log-'));
    const log = createLogger({ env: { LOG_FILE: 'true', LOG_DIR: dir, LOG_LEVEL: 'info' }, quiet: true });
    log.info('key', 'key_registered', 'teste', { userID: 'alice', privateKey: 'f'.repeat(64) });
    log.close();
    await new Promise(resolve => setTimeout(resolve, 100));
    const lines = fs.readFileSync(path.join(dir, 'chat-ecc.log'), 'utf8').trim().split('\n').map(l => JSON.parse(l));
    assert.equal(lines.length, 1);
    assert.equal(lines[0].category, 'key');
    assert.equal(lines[0].data.privateKey, '[REDACTADO]');
    assert.match(lines[0].time, /^\d{4}-\d{2}-\d{2}T/);
    fs.rmSync(dir, { recursive: true, force: true });
});
