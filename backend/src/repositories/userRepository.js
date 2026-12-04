
const { pool } = require('../config/database');
const log = require('../logger');
const { publicKeys } = require('../state/runtimeState');

async function loadPersistedPublicKeys() {
    const result = await pool.query(`
        SELECT user_id, public_key
        FROM users
    `);

    publicKeys.clear();

    for (const row of result.rows) {
        publicKeys.set(row.user_id, row.public_key);
    }

    log.info('server', 'keys_loaded', 'Chaves públicas carregadas do PostgreSQL para a memória', { count: result.rowCount });
}

async function persistUserPublicKey(userID, publicKey) {
    const result = await pool.query(
        `
        INSERT INTO users (
            user_id, public_key, created_at, updated_at
        )
        VALUES ($1, $2, NOW(), NOW())
        ON CONFLICT (user_id)
        DO UPDATE SET
            public_key = EXCLUDED.public_key,
            updated_at = NOW()
        RETURNING user_id, public_key
        `,
        [userID, publicKey]
    );

    return result.rows[0] || null;
}

// Criação atômica: devolve null se o identificador já existe (nunca sobrescreve).
async function createUser(userID, publicKey) {
    const result = await pool.query(
        `
        INSERT INTO users (
            user_id, public_key, created_at, updated_at
        )
        VALUES ($1, $2, NOW(), NOW())
        ON CONFLICT (user_id) DO NOTHING
        RETURNING user_id, public_key
        `,
        [userID, publicKey]
    );

    return result.rows[0] || null;
}

// Rotação atômica: só troca se a chave gravada ainda for a esperada.
async function rotateUserKey(userID, previousPublicKey, publicKey) {
    const result = await pool.query(
        `
        UPDATE users
        SET public_key = $3, updated_at = NOW()
        WHERE user_id = $1 AND public_key = $2
        RETURNING user_id, public_key
        `,
        [userID, previousPublicKey, publicKey]
    );

    return result.rows[0] || null;
}

async function getPersistedPublicKey(userID) {
    const result = await pool.query(
        `
        SELECT public_key
        FROM users
        WHERE user_id = $1
        `,
        [userID]
    );

    return result.rows[0]?.public_key || null;
}

module.exports = {
    loadPersistedPublicKeys,
    persistUserPublicKey,
    createUser,
    rotateUserKey,
    getPersistedPublicKey,
};
