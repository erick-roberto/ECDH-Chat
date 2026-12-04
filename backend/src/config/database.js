
require('dotenv').config();

const { Pool } = require('pg');
const log = require('../logger');

const pool = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    ssl: process.env.DB_SSL === 'true'
        ? { rejectUnauthorized: true }
        : false,
    connectionTimeoutMillis: 10000,
    idleTimeoutMillis: 30000,
    max: 10,
});

pool.on('error', error => {
    log.error('server', 'db_pool_error', 'Erro inesperado no pool PostgreSQL', { error: error.message });
});

async function testDatabaseConnection() {
    const result = await pool.query(`
        SELECT
            current_database() AS database,
            current_user AS username,
            NOW() AS server_time
    `);

    log.info('server', 'db_connected', 'Conexão PostgreSQL estabelecida', {
        database: result.rows[0].database, dbUser: result.rows[0].username,
        serverTime: result.rows[0].server_time,
    });
}

module.exports = { pool, testDatabaseConnection };
