require('dotenv').config();

const express = require('express');
const http = require('http');
const cors = require('cors');
const { Server } = require('socket.io');

const setupSocket = require('./src/socket/index');
const log = require('./src/logger');
const { corsOrigin, isProduction, configuredOrigins } = require('./src/config/cors');
const {
    testDatabaseConnection,
    loadPersistedPublicKeys,
    loadPersistedGroups,
    ensureGroupSchema,
} = require('./src/database');

const PORT = process.env.PORT || 3000;

const app = express();

app.use(cors({ origin: corsOrigin }));

app.get('/health', (req, res) => {
    res.json({ status: 'ok' });
});

const server = http.createServer(app);

const io = new Server(server, {
    cors: {
        origin: corsOrigin,
        methods: ['GET', 'POST'],
    },
    maxHttpBufferSize: 1e6,
});

setupSocket(io);

async function startServer() {
    try {
        log.info('server', 'starting', 'Iniciando: banco, esquema, chaves e grupos', { level: process.env.LOG_LEVEL || 'info' });
        await testDatabaseConnection();
        await ensureGroupSchema();
        log.info('server', 'schema_ok', 'Esquema de grupos conferido (migração idempotente)');
        await loadPersistedPublicKeys();
        await loadPersistedGroups();

        server.listen(PORT, () => {
            log.info('server', 'listening', 'Servidor ouvindo', { port: PORT, logFile: log.file || 'desligado' });
            log.info('server', 'cors', isProduction
                ? `CORS restrito a: ${configuredOrigins.join(', ')}`
                : 'CORS de desenvolvimento: localhost, 127.0.0.1, 0.0.0.0 e IPs privados permitidos.');
            log.warn('server', 'tls_notice', 'Em produção, configure HTTPS/WSS (transporte TLS obrigatório).');
        });
    } catch (error) {
        log.error('server', 'start_failed', 'Não foi possível iniciar o backend', { error: error.message });
        process.exitCode = 1;
    }
}

startServer();