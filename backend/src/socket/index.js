const registerAuthHandlers = require('./handlers/authHandler');
const registerUserHandlers = require('./handlers/userHandler');
const registerMessageHandlers = require('./handlers/messageHandler');
const registerGroupHandlers = require('./handlers/groupHandler');
const { users, emitUserList } = require('./utils/shared');
const log = require('../logger');

// Resumo da resposta de um evento: só campos pequenos e nenhum conteúdo.
function summarizeResponse(response) {
    if (!response || typeof response !== 'object') return { success: false };
    const out = { success: response.success === true };
    for (const key of ['code', 'message', 'delivered', 'queued', 'failed', 'deleted', 'created', 'peers']) {
        if (response[key] !== undefined) out[key] = response[key];
    }
    for (const key of ['messages', 'groupKeys']) {
        if (Array.isArray(response[key])) out[`${key}_count`] = response[key].length;
    }
    return out;
}

// Registra TODA requisição recebida e o seu resultado. O ack do cliente é
// embrulhado para que o log saiba como o evento terminou, sem editar cada handler.
function logRequests(socket) {
    if (typeof socket.use !== 'function') return;
    socket.use((packet, next) => {
        const [event, payload, ack] = packet;
        const started = Date.now();
        const callbackIndex = typeof ack === 'function' ? 2 : typeof payload === 'function' ? 1 : -1;
        const original = callbackIndex === -1 ? null : packet[callbackIndex];
        const who = () => users.get(socket.id)?.userID || '(não autenticado)';

        if (original) {
            packet[callbackIndex] = (response, ...rest) => {
                const summary = summarizeResponse(response);
                const level = summary.success ? 'info' : 'warn';
                log[level]('req', event, summary.success ? 'ok' : 'recusado', {
                    user: who(), sid: socket.id, ms: Date.now() - started,
                    // O pacote recebido (já sanitizado) só entra com LOG_LEVEL=debug.
                    in: callbackIndex === 2 && log.isEnabled('debug') ? payload : undefined, out: summary,
                });
                return original(response, ...rest);
            };
        } else {
            log.debug('req', event, 'recebido', { user: who(), sid: socket.id, in: callbackIndex === 2 ? payload : undefined });
        }
        next();
    });
}

module.exports = function setupSocket(io) {
    io.on('connection', socket => {
        log.info('conn', 'connected', 'Nova conexão (ainda sem identidade)', {
            sid: socket.id, address: socket.handshake?.address, transport: socket.conn?.transport?.name,
        });

        logRequests(socket);

        registerAuthHandlers(socket, io);
        registerUserHandlers(socket, io);
        registerMessageHandlers(socket, io);
        registerGroupHandlers(socket, io);

        socket.on('disconnect', reason => {
            const user = users.get(socket.id);
            if (user) {
                users.delete(socket.id);
                emitUserList(io);
                log.info('conn', 'disconnected', `${user.userID} saiu; presença atualizada`, {
                    sid: socket.id, user: user.userID, reason, online: users.size,
                });
            } else {
                log.info('conn', 'disconnected', 'Conexão encerrada (sem sessão ativa)', { sid: socket.id, reason });
            }
        });
    });
};
