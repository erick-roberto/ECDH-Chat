const { users, publicKeys, allowed, reply, isValidID } = require('../utils/shared');
const { getPersistedPublicKey } = require('../../database');
const log = require('../../logger');

module.exports = function register(socket, io) {
    socket.on('request_public_key', async (payload, callback) => {
        if (!allowed(socket)) {
            return reply(callback, { success: false, message: 'Muitas requisições.' });
        }

        // O diretório de chaves só é consultável por quem já se autenticou.
        if (!users.get(socket.id)) {
            return reply(callback, { success: false, message: 'Registre sua chave pública primeiro.' });
        }

        const { targetUserID } = payload || {};

        if (!isValidID(targetUserID)) {
            return reply(callback, { success: false, message: 'Identificador do usuário inválido.' });
        }

        try {
            const cachedKey = publicKeys.get(targetUserID);
            if (cachedKey) {
                log.info('key', 'key_lookup', `${users.get(socket.id).userID} consultou a chave pública de ${targetUserID} (cache em memória)`, {
                    asker: users.get(socket.id).userID, target: targetUserID, fingerprint: log.fingerprint(cachedKey),
                });
                return reply(callback, { success: true, publicKey: cachedKey });
            }

            const key = await getPersistedPublicKey(targetUserID);

            if (key) {
                publicKeys.set(targetUserID, key);
                log.info('key', 'key_lookup', `${users.get(socket.id).userID} consultou a chave pública de ${targetUserID} (banco de dados)`, {
                    asker: users.get(socket.id).userID, target: targetUserID, fingerprint: log.fingerprint(key),
                });
                return reply(callback, { success: true, publicKey: key });
            }

            return reply(callback, { success: false, message: `Chave pública não encontrada para ${targetUserID}.` });
        } catch (error) {
            log.error('server', 'error', 'Erro ao consultar chave pública', { error: error.message });
            return reply(callback, { success: false, message: 'Não foi possível consultar a chave pública.' });
        }
    });
};