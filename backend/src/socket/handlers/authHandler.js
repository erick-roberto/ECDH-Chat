const crypto = require('crypto');
const {
    users, publicKeys, groups, allowed, reply, isValidID, isValidPublicKey,
    isSignatureHex, verifySignature, REGISTER_DOMAIN, KEY_ROTATION_DOMAIN,
    AUTH_ROOM, GROUP_STATUS, memberStatus, emitUserList, NONCE_TTL_MS, AUTH_AUDIENCE,
} = require('../utils/shared');
const {
    createUser, rotateUserKey, getPersistedPublicKey, loadPersistedGroups, discardPendingMessages,
} = require('../../database');
const { flushQueue, sendGroupsToUser, findSocketID, groupPublicData } = require('../delivery');
const log = require('../../logger');

// Encerra outras conexões autenticadas do mesmo usuário: só existe uma sessão ativa
// por identidade, então uma chave roubada/duplicada é notada pelo dono.
function replaceOtherSessions(socket, userID) {
    for (const [socketID, user] of [...users.entries()]) {
        if (socketID === socket.id || user.userID !== userID) continue;
        users.delete(socketID);
        try {
            log.warn('auth', 'session_replaced', `Sessão anterior de ${userID} encerrada (só existe uma por conta)`, {
                user: userID, oldSid: socketID, newSid: socket.id,
            });
            user.socket?.emit('session_replaced', { message: 'Sua conta entrou em outra sessão.' });
            user.socket?.disconnect(true);
        } catch (error) {
            log.error('server', 'error', 'Falha ao encerrar sessão anterior', { error: error.message });
        }
    }
}

module.exports = function register(socket, io) {
    socket.on('get_auth_challenge', (_payload, callback) => {
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const nonce = crypto.randomBytes(32).toString('hex');
        socket.data.nonce = nonce;
        socket.data.nonceAt = Date.now();
        log.info('auth', 'challenge_issued', 'Desafio aleatório de 32 bytes emitido (uso único)', {
            sid: socket.id, nonce, ttlMs: NONCE_TTL_MS, audience: AUTH_AUDIENCE,
        });
        reply(callback, { success: true, nonce, audience: AUTH_AUDIENCE });
    });

    // payload.create === true  -> criar uma conta nova (o identificador não pode existir)
    // payload.create !== true  -> entrar numa conta existente (ou trocar a chave dela)
    socket.on('register_public_key', async (payload, callback) => {
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const { userID, publicKey, signature, previousPublicKey, rotationSignature } = payload || {};
        const creating = payload?.create === true;

        if (!isValidID(userID) || !isValidPublicKey(publicKey) || !isSignatureHex(signature)) {
            return reply(callback, {
                success: false, code: 'INVALID_PARAMS',
                message: 'Parâmetros inválidos. O usuário deve ter 3 a 32 caracteres: letras minúsculas, números, ponto, hífen ou sublinhado.',
            });
        }

        // Um socket autenticado como X não pode virar Y (nem "emprestar" a conexão).
        const current = users.get(socket.id);
        if (current && current.userID !== userID) {
            return reply(callback, {
                success: false, code: 'ALREADY_AUTHENTICATED',
                message: 'Esta conexão já está autenticada como outro usuário. Recarregue a página para trocar de conta.',
            });
        }

        const nonce = socket.data.nonce;
        const nonceAt = socket.data.nonceAt;
        socket.data.nonce = null;
        socket.data.nonceAt = null;

        if (!nonce || !Number.isFinite(nonceAt) || Date.now() - nonceAt > NONCE_TTL_MS) {
            log.warn('auth', 'challenge_invalid', 'Desafio ausente, já usado ou expirado', { sid: socket.id, userID });
            return reply(callback, { success: false, code: 'CHALLENGE_EXPIRED', message: 'Desafio expirado. Tente novamente.' });
        }

        // A assinatura cobre usuário, desafio, servidor e a intenção (criar x entrar).
        const intent = creating ? 'create' : 'login';
        if (!verifySignature(REGISTER_DOMAIN, [userID, nonce, AUTH_AUDIENCE, intent], signature, publicKey)) {
            log.warn('auth', 'signature_rejected', 'Assinatura do desafio não confere com a chave pública enviada', {
                userID, intent, publicKey,
            });
            return reply(callback, { success: false, code: 'BAD_SIGNATURE', message: 'Falha na autenticação do desafio.' });
        }
        log.info('auth', 'signature_ok', 'Prova de posse da chave privada verificada (ECDSA sobre usuário, desafio, servidor e intenção)', {
            userID, intent, publicKey, fingerprint: log.fingerprint(publicKey),
        });

        try {
            const existingKey = publicKeys.get(userID) ?? await getPersistedPublicKey(userID);
            let isRotation = false;
            let persistedUser;

            if (creating) {
                if (existingKey) {
                    return reply(callback, {
                        success: false, code: 'USERNAME_TAKEN',
                        message: 'Este nome de usuário já está em uso. Escolha outro ou entre na conta existente.',
                    });
                }
                persistedUser = await createUser(userID, publicKey);
                if (persistedUser) {
                    log.info('key', 'key_registered', `Conta nova: a chave pública de ${userID} foi gravada (a privada nunca chega ao servidor)`, {
                        userID, publicKey, fingerprint: log.fingerprint(publicKey),
                    });
                }
                if (!persistedUser) {
                    // Alguém criou o mesmo nome entre a checagem e a gravação.
                    return reply(callback, {
                        success: false, code: 'USERNAME_TAKEN',
                        message: 'Este nome de usuário já está em uso. Escolha outro ou entre na conta existente.',
                    });
                }
            } else {
                if (!existingKey) {
                    return reply(callback, {
                        success: false, code: 'UNKNOWN_USER',
                        message: 'Conta não encontrada neste servidor. Use "Criar conta".',
                    });
                }

                isRotation = existingKey !== publicKey;

                if (isRotation) {
                    const rotationValid =
                        previousPublicKey === existingKey &&
                        isSignatureHex(rotationSignature) &&
                        verifySignature(
                            KEY_ROTATION_DOMAIN,
                            [userID, previousPublicKey, publicKey, nonce],
                            rotationSignature,
                            existingKey
                        );

                    if (!rotationValid) {
                        return reply(callback, {
                            success: false, code: 'KEY_MISMATCH',
                            message: 'Esta chave não pertence à conta. Para trocar a chave, assine a nova com a chave atual.',
                        });
                    }

                    const createsGroups = [...groups.values()].some(group => group.createdBy === userID);
                    if (createsGroups) {
                        return reply(callback, {
                            success: false, code: 'ROTATION_BLOCKED',
                            message: 'Troca de chave recusada: recrie primeiro os grupos que você criou.',
                        });
                    }

                    log.info('key', 'rotation_verified', 'Troca de chave: a chave ANTIGA assinou a nova (assinatura de rotação válida)', {
                        userID, oldFingerprint: log.fingerprint(existingKey), newFingerprint: log.fingerprint(publicKey),
                    });
                    persistedUser = await rotateUserKey(userID, existingKey, publicKey);
                    if (persistedUser) {
                        log.info('key', 'key_rotated', `Chave pública de ${userID} substituída no banco (atômico, só se a chave anterior ainda era a registrada)`, {
                            userID, oldPublicKey: existingKey, newPublicKey: publicKey,
                            oldFingerprint: log.fingerprint(existingKey), newFingerprint: log.fingerprint(publicKey),
                        });
                    }
                    if (!persistedUser) {
                        return reply(callback, { success: false, code: 'KEY_CONFLICT', message: 'A chave da conta mudou durante a operação. Tente novamente.' });
                    }
                } else {
                    persistedUser = { user_id: userID, public_key: existingKey };
                    log.info('key', 'key_login', `Login de ${userID}: a chave apresentada é a registrada`, {
                        userID, fingerprint: log.fingerprint(existingKey),
                    });
                }
            }

            await loadPersistedGroups();

            publicKeys.set(userID, persistedUser.public_key);
            replaceOtherSessions(socket, userID);
            users.set(socket.id, { userID, publicKey: persistedUser.public_key, socket });
            // A partir daqui o socket é autenticado e passa a receber presença.
            socket.join(AUTH_ROOM);

            log.info('auth', 'authenticated', `${userID} autenticado (${creating ? 'conta criada' : isRotation ? 'chave trocada' : 'login'}); entrou na sala de presença`, {
                user: userID, sid: socket.id, online: users.size,
            });
            reply(callback, { success: true, created: creating });

            emitUserList(io);

            sendGroupsToUser(socket, userID);

            if (isRotation) {
                await discardPendingMessages(userID);
                log.info('key', 'pending_discarded', 'Mensagens pendentes cifradas para a chave antiga foram descartadas (ninguém consegue mais decifrá-las)', { userID });

                for (const [groupID, group] of groups.entries()) {
                    if (!group.members.includes(userID) || memberStatus(group, userID) === GROUP_STATUS.LEFT) continue;

                    const data = groupPublicData(groupID, group);
                    for (const memberID of group.members) {
                        if (memberStatus(group, memberID) === GROUP_STATUS.LEFT) continue;
                        const memberSocketID = findSocketID(memberID);
                        if (memberSocketID) io.to(memberSocketID).emit('group_created', data);
                    }
                }
            }

            flushQueue(socket, userID);
        } catch (error) {
            log.error('server', 'error', 'Erro ao persistir usuário', { error: error.message });
            return reply(callback, { success: false, message: 'Erro no banco de dados.' });
        }
    });
};
