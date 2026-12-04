const {
    users, publicKeys, allowed, reply, isHex, isValidID, isPointHex, isSignatureHex,
    isMessageID, isTimestamp, PROTOCOL_VERSION, DIRECT_ALGORITHM,
    verifySignature, DIRECT_DOMAIN
} = require('../utils/shared');
const {
    persistDirectMessage, markMessagesDelivered, getDirectHistory,
    deleteDirectConversation, deleteAllMessagesOf,
} = require('../../database');
const { messageQueue } = require('../../state/runtimeState');
const { findSocketID } = require('../delivery');

// Tira da fila em memória o que ficou pendente entre os dois.
function dropQueued(userA, userB) {
    for (const owner of [userA, userB]) {
        const queue = messageQueue.get(owner);
        if (!queue) continue;
        const other = owner === userA ? userB : userA;
        messageQueue.set(owner, queue.filter(packet => packet.senderID !== other));
    }
}

function notifyDeleted(io, peerID, fromUserID) {
    const socketID = findSocketID(peerID);
    if (socketID) io.to(socketID).emit('conversation_deleted', { peerID: fromUserID });
}

module.exports = function register(socket, io) {
    socket.on('send_encrypted_message', async (payload, callback) => {
        const sender = users.get(socket.id);
        if (!sender) return reply(callback, { success: false, message: 'Registre sua chave pública primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const valid =
            payload && isValidID(payload.receiverID) && payload.receiverID !== sender.userID &&
            payload.version === PROTOCOL_VERSION &&
            payload.algorithm === DIRECT_ALGORITHM && payload.senderID === sender.userID &&
            isMessageID(payload.messageId) && isTimestamp(payload.sentAt) &&
            isPointHex(payload.ePub) && isHex(payload.iv, 24) && isHex(payload.ciphertext) &&
            isSignatureHex(payload.signature);

        if (!valid) return reply(callback, { success: false, message: 'Pacote Híbrido estruturalmente inválido.' });
        if (!publicKeys.has(payload.receiverID)) return reply(callback, { success: false, message: 'Destinatário desconhecido.' });

        if (Math.abs(Date.now() - payload.sentAt) > 300000) {
            return reply(callback, { success: false, message: 'Carimbo de tempo expirado (Replay).' });
        }

        const senderPubKey = publicKeys.get(sender.userID);
        if (!senderPubKey) return reply(callback, { success: false, message: 'Remetente desconhecido.' });
        const unsignedFields = [
            payload.version, payload.algorithm, payload.senderID, payload.receiverID,
            payload.messageId, payload.sentAt, payload.ePub, payload.iv, payload.ciphertext
        ];

        if (!verifySignature(DIRECT_DOMAIN, unsignedFields, payload.signature, senderPubKey)) {
            return reply(callback, { success: false, message: 'Assinatura criptográfica falsificada.' });
        }

        const packet = {
            type: 'direct', version: payload.version, algorithm: payload.algorithm,
            senderID: sender.userID, receiverID: payload.receiverID, messageId: payload.messageId,
            sentAt: payload.sentAt, ePub: payload.ePub, iv: payload.iv, ciphertext: payload.ciphertext,
            signature: payload.signature, timestamp: Date.now(),
        };

        try {
            const databaseID = await persistDirectMessage(packet);
            const recipientSocketID = findSocketID(payload.receiverID);

            if (recipientSocketID) {
                io.to(recipientSocketID).emit('receive_encrypted_message', packet);
                await markMessagesDelivered([databaseID], payload.receiverID);
                return reply(callback, { success: true, delivered: true, message: 'Mensagem salva e encaminhada.' });
            }

            return reply(callback, { success: true, delivered: false, queued: true, message: 'Na fila offline segura.' });
        } catch (error) {
            console.error('Erro ao persistir mensagem direta:', error.message);
            return reply(callback, { success: false, message: 'Falha no banco de dados.' });
        }
    });

    socket.on('request_direct_history', async (payload, callback) => {
        const { peerID } = payload || {};
        const currentUser = users.get(socket.id);
        if (!currentUser) return reply(callback, { success: false, message: 'Registre sua chave primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });
        if (!isValidID(peerID) || peerID === currentUser.userID) return reply(callback, { success: false, message: 'ID inválido.' });

        try {
            const history = await getDirectHistory(currentUser.userID, peerID);
            return reply(callback, { success: true, peerID, messages: history });
        } catch (error) {
            console.error('Erro ao recuperar histórico:', error.message);
            return reply(callback, { success: false, message: 'Falha ao recuperar histórico.' });
        }
    });

    // Apaga a conversa para os DOIS lados. O outro usuário, se estiver online, é
    // avisado para apagar a cópia local; se estiver offline, a cópia dele no
    // navegador permanece (o servidor não tem como alcançá-la).
    socket.on('delete_conversation', async (payload, callback) => {
        const me = users.get(socket.id);
        if (!me) return reply(callback, { success: false, message: 'Registre sua chave primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const { peerID } = payload || {};
        if (!isValidID(peerID) || peerID === me.userID) return reply(callback, { success: false, message: 'ID inválido.' });

        try {
            const deleted = await deleteDirectConversation(me.userID, peerID);
            dropQueued(me.userID, peerID);
            notifyDeleted(io, peerID, me.userID);
            return reply(callback, { success: true, deleted });
        } catch (error) {
            console.error('Erro ao apagar conversa:', error.message);
            return reply(callback, { success: false, message: 'Falha ao apagar a conversa.' });
        }
    });

    socket.on('delete_all_history', async (_payload, callback) => {
        const me = users.get(socket.id);
        if (!me) return reply(callback, { success: false, message: 'Registre sua chave primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        try {
            const { count, peers } = await deleteAllMessagesOf(me.userID);
            for (const peerID of peers) {
                dropQueued(me.userID, peerID);
                notifyDeleted(io, peerID, me.userID);
            }
            return reply(callback, { success: true, deleted: count, peers: peers.length });
        } catch (error) {
            console.error('Erro ao apagar histórico:', error.message);
            return reply(callback, { success: false, message: 'Falha ao apagar o histórico.' });
        }
    });
};
