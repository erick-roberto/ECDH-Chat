const {
    users, publicKeys, groups, allowed, reply, isHex, isValidID, isPointHex,
    isSignatureHex, isMessageID, isTimestamp, sortedMembers, verifySignature,
    GROUP_GRANT_DOMAIN, MAX_GROUP_SIZE, PROTOCOL_VERSION, GROUP_ALGORITHM,
    GROUP_DOMAIN, GROUP_STATUS, memberStatus, acceptedMembers
} = require('../utils/shared');
const {
    persistGroup, persistGroupMessages, markMessagesDelivered,
    setGroupMemberStatus, discardPendingGroupMessages,
} = require('../../database');
const { findSocketID, groupPublicData } = require('../delivery');

// Avisa todos os membros (exceto quem já saiu) de que o grupo mudou.
function notifyGroup(io, groupID, group, event) {
    const data = groupPublicData(groupID, group);
    for (const memberID of group.members) {
        if (memberStatus(group, memberID) === GROUP_STATUS.LEFT) continue;
        const memberSocketID = findSocketID(memberID);
        if (memberSocketID) io.to(memberSocketID).emit(event, data);
    }
    return data;
}

module.exports = function register(socket, io) {
    socket.on('create_group', async (payload, callback) => {
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const { groupID, members, signature } = payload || {};
        const creator = users.get(socket.id);
        if (!creator) return reply(callback, { success: false, message: 'Registre sua chave pública primeiro.' });
        if (!isMessageID(groupID) || !Array.isArray(members) || !isSignatureHex(signature)) {
            return reply(callback, { success: false, message: 'Parâmetros do grupo inválidos.' });
        }
        if (!members.every(isValidID)) return reply(callback, { success: false, message: 'Membros inválidos.' });

        const uniqueMembers = sortedMembers(members.map(id => id.trim()));
        if (!uniqueMembers.includes(creator.userID)) return reply(callback, { success: false, message: 'O criador deve fazer parte do grupo.' });
        if (uniqueMembers.length < 2 || uniqueMembers.length > MAX_GROUP_SIZE) return reply(callback, { success: false, message: 'Tamanho inválido.' });
        if (groups.has(groupID)) return reply(callback, { success: false, message: 'groupID já existe.' });
        const unknown = uniqueMembers.filter(id => !publicKeys.has(id));
        if (unknown.length > 0) return reply(callback, { success: false, message: `Usuários desconhecidos: ${unknown.join(', ')}` });
        
        const grantOK = verifySignature(GROUP_GRANT_DOMAIN, [groupID, uniqueMembers, creator.userID], signature, creator.publicKey);
        if (!grantOK) return reply(callback, { success: false, message: 'Assinatura inválida.' });

        // Consentimento: só o criador entra aceito; os demais ficam 'convidados'
        // e precisam aceitar antes de enviar ou receber qualquer mensagem.
        const status = Object.fromEntries(uniqueMembers.map(id => [
            id, id === creator.userID ? GROUP_STATUS.ACCEPTED : GROUP_STATUS.INVITED,
        ]));
        const group = { members: uniqueMembers, createdBy: creator.userID, signature, status };
        try {
            await persistGroup(groupID, group);
            groups.set(groupID, group);
        } catch (error) {
            console.error('Erro ao persistir grupo:', error.message);
            return reply(callback, { success: false, message: 'Falha no banco.' });
        }
        
        const data = notifyGroup(io, groupID, group, 'group_created');
        reply(callback, { success: true, ...data });
    });

    socket.on('accept_group_invite', async (payload, callback) => {
        const user = users.get(socket.id);
        if (!user) return reply(callback, { success: false, message: 'Registre sua chave pública primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const { groupID } = payload || {};
        const group = isMessageID(groupID) ? groups.get(groupID) : null;
        if (!group || !group.members.includes(user.userID)) {
            return reply(callback, { success: false, message: 'Grupo não encontrado.' });
        }
        if (memberStatus(group, user.userID) !== GROUP_STATUS.INVITED) {
            return reply(callback, { success: false, message: 'Não há convite pendente para este grupo.' });
        }

        try {
            if (!await setGroupMemberStatus(groupID, user.userID, GROUP_STATUS.ACCEPTED)) {
                return reply(callback, { success: false, message: 'Falha ao registrar o aceite.' });
            }
        } catch (error) {
            console.error('Erro ao aceitar convite:', error.message);
            return reply(callback, { success: false, message: 'Falha no banco.' });
        }

        group.status = { ...group.status, [user.userID]: GROUP_STATUS.ACCEPTED };
        const data = notifyGroup(io, groupID, group, 'group_updated');
        reply(callback, { success: true, ...data });
    });

    // Serve para recusar um convite e para sair de um grupo do qual já se participa.
    socket.on('leave_group', async (payload, callback) => {
        const user = users.get(socket.id);
        if (!user) return reply(callback, { success: false, message: 'Registre sua chave pública primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        const { groupID } = payload || {};
        const group = isMessageID(groupID) ? groups.get(groupID) : null;
        if (!group || !group.members.includes(user.userID)) {
            return reply(callback, { success: false, message: 'Grupo não encontrado.' });
        }
        if (memberStatus(group, user.userID) === GROUP_STATUS.LEFT) {
            return reply(callback, { success: false, message: 'Você já saiu deste grupo.' });
        }

        try {
            if (!await setGroupMemberStatus(groupID, user.userID, GROUP_STATUS.LEFT)) {
                return reply(callback, { success: false, message: 'Falha ao registrar a saída.' });
            }
            await discardPendingGroupMessages(user.userID, groupID);
        } catch (error) {
            console.error('Erro ao sair do grupo:', error.message);
            return reply(callback, { success: false, message: 'Falha no banco.' });
        }

        group.status = { ...group.status, [user.userID]: GROUP_STATUS.LEFT };
        notifyGroup(io, groupID, group, 'group_updated');
        reply(callback, { success: true, groupID });
    });

    socket.on('send_group_encrypted_message', async (payload, callback) => {
        const sender = users.get(socket.id);
        if (!sender) return reply(callback, { success: false, message: 'Registre sua chave primeiro.' });
        if (!allowed(socket)) return reply(callback, { success: false, message: 'Muitas requisições.' });

        if (
            !payload || !isMessageID(payload.groupID) || !isPointHex(payload.ePub) ||
            !isHex(payload.iv, 24) || !isHex(payload.ciphertext) ||
            !isMessageID(payload.messageId) || !isTimestamp(payload.sentAt) ||
            !Array.isArray(payload.encryptedBlocks) || payload.encryptedBlocks.length > MAX_GROUP_SIZE
        ) {
            return reply(callback, { success: false, message: 'Payload de grupo inválido.' });
        }

        if (Math.abs(Date.now() - payload.sentAt) > 300000) {
            return reply(callback, { success: false, message: 'Mensagem de grupo expirada.' });
        }

        const group = groups.get(payload.groupID);
        if (!group) return reply(callback, { success: false, message: 'Grupo não encontrado.' });
        if (memberStatus(group, sender.userID) !== GROUP_STATUS.ACCEPTED) {
            return reply(callback, { success: false, message: 'Você não faz parte (aceite o convite do grupo).' });
        }
        if (payload.version !== PROTOCOL_VERSION || payload.algorithm !== GROUP_ALGORITHM || payload.senderID !== sender.userID) {
            return reply(callback, { success: false, message: 'Versão/Algoritmo incorreto.' });
        }

        // Destinatários = membros que já aceitaram o convite (menos o remetente).
        const expectedRecipients = acceptedMembers(group).filter(memberID => memberID !== sender.userID);
        if (expectedRecipients.length === 0) {
            return reply(callback, { success: false, message: 'Ainda ninguém aceitou o convite deste grupo.' });
        }
        const blocks = payload.encryptedBlocks;
        const membersChanged = () => reply(callback, {
            success: false,
            code: 'GROUP_MEMBERS_CHANGED',
            message: 'Os participantes do grupo mudaram. Tente enviar novamente.',
            group: groupPublicData(payload.groupID, group),
        });
        if (blocks.length !== expectedRecipients.length) return membersChanged();

        const blockByUser = new Map();
        const senderPubKey = publicKeys.get(sender.userID);
        if (!senderPubKey) return reply(callback, { success: false, message: 'Remetente desconhecido.' });

        for (const block of blocks) {
            if (!block || !isValidID(block.username) || !isHex(block.wrappedKey, 120) || !isSignatureHex(block.signature)) {
                return reply(callback, { success: false, message: 'Bloco cifrado inválido.' });
            }
            if (group.members.includes(block.username) && block.username !== sender.userID
                && !expectedRecipients.includes(block.username)) {
                return membersChanged();
            }
            if (block.username === sender.userID || !expectedRecipients.includes(block.username) || blockByUser.has(block.username)) {
                return reply(callback, { success: false, message: 'Destinatário duplicado/inválido.' });
            }

            const unsignedFields = [
                payload.version, payload.algorithm, payload.groupID, sender.userID,
                block.username, payload.messageId, payload.sentAt, payload.ePub,
                payload.iv, payload.ciphertext, block.wrappedKey
            ];
            
            if (!verifySignature(GROUP_DOMAIN, unsignedFields, block.signature, senderPubKey)) {
                return reply(callback, { success: false, message: 'Bloco corrompido ou assinatura forjada.' });
            }

            blockByUser.set(block.username, block);
        }

        const timestamp = Date.now();
        const packets = expectedRecipients.map(recipientID => {
            const block = blockByUser.get(recipientID);
            return {
                type: 'group', version: payload.version, algorithm: payload.algorithm,
                groupID: payload.groupID, senderID: sender.userID, receiverID: recipientID,
                messageId: payload.messageId, sentAt: payload.sentAt, ePub: payload.ePub,
                iv: payload.iv, ciphertext: payload.ciphertext, wrappedKey: block.wrappedKey,
                signature: block.signature, timestamp,
            };
        });

        try {
            const savedMessages = await persistGroupMessages(packets);
            let deliveredCount = 0; let queuedCount = 0;

            for (const saved of savedMessages) {
                const packet = saved.packet;
                const recipientSocketID = findSocketID(packet.receiverID);
                if (!recipientSocketID) { queuedCount++; continue; }
                io.to(recipientSocketID).emit('receive_group_encrypted_message', packet);
                try {
                    await markMessagesDelivered([saved.dbId], packet.receiverID);
                    deliveredCount++;
                } catch (error) { queuedCount++; }
            }
            return reply(callback, { success: true, delivered: deliveredCount, queued: queuedCount, failed: 0 });
        } catch (error) {
            console.error('Erro ao persistir mensagem de grupo:', error.message);
            return reply(callback, { success: false, message: 'Falha no banco.' });
        }
    });
};