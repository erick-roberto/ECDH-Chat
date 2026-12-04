const { users, publicKeys, messageQueue, groups } = require('../state/runtimeState');
const { getPendingMessages, markMessagesDelivered } = require('../database');
const { memberStatus, GROUP_STATUS } = require('./utils/shared');
const log = require('../logger');

const ACK_TIMEOUT_MS = 5000;
const MAX_QUEUE_PER_USER = 500;

function enqueue(userID, packet) {
    const queue = messageQueue.get(userID) || [];
    if (queue.length >= MAX_QUEUE_PER_USER) return false;
    queue.push(packet);
    messageQueue.set(userID, queue);
    return true;
}

function deliver(io, userID, event, packet) {
    const socketID = findSocketID(userID);
    if (socketID) {
        io.to(socketID).emit(event, packet);
        return { delivered: true, queued: false };
    }
    return { delivered: false, queued: enqueue(userID, packet) };
}

function findSocketID(userID) {
    for (const [id, user] of users.entries()) {
        if (user.userID === userID) return id;
    }
    return null;
}

async function flushQueue(socket, userID) {
    try {
        const pending = await getPendingMessages(userID);
        if (pending.length === 0) return;

        log.info('msg', 'pending_flush', `Enviando ${pending.length} mensagem(ns) cifrada(s) que ficaram na fila de ${userID}`, { user: userID, count: pending.length });
        const batch = pending.slice(0, MAX_QUEUE_PER_USER);
        const packets = batch.map(item => item.packet);
        const databaseIDs = batch.map(item => item.dbId);

        socket.timeout(ACK_TIMEOUT_MS).emit('pending_messages', packets, async (err, response) => {
            if (err) return;
            if (!response || response.success !== true) {
                log.warn('msg', 'pending_not_acked', 'O cliente não confirmou o processamento das mensagens pendentes', { user: userID });
                return;
            }
            try {
                await markMessagesDelivered(databaseIDs, userID);
                log.info('msg', 'pending_acked', `Mensagens pendentes de ${userID} confirmadas pelo cliente e marcadas como entregues`, { user: userID, count: databaseIDs.length });
            } catch (error) {
                log.error('server', 'error', 'Erro ao atualizar mensagens entregues', { error: error.message });
            }
        });
    } catch (error) {
        log.error('server', 'error', 'Erro ao recuperar mensagens pendentes', { user: userID, error: error.message });
    }
}

function groupPublicData(groupID, group) {
    return {
        groupID,
        members: [...group.members],
        createdBy: group.createdBy,
        signature: group.signature,
        groupKeys: group.members.map(username => ({ username, publicKey: publicKeys.get(username) })),
        // 'accepted' | 'invited' | 'left' para cada membro da lista assinada.
        memberStatus: Object.fromEntries(group.members.map(username => [username, memberStatus(group, username)])),
    };
}

function sendGroupsToUser(socket, userID) {
    const userGroups = [];
    for (const [groupID, group] of groups.entries()) {
        if (!group.members.includes(userID)) continue;
        if (memberStatus(group, userID) === GROUP_STATUS.LEFT) continue;
        userGroups.push(groupPublicData(groupID, group));
    }
    socket.emit('your_groups', userGroups);
}

module.exports = { enqueue, deliver, flushQueue, groupPublicData, sendGroupsToUser, findSocketID };
