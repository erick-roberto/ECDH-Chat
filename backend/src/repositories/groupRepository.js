
const { pool } = require('../config/database');
const log = require('../logger');
const { groups } = require('../state/runtimeState');
const {
    compactHexToUuid,
    uuidToCompactHex,
} = require('../utils/identifiers');

// Migração idempotente: estado de cada membro no grupo (consentimento).
// Linhas já existentes ficam como 'accepted' (grupos antigos continuam valendo).
async function ensureGroupSchema() {
    await pool.query(`
        ALTER TABLE group_members
        ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'accepted'
    `);
}

async function persistGroup(groupID, group) {
    const databaseGroupID = compactHexToUuid(groupID);
    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        await client.query(
            `
            INSERT INTO groups (
                group_id, created_by, signature, created_at
            )
            VALUES ($1::uuid, $2, $3, NOW())
            `,
            [
                databaseGroupID,
                group.createdBy,
                group.signature,
            ]
        );

        for (const memberID of group.members) {
            await client.query(
                `
                INSERT INTO group_members (
                    group_id, user_id, joined_at, status
                )
                VALUES ($1::uuid, $2, NOW(), $3)
                `,
                [databaseGroupID, memberID, group.status?.[memberID] ?? 'accepted']
            );
        }

        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

let persistedGroupsLoadPromise = null;

async function loadPersistedGroups() {
    if (persistedGroupsLoadPromise) {
        return persistedGroupsLoadPromise;
    }

    persistedGroupsLoadPromise = (async () => {
        const result = await pool.query(
            `
            SELECT
                g.group_id,
                g.created_by,
                g.signature,
                gm.user_id,
                gm.status
            FROM groups g
            LEFT JOIN group_members gm
                ON gm.group_id = g.group_id
            ORDER BY g.created_at ASC, gm.user_id ASC
            `
        );

        const loadedGroups = new Map();

        for (const row of result.rows) {
            const groupID = uuidToCompactHex(row.group_id);

            if (!loadedGroups.has(groupID)) {
                loadedGroups.set(groupID, {
                    members: [],
                    createdBy: row.created_by,
                    signature: row.signature,
                    status: {},
                });
            }

            if (row.user_id) {
                const group = loadedGroups.get(groupID);
                group.members.push(row.user_id);
                group.status[row.user_id] = row.status || 'accepted';
            }
        }

        groups.clear();

        for (const [groupID, group] of loadedGroups) {
            groups.set(groupID, group);
        }

        log.info('server', 'groups_loaded', 'Grupos carregados do PostgreSQL para a memória', { count: groups.size });
    })();

    try {
        await persistedGroupsLoadPromise;
    } catch (error) {
        persistedGroupsLoadPromise = null;
        throw error;
    }
}

async function setGroupMemberStatus(groupID, userID, status) {
    const result = await pool.query(
        `
        UPDATE group_members
        SET status = $3
        WHERE group_id = $1::uuid
          AND user_id = $2
        RETURNING status
        `,
        [compactHexToUuid(groupID), userID, status]
    );

    return result.rowCount === 1;
}

module.exports = {
    ensureGroupSchema,
    persistGroup,
    loadPersistedGroups,
    setGroupMemberStatus,
};
