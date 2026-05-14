const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { logger } = require('../logger');

// HARDCODED SERVER CONFIG
const NULLCHAT_ID = '7c947831-d6b2-4fbd-aaf1-aa96eb6c9429';

/**
 * ADVANCED PERMISSION ENGINE
 * Logic: System Admin -> Role Permissions -> Channel Overrides
 */
async function hasPermission(username, node, channelId = null) {
    if (username === 'knb2012') return true; 

    try {
        const roleCheck = await db.query(`
            SELECT r.permissions FROM roles r
            JOIN user_roles ur ON r.id = ur.role_id
            WHERE ur.username = $1`, [username]);

        // Defensive check: handle null or empty permissions
        const hasRolePerm = roleCheck.rows.some(r => {
            const p = r.permissions || {};
            return p.administrator === true || p[node] === true;
        });
        
        if (hasRolePerm) return true;

        if (channelId) {
            const overrideCheck = await db.query(
                'SELECT permissions FROM channel_overrides WHERE channel_id = $1 AND target_id = $2',
                [channelId, username]
            );
            const op = overrideCheck.rows[0]?.permissions || {};
            if (op[node] === true) return true;
        }

        return false;
    } catch (err) {
        console.error("!! PERM ENGINE CRASH !!", err);
        return false;
    }
}

// --- GUILD & CHANNEL ROUTES ---

// Get the main server info
router.get('/chat/guilds', authenticate, async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM guilds WHERE id = $1', [NULLCHAT_ID]);
        res.json(result.rows);
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Get all channels
router.get('/chat/guilds/:guildId/channels', authenticate, async (req, res) => {
    try {
        const result = await db.query(
            'SELECT id, guild_id, name, position FROM channels WHERE guild_id = $1 ORDER BY position ASC', 
            [NULLCHAT_ID]
        );
        res.json(result.rows);
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Create a channel
router.post('/chat/guilds/:guildId/channels', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.status(403).json({error: "Forbidden"});
    try {
        const { name, position } = req.body;
        const id = uuidv4();
        await db.query(
            'INSERT INTO channels (id, guild_id, name, position) VALUES ($1, $2, $3, $4)',
            [id, NULLCHAT_ID, name, position || 0]
        );
        res.json({ success: true, id });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Rename a channel
router.patch('/chat/channels/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.sendStatus(403);
    try {
        const { name } = req.body;
        await db.query('UPDATE channels SET name = $1 WHERE id = $2', [name, req.params.id]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Delete a channel
router.delete('/chat/channels/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.sendStatus(403);
    try {
        await db.query('DELETE FROM channels WHERE id = $1', [req.params.id]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// --- MESSAGE ROUTES ---

// Get message history
router.get('/chat/channels/:channelId/messages', authenticate, async (req, res) => {
    try {
        const result = await db.query(
            `SELECT m.*, u.pfp, u.nickname FROM messages m 
             JOIN users u ON m.author_username = u.username 
             WHERE m.channel_id = $1 ORDER BY m.timestamp DESC LIMIT 50`,
            [req.params.channelId]
        );
        res.json(result.rows.reverse());
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Post a new message
router.post('/chat/channels/:channelId/messages', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'send_messages', req.params.channelId)) {
        return res.status(403).json({ error: "You do not have permission to chat in this channel." });
    }
    try {
        const { content } = req.body;
        const id = uuidv4();
        const timestamp = Date.now();
        await db.query(
            'INSERT INTO messages (id, channel_id, author_username, content, timestamp) VALUES ($1, $2, $3, $4, $5)',
            [id, req.params.channelId, req.user.username, content, timestamp]
        );

        const socketio = req.app.get('socketio');
        if (socketio) {
            socketio.to(`chan_${req.params.channelId}`).emit('new_message', {
                id,
                channel_id: req.params.channelId,
                author_username: req.user.username,
                content,
                timestamp,
                pfp: req.user.pfp || 'default.png'
            });
        }

        res.json({ success: true, id, timestamp });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Delete a message
router.delete('/chat/messages/:messageId', authenticate, async (req, res) => {
    try {
        const msg = await db.query('SELECT * FROM messages WHERE id = $1', [req.params.messageId]);
        if (!msg.rows[0]) return res.sendStatus(404);

        const isAuthor = msg.rows[0].author_username === req.user.username;
        const canManage = await hasPermission(req.user.username, 'manage_messages');
        const isAdmin = await hasPermission(req.user.username, 'administrator');

        if (isAuthor || canManage || isAdmin) {
            await db.query('DELETE FROM messages WHERE id = $1', [req.params.messageId]);
            req.app.get('socketio').to(`chan_${msg.rows[0].channel_id}`).emit('message_deleted', req.params.messageId);
            return res.json({ success: true });
        }
        res.status(403).json({ error: "Forbidden" });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// --- ROLE & MEMBER MANAGEMENT ---

// Get all roles
router.get('/chat/guilds/:guildId/roles', authenticate, async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM roles WHERE guild_id = $1 ORDER BY position DESC', [NULLCHAT_ID]);
        res.json(result.rows);
    } catch (e) { 
        console.error("ROLE FETCH FAILURE:", e.message);
        res.status(500).json({error: "Database error fetching roles"}); 
    }
});

// Create a role
router.post('/chat/guilds/:guildId/roles', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    try {
        const { name, color, permissions, position } = req.body;
        
        const permsValue = typeof permissions === 'object' ? JSON.stringify(permissions) : (permissions || '{}');

        const query = `
            INSERT INTO roles (guild_id, name, color, permissions, position) 
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id
        `;
        const values = [
            NULLCHAT_ID,
            name,
            color || null,
            permsValue,
            position || 0
        ];

        const result = await db.query(query, values);
        res.json({ success: true, id: result.rows[0].id });
    } catch (e) { 
        console.error("ROLE_CREATE_ERROR:", e.message);
        res.status(500).json({error: e.message}); 
    }
});

// Assign role to user
router.post('/chat/members/:username/roles', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    try {
        await db.query(
            'INSERT INTO user_roles (username, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
            [req.params.username, parseInt(req.body.roleId, 10)]
        );
        res.json({ success: true });
    } catch (e) { res.status(500).send(e.message); }
});

// Remove role from user
router.delete('/chat/members/:username/roles/:roleId', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    try {
        await db.query(
            'DELETE FROM user_roles WHERE username = $1 AND role_id = $2',
            [req.params.username, parseInt(req.params.roleId, 10)]
        );
        res.json({ success: true });
    } catch (e) { res.status(500).send(e.message); }
});

// --- PERMISSION OVERRIDES (Individual User per Channel) ---

router.post('/chat/channels/:channelId/overrides', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.sendStatus(403);
    try {
        const { targetId, permissions } = req.body; // targetId = username
        await db.query(`
            INSERT INTO channel_overrides (channel_id, target_id, permissions)
            VALUES ($1, $2, $3) ON CONFLICT (channel_id, target_id) 
            DO UPDATE SET permissions = EXCLUDED.permissions`,
            [req.params.channelId, targetId, JSON.stringify(permissions)]
        );
        res.json({ status: "success" });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Update a role (name, color, permissions)
router.patch('/chat/roles/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    try {
        const { name, color, permissions } = req.body;
        const permsValue = typeof permissions === 'object' ? JSON.stringify(permissions) : (permissions || '{}');
        await db.query(
            'UPDATE roles SET name = $1, color = $2, permissions = $3 WHERE id = $4',
            [name, color || null, permsValue, req.params.id]
        );
        res.json({ success: true });
    } catch (e) {
        console.error("ROLE_UPDATE_ERROR:", e.message);
        res.status(500).json({ error: e.message });
    }
});

// Delete a role
router.delete('/chat/roles/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    try {
        await db.query('DELETE FROM roles WHERE id = $1', [req.params.id]);
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Get all members with their assigned roles
router.get('/chat/guilds/:guildId/members', authenticate, async (req, res) => {
    try {
        const result = await db.query(`
            SELECT u.username, u.pfp,
                COALESCE(
                    json_agg(
                        json_build_object('id', r.id, 'name', r.name, 'color', r.color)
                    ) FILTER (WHERE r.id IS NOT NULL),
                    '[]'
                ) AS roles
            FROM users u
            LEFT JOIN user_roles ur ON u.username = ur.username
            LEFT JOIN roles r ON ur.role_id = r.id
            GROUP BY u.username, u.pfp
            ORDER BY u.username ASC
        `);
        res.json(result.rows);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

async function getUserPermissions(username) {
    const roleCheck = await db.query(`
        SELECT r.permissions FROM roles r
        JOIN user_roles ur ON r.id = ur.role_id
        WHERE ur.username = $1
    `, [username]);

    const perms = {};

    for (const row of roleCheck.rows) {
        const p = row.permissions || {};
        for (const k in p) {
            if (p[k]) perms[k] = true;
        }
    }

    return perms;
}

router.get('/chat/me', authenticate, async (req, res) => {
    const perms = await getUserPermissions(req.user.username); // you’ll need to write this helper
    res.json({
        username: req.user.username,
        nickname: req.user.nickname,
        pfp: req.user.pfp,
        permissions: perms
    });
});

module.exports = router;