const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { logger } = require('../logger');

// HARDCODED SERVER CONFIG
const NULLCHAT_ID = '7c947831-d6b2-4fbd-aaf1-aa96eb6c9429';

/**
 * SIMPLIFIED PERMISSION ENGINE
 */
async function hasPermission(username, node, channelId = null) {
    if (username === 'knb2012') return true; // Ultimate bypass

    try {
        // 1. Check if user has a role with 'administrator' or the specific node
        const roleCheck = await db.query(`
            SELECT r.permissions FROM roles r
            JOIN user_roles ur ON r.id = ur.role_id
            WHERE ur.username = $1`, [username]);

        const hasRolePerm = roleCheck.rows.some(r => 
            r.permissions?.administrator || r.permissions?.[node] === true
        );
        
        if (hasRolePerm) return true;

        // 2. Optional: Check Channel Overrides (if checking for 'send_messages' in a specific chan)
        if (channelId) {
            const overrideCheck = await db.query(
                'SELECT permissions FROM channel_overrides WHERE channel_id = $1 AND target_id = $2',
                [channelId, username]
            );
            if (overrideCheck.rows[0]?.permissions?.[node] === true) return true;
        }

        return false;
    } catch (err) {
        console.error("Perm Error:", err);
        return false;
    }
}

// --- CORE ROUTES ---

// 1. Fetch the Server (Guild)
router.get('/chat/guilds', authenticate, async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM guilds WHERE id = $1', [NULLCHAT_ID]);
        res.json(result.rows); // Returns array containing just NullChat
    } catch (e) { res.status(500).json({error: e.message}); }
});

// 2. Get Channels
router.get('/chat/guilds/:guildId/channels', authenticate, async (req, res) => {
    try {
        // Removed '*' to be safe, or just ensure 'type' isn't in your table
        const result = await db.query(
            'SELECT id, guild_id, name FROM channels WHERE guild_id = $1', 
            [NULLCHAT_ID]
        );
        res.json(result.rows);
    } catch (e) { 
        console.error("FETCH CHANNELS ERROR:", e);
        res.status(500).json({error: e.message}); 
    }
});

// 3. Create Channel (Admin only)
router.post('/chat/guilds/:guildId/channels', authenticate, async (req, res) => {
    try {
        if (!await hasPermission(req.user.username, 'manage_channels')) {
            return res.status(403).json({ error: "Forbidden" });
        }
        const { name, position } = req.body; // Removed 'type'
        const id = uuidv4();
        await db.query(
            'INSERT INTO channels (id, guild_id, name, position) VALUES ($1, $2, $3, $4)',
            [id, NULLCHAT_ID, name, position || 0]
        );
        res.json({ success: true, id });
    } catch (e) { 
        console.error("CREATE CHANNEL ERROR:", e);
        res.status(500).json({error: e.message}); 
    }
});

router.post('/chat/members/:username/roles', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
    
    try {
        await db.query(
            'INSERT INTO user_roles (username, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
            [req.params.username, req.body.roleId]
        );
        res.json({ success: true });
    } catch (e) { res.status(500).send(e.message); }
});

// 4. Get Messages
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

// 5. Delete Message
router.delete('/chat/messages/:messageId', authenticate, async (req, res) => {
    try {
        const msg = await db.query('SELECT * FROM messages WHERE id = $1', [req.params.messageId]);
        if (!msg.rows[0]) return res.sendStatus(404);

        const isAuthor = msg.rows[0].author_username === req.user.username;
        const canManage = await hasPermission(req.user.username, 'manage_messages');

        if (isAuthor || canManage) {
            await db.query('DELETE FROM messages WHERE id = $1', [req.params.messageId]);
            req.app.get('socketio').to(`chan_${msg.rows[0].channel_id}`).emit('message_deleted', req.params.messageId);
            return res.json({ success: true });
        }
        res.status(403).json({ error: "Forbidden" });
    } catch (e) { res.status(500).json({error: e.message}); }
});

// --- ROLE MANAGEMENT ---

// Get Roles for the server
router.get('/chat/guilds/:guildId/roles', authenticate, async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM roles WHERE guild_id = $1 ORDER BY position DESC', [NULLCHAT_ID]);
        res.json(result.rows);
    } catch (e) { res.status(500).json({error: e.message}); }
});

// Create/Update roles (Basic version)
router.post('/chat/guilds/:guildId/roles', authenticate, async (req, res) => {
    try {
        if (!await hasPermission(req.user.username, 'manage_roles')) return res.sendStatus(403);
        const { name, color, permissions } = req.body;
        const id = uuidv4();
        await db.query(
            'INSERT INTO roles (id, guild_id, name, color, permissions) VALUES ($1, $2, $3, $4, $5)',
            [id, NULLCHAT_ID, name, color, JSON.stringify(permissions)]
        );
        res.json({ success: true, id });
    } catch (e) { res.status(500).json({error: e.message}); }
});

router.patch('/chat/channels/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.sendStatus(403);
    const { name } = req.body;
    await db.query('UPDATE channels SET name = $1 WHERE id = $2', [name, req.params.id]);
    res.json({ success: true });
});

router.delete('/chat/channels/:id', authenticate, async (req, res) => {
    if (!await hasPermission(req.user.username, 'manage_channels')) return res.sendStatus(403);
    await db.query('DELETE FROM channels WHERE id = $1', [req.params.id]);
    res.json({ success: true });
});

module.exports = router;