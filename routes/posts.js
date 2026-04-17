const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const window = require('jsdom').JSDOM ? new (require('jsdom').JSDOM)('').window : null;
const DOMPurify = require('dompurify')(window);
const { getDB } = require('../db');
const { authenticate } = require('../middleware/auth');
const { logger } = require('../logger');

router.get('/posts', authenticate, async (req, res, next) => {
    try {
        const db = getDB();
        const sub = (req.query.sub || 'index').replace(/[^a-z0-9]/gi, '').toLowerCase().substring(0, 30);
        const offset = Math.max(0, parseInt(req.query.offset) || 0);
        const posts = await db.all('SELECT * FROM posts WHERE sub = ? ORDER BY timestamp DESC LIMIT 25 OFFSET ?', [sub, offset]);
        res.json({ posts });
    } catch (e) { next(e); }
});

router.post('/post', authenticate, async (req, res, next) => {
    try {
        const { title, content, sub } = req.body;
        const db = getDB();
        const safeSub = (sub || 'index').replace(/[^a-z0-9]/gi, '').toLowerCase().substring(0, 30);
        
        await db.run('INSERT INTO posts (id, sub, author_username, author_nickname, title, content, pfp, timestamp) VALUES (?,?,?,?,?,?,?,?)', [
            uuidv4(), safeSub, req.user.username, req.user.nickname,
            DOMPurify.sanitize(title || 'Untitled').substring(0, 100),
            DOMPurify.sanitize(content || ''),
            req.user.pfp, Date.now()
        ]);
        
        logger.info(`Post created by ${req.user.username} in sub ${safeSub}`);
        res.json({ status: "success" });
    } catch (e) { next(e); }
});

router.delete('/post/:id', authenticate, async (req, res, next) => {
    try {
        const db = getDB();
        const post = await db.get('SELECT author_username FROM posts WHERE id = ?', [req.params.id]);
        if (post && (req.user.username === post.author_username || req.user.username === 'knb2012')) {
            await db.run('DELETE FROM posts WHERE id = ?', [req.params.id]);
            logger.info(`Post ${req.params.id} deleted by ${req.user.username}`);
            return res.json({ status: "success" });
        }
        res.status(403).json({ error: "Forbidden" });
    } catch (e) { next(e); }
});

router.get('/search', authenticate, async (req, res, next) => {
    try {
        const db = getDB();
        const q = (req.query.q || '').substring(0, 20).replace(/[%_]/g, '');
        if (q.length < 2) return res.json({ posts: [] });
        const results = await db.all('SELECT id, title, sub FROM posts WHERE title LIKE ? LIMIT 10', [`%${q}%`]);
        res.json({ posts: results });
    } catch (e) { next(e); }
});

module.exports = router;
