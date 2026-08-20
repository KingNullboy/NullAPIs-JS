const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { logger } = require('../logger');

// The original ternary (`require('jsdom').JSDOM ? new (...) : null`) either
// always succeeds (jsdom is a hard dependency here) or, if it were ever
// missing, would pass `null` straight into DOMPurify() and crash on first
// use anyway. This is the same result with no dead branch.
const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

router.get('/posts', authenticate, async (req, res, next) => {
    try {
        const sub = (req.query.sub || 'index').replace(/[^a-z0-9]/gi, '').toLowerCase().substring(0, 30);
        const offset = Math.max(0, parseInt(req.query.offset) || 0);

        const result = await db.query(
            'SELECT * FROM posts WHERE sub = $1 ORDER BY timestamp DESC LIMIT 25 OFFSET $2', 
            [sub, offset]
        );
        res.json({ posts: result.rows });
    } catch (e) { next(e); }
});

router.post('/post', authenticate, async (req, res, next) => {
    try {
        const { title, content, sub } = req.body;
        const safeSub = (sub || 'index').replace(/[^a-z0-9]/gi, '').toLowerCase().substring(0, 30);

        await db.query(
            'INSERT INTO posts (id, sub, author_username, author_nickname, title, content, pfp, timestamp) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)', 
            [
                uuidv4(), safeSub, req.user.username, req.user.nickname,
                DOMPurify.sanitize(title || 'Untitled').substring(0, 100),
                DOMPurify.sanitize(content || ''),
                req.user.pfp, Date.now()
            ]
        );

        logger.info(`Post created by ${req.user.username} in sub ${safeSub}`);
        res.json({ status: "success" });
    } catch (e) { next(e); }
});

router.delete('/post/:id', authenticate, async (req, res, next) => {
    try {
        const result = await db.query('SELECT author_username FROM posts WHERE id = $1', [req.params.id]);
        const post = result.rows[0];

        if (post && (req.user.username === post.author_username || req.user.username === 'knb2012')) {
            await db.query('DELETE FROM posts WHERE id = $1', [req.params.id]);
            logger.info(`Post ${req.params.id} deleted by ${req.user.username}`);
            return res.json({ status: "success" });
        }
        res.status(403).json({ error: "Forbidden" });
    } catch (e) { next(e); }
});

// Optimized Search Endpoint with Command Support
router.get('/search', authenticate, async (req, res, next) => {
    const { type, q } = req.query;

    // Basic sanitization and length check
    const cleanQuery = (q || '').trim().substring(0, 50).replace(/[%_]/g, '');
    if (cleanQuery.length < 2) return res.json([]);

    const searchTerm = `%${cleanQuery}%`;

    try {
        let queryText = "";
        const values = [searchTerm];

        switch (type) {
            case 'title':
                queryText = "SELECT id, title, sub, author_username FROM posts WHERE title ILIKE $1 ORDER BY timestamp DESC LIMIT 20";
                break;
            case 'content':
                queryText = "SELECT id, title, sub, author_username FROM posts WHERE content ILIKE $1 ORDER BY timestamp DESC LIMIT 20";
                break;
            case 'user':
                // Matches your author_username column
                queryText = "SELECT id, title, sub, author_username FROM posts WHERE author_username ILIKE $1 ORDER BY timestamp DESC LIMIT 20";
                break;
            case 'sub':
                // Queries your sub names (requires a subs table in Postgres)
                queryText = "SELECT slug, display_name FROM subs WHERE display_name ILIKE $1 OR slug ILIKE $1 LIMIT 10";
                break;
            default: // 'all' - Search both title and content
                queryText = "SELECT id, title, sub, author_username FROM posts WHERE title ILIKE $1 OR content ILIKE $1 ORDER BY timestamp DESC LIMIT 20";
        }

        const result = await db.query(queryText, values);
        res.json(result.rows);
    } catch (err) {
        logger.error(`Search error: ${err.message}`);
        next(err);
    }
});

module.exports = router;
