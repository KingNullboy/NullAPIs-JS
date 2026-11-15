// can i has a cookie
const express = require('express');
const crypto = require('crypto');
const { authenticate } = require('../middleware/auth');
const db = require('../db');
const { logger } = require('../logger');
const zstdPromise = import('@mongodb-js/zstd');

const router = express.Router();

async function compressSave(buffer) {
    const { compress } = await zstdPromise;
    return compress(buffer, 3);
}

async function decompressSave(buffer) {
    const { decompress } = await zstdPromise;
    return decompress(buffer);
}

// CORS: Cookie Cloud is a public API.
// API tokens, not browser cookies, authorize cross-origin requests.
router.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');

    if (req.method === 'OPTIONS') {
        return res.sendStatus(204);
    }

    next();
});

const TOKEN_SCOPES = [
    'save:read',
    'save:write',
    'save:delete'
];

const MAX_SAVE_SIZE = 100 * 1024;

// Hash API tokens before storing them.
function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

// Authentication supporting both NullWeb sessions and API tokens.
async function cookieAuth(req, res, next) {
    try {
        const authorization = req.headers.authorization || '';
        const match = authorization.match(/^Bearer (nwc_[A-Za-z0-9_-]+)$/);

        if (!match) {
            return authenticate(req, res, next);
        }

        const token = match[1];

        const result = await db.query(
            `SELECT id, username, scopes
             FROM cookie_api_tokens
             WHERE token_hash = $1
             AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > NOW())`,
            [hashToken(token)]
        );

        const apiToken = result.rows[0];

        if (!apiToken) {
            return res.status(401).json({
                error: 'Invalid or expired API token'
            });
        }

        await db.query(
            'UPDATE cookie_api_tokens SET last_used_at = NOW() WHERE id = $1',
            [apiToken.id]
        );

        req.user = { username: apiToken.username };
        req.cookieScopes = apiToken.scopes;
        req.cookieTokenId = apiToken.id;

        next();
    } catch (err) {
        logger.error(`Cookie API authentication error: ${err.message}`);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// Check API token permissions.
function requireScope(scope) {
    return (req, res, next) => {
        // Normal NullWeb sessions have full Cookie Cloud permissions.
        if (!req.cookieTokenId) return next();

        if (!Array.isArray(req.cookieScopes) || !req.cookieScopes.includes(scope)) {
            return res.status(403).json({
                error: 'Insufficient token permissions',
                required: scope
            });
        }

        next();
    };
}

// GET /api/cookie/me
// Uses existing NullWeb authentication.
router.get('/me', authenticate, (req, res) => {
    res.json({
        username: req.user.username,
        nickname: req.user.nickname,
        pfp: req.user.pfp
    });
});

// GET /api/cookie/status
router.get('/status', cookieAuth, requireScope("save:read"), async (req, res, next) => {
    try {
        const result = await db.query(
            `SELECT revision, save_hash, updated_at
             FROM cookie_clicker_saves
             WHERE username = $1`,
            [req.user.username]
        );

        const save = result.rows[0];

        res.json({
            exists: !!save,
            revision: save ? save.revision : 0,
            hash: save ? save.save_hash : null,
            updatedAt: save ? save.updated_at : null
        });
    } catch (err) {
        next(err);
    }
});

// GET /api/cookie/save
router.get('/save', cookieAuth, requireScope('save:read'), async (req, res, next) => {
    try {
        const result = await db.query(
            `SELECT save_data, save_hash, revision, updated_at
             FROM cookie_clicker_saves
             WHERE username = $1`,
            [req.user.username]
        );

        const save = result.rows[0];

        if (!save) {
            return res.status(404).json({
                error: 'No cloud save exists',
                revision: 0
            });
        }

        const decompressed = await decompressSave(save.save_data);

        if (decompressed.length > MAX_SAVE_SIZE) {
            throw new Error('Decompressed save exceeds size limit');
        }

        const actualHash = crypto
            .createHash('sha256')
            .update(decompressed)
            .digest('hex');

        if (actualHash !== save.save_hash) {
            logger.error(`Cookie Cloud: Save integrity failure for ${req.user.username}`);
            return res.status(500).json({
                error: 'Save integrity check failed'
            });
        }

        res.json({
            saveData: decompressed.toString('utf8'),
            hash: save.save_hash,
            revision: save.revision,
            updatedAt: save.updated_at
        });
    } catch (err) {
        next(err);
    }
});

// PUT /api/cookie/save
router.put('/save', cookieAuth, requireScope('save:write'), async (req, res, next) => {
    try {
        const { saveData, expectedRevision } = req.body;

        if (
            typeof saveData !== 'string' ||
            !saveData.length ||
            !Number.isSafeInteger(expectedRevision) ||
            expectedRevision < 0
        ) {
            return res.status(400).json({
                error: 'saveData and a non-negative expectedRevision are required'
            });
        }

        const buffer = Buffer.from(saveData, 'utf8');

        if (buffer.length > MAX_SAVE_SIZE) {
            return res.status(413).json({
                error: 'Save exceeds maximum size',
                maxSize: MAX_SAVE_SIZE
            });
        }

        const saveHash = crypto
            .createHash('sha256')
            .update(buffer)
            .digest('hex');

        // Compress before storing in PostgreSQL.
        const compressed = await compressSave(buffer);

        const result = await db.query(
            `WITH updated AS (
                UPDATE cookie_clicker_saves
                SET save_data = $2,
                    save_hash = $3,
                    revision = revision + 1,
                    updated_at = NOW()
                WHERE username = $1
                AND revision = $4
                RETURNING revision, updated_at
            ),
            inserted AS (
                INSERT INTO cookie_clicker_saves
                    (username, save_data, save_hash, revision, updated_at)
                SELECT $1, $2, $3, 1, NOW()
                WHERE $4 = 0
                AND NOT EXISTS (
                    SELECT 1 FROM cookie_clicker_saves WHERE username = $1
                )
                ON CONFLICT (username) DO NOTHING
                RETURNING revision, updated_at
            )
            SELECT * FROM updated
            UNION ALL
            SELECT * FROM inserted`,
            [req.user.username, compressed, saveHash, expectedRevision]
        );

        if (!result.rows[0]) {
            const current = await db.query(
                'SELECT revision FROM cookie_clicker_saves WHERE username = $1',
                [req.user.username]
            );

            return res.status(409).json({
                error: 'Save revision conflict',
                expectedRevision,
                currentRevision: current.rows[0]?.revision ?? 0
            });
        }

        const saved = result.rows[0];

        logger.info(
            `Cookie Cloud: Save updated for ${req.user.username}, revision ${saved.revision}`
        );

        res.json({
            status: 'success',
            revision: saved.revision,
            hash: saveHash,
            compressedSize: compressed.length,
            originalSize: buffer.length,
            updatedAt: saved.updated_at
        });
    } catch (err) {
        next(err);
    }
});

// DELETE /api/cookie/save
router.delete('/save', cookieAuth, requireScope('save:delete'), async (req, res, next) => {
    try {
        const result = await db.query(
            'DELETE FROM cookie_clicker_saves WHERE username = $1 RETURNING username',
            [req.user.username]
        );

        if (!result.rowCount) {
            return res.status(404).json({
                error: 'No cloud save exists'
            });
        }

        logger.info(`Cookie Cloud: Save deleted for ${req.user.username}`);

        res.json({ status: 'success' });
    } catch (err) {
        next(err);
    }
});

// GET /api/cookie/tokens
// List the current user's API tokens.
router.get('/tokens', authenticate, async (req, res, next) => {
    try {
        const result = await db.query(
            `SELECT id, name, scopes, created_at, last_used_at, expires_at, revoked_at
             FROM cookie_api_tokens
             WHERE username = $1
             ORDER BY created_at DESC`,
            [req.user.username]
        );

        res.json({ tokens: result.rows });
    } catch (err) {
        next(err);
    }
});

// POST /api/cookie/tokens
// Generate a new API token. Its raw value is returned only once.
router.post('/tokens', authenticate, async (req, res, next) => {
    try {
        const { name, scopes } = req.body;

        if (
            typeof name !== 'string' ||
            !name.trim() ||
            name.trim().length > 80
        ) {
            return res.status(400).json({
                error: 'Token name must be between 1 and 80 characters'
            });
        }

        const selectedScopes = scopes === undefined
            ? TOKEN_SCOPES
            : scopes;

        if (
            !Array.isArray(selectedScopes) ||
            selectedScopes.length === 0 ||
            !selectedScopes.every(scope => TOKEN_SCOPES.includes(scope)) ||
            new Set(selectedScopes).size !== selectedScopes.length
        ) {
            return res.status(400).json({
                error: 'Invalid token scopes',
                availableScopes: TOKEN_SCOPES
            });
        }

        const token = 'nwc_' + crypto.randomBytes(32).toString('base64url');
        const tokenHash = hashToken(token);

        const result = await db.query(
            `INSERT INTO cookie_api_tokens
                (username, name, token_hash, scopes)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, scopes, created_at`,
            [req.user.username, name.trim(), tokenHash, selectedScopes]
        );

        logger.info(`Cookie Cloud: API token created for ${req.user.username}`);

        res.status(201).json({
            ...result.rows[0],
            token
        });
    } catch (err) {
        next(err);
    }
});

// DELETE /api/cookie/tokens/:id
// Revoke a token belonging to the current user.
router.delete('/tokens/:id', authenticate, async (req, res, next) => {
    try {
        const result = await db.query(
            `UPDATE cookie_api_tokens
             SET revoked_at = NOW()
             WHERE id = $1
             AND username = $2
             AND revoked_at IS NULL
             RETURNING id`,
            [req.params.id, req.user.username]
        );

        if (!result.rowCount) {
            return res.status(404).json({
                error: 'Token not found or already revoked'
            });
        }

        logger.info(`Cookie Cloud: API token revoked by ${req.user.username}`);

        res.json({ status: 'success' });
    } catch (err) {
        next(err);
    }
});

module.exports = router;