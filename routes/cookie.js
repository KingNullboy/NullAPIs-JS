
// can i has a cookie
const express = require('express');
const crypto = require('crypto');
const { authenticate } = require('../middleware/auth');
const db = require('../db');
const { logger } = require('../logger');
const zstdPromise = import('@mongodb-js/zstd');

const router = express.Router();

const TOKEN_SCOPES = [
    'save:read',
    'save:write',
    'save:delete'
];

const MAX_SAVE_SIZE = 100 * 1024;

// Storage format identifiers.
// These MUST match the standalone Cookie Cloud API.
const BASE64_MAGIC = Buffer.from('CCB1');
const TEXT_MAGIC = Buffer.from('CCT1');

// --------------------------------------------------
// Compression
// --------------------------------------------------

async function compressSave(buffer) {
    const { compress } = await zstdPromise;
    return compress(buffer, 3);
}

async function decompressSave(buffer) {
    const { decompress } = await zstdPromise;
    return decompress(buffer);
}

// --------------------------------------------------
// Save encoding
// --------------------------------------------------

function decodeBase64Save(saveData) {
    let data = saveData;
    const hasEnd = data.endsWith('!END!');

    if (hasEnd) {
        data = data.slice(0, -5);
    }

    const urlSafe = /[-_]/.test(data);

    if (urlSafe && /[+/]/.test(data)) {
        return null;
    }

    const paddingMatch = data.match(/=*$/);
    const padding = paddingMatch[0].length;
    const base64 = data.slice(0, data.length - padding);

    if (
        padding > 2 ||
        base64.length % 4 === 1 ||
        (urlSafe && !/^[A-Za-z0-9_-]*$/.test(base64)) ||
        (!urlSafe && !/^[A-Za-z0-9+/]*$/.test(base64))
    ) {
        return null;
    }

    const expectedPadding = (4 - base64.length % 4) % 4;

    if (padding !== 0 && padding !== expectedPadding) {
        return null;
    }

    const normalized = base64
        .replace(/-/g, '+')
        .replace(/_/g, '/');

    const decoded = Buffer.from(normalized, 'base64');

    // Reject non-canonical Base64.
    const canonical = decoded
        .toString('base64')
        .replace(/=+$/, '');

    if (canonical !== normalized) {
        return null;
    }

    return {
        buffer: decoded,
        hasEnd,
        urlSafe,
        padding
    };
}

async function encodeStoredSave(saveData) {
    const decoded = decodeBase64Save(saveData);

    if (decoded) {
        // Header flags:
        // Bit 0: !END! suffix
        // Bit 1: Base64URL alphabet
        // Bits 2-3: original Base64 padding count

        const flags =
            (decoded.hasEnd ? 1 : 0) |
            (decoded.urlSafe ? 2 : 0) |
            (decoded.padding << 2);

        const compressed = await compressSave(decoded.buffer);

        return Buffer.concat([
            BASE64_MAGIC,
            Buffer.from([flags]),
            compressed
        ]);
    }

    // Fallback for non-Base64 save strings.
    const compressed = await compressSave(
        Buffer.from(saveData, 'utf8')
    );

    return Buffer.concat([
        TEXT_MAGIC,
        compressed
    ]);
}

async function decodeStoredSave(stored) {
    // New Base64 format.
    if (stored.subarray(0, 4).equals(BASE64_MAGIC)) {
        if (stored.length < 6) {
            throw new Error('Invalid Base64 save header');
        }

        const flags = stored[4];

        if (flags & 0xF0) {
            throw new Error('Invalid Base64 save flags');
        }

        const decompressed = await decompressSave(
            stored.subarray(5)
        );

        if (decompressed.length > MAX_SAVE_SIZE) {
            throw new Error('Decompressed save exceeds size limit');
        }

        let saveData = decompressed.toString('base64');

        saveData = saveData.replace(/=+$/, '');

        if (flags & 2) {
            saveData = saveData
                .replace(/\+/g, '-')
                .replace(/\//g, '_');
        }

        const padding = (flags >> 2) & 3;

        if (padding > 2) {
            throw new Error('Invalid Base64 padding metadata');
        }

        saveData += '='.repeat(padding);

        if (flags & 1) {
            saveData += '!END!';
        }

        return Buffer.from(saveData, 'utf8');
    }

    // New plain-text format.
    if (stored.subarray(0, 4).equals(TEXT_MAGIC)) {
        const decompressed = await decompressSave(
            stored.subarray(4)
        );

        if (decompressed.length > MAX_SAVE_SIZE) {
            throw new Error('Decompressed save exceeds size limit');
        }

        return decompressed;
    }

    // Legacy format: directly Zstd-compressed UTF-8 save string.
    const decompressed = await decompressSave(stored);

    if (decompressed.length > MAX_SAVE_SIZE) {
        throw new Error('Decompressed save exceeds size limit');
    }

    return decompressed;
}

// --------------------------------------------------
// CORS
// --------------------------------------------------

// Cookie Cloud is a public API.
// API tokens, not browser cookies, authorize cross-origin requests.

router.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader(
        'Access-Control-Allow-Methods',
        'GET, POST, PUT, DELETE, OPTIONS'
    );
    res.setHeader(
        'Access-Control-Allow-Headers',
        'Authorization, Content-Type'
    );
    res.setHeader('Access-Control-Max-Age', '86400');

    if (req.method === 'OPTIONS') {
        return res.sendStatus(204);
    }

    next();
});

// --------------------------------------------------
// Authentication
// --------------------------------------------------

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
            `UPDATE cookie_api_tokens
             SET last_used_at = NOW()
             WHERE id = $1`,
            [apiToken.id]
        );

        req.user = { username: apiToken.username };
        req.cookieScopes = apiToken.scopes;
        req.cookieTokenId = apiToken.id;

        next();
    } catch (err) {
        logger.error(`Cookie API authentication error: ${err.message}`);

        res.status(500).json({
            error: 'Internal server error'
        });
    }
}

// Check API token permissions.
function requireScope(scope) {
    return (req, res, next) => {
        // Normal NullWeb sessions have full Cookie Cloud permissions.
        if (!req.cookieTokenId) return next();

        if (
            !Array.isArray(req.cookieScopes) ||
            !req.cookieScopes.includes(scope)
        ) {
            return res.status(403).json({
                error: 'Insufficient token permissions',
                required: scope
            });
        }

        next();
    };
}

// --------------------------------------------------
// GET /api/cookie/me
// --------------------------------------------------

router.get('/me', authenticate, (req, res) => {
    res.json({
        username: req.user.username,
        nickname: req.user.nickname,
        pfp: req.user.pfp
    });
});

// --------------------------------------------------
// GET /api/cookie/status
// --------------------------------------------------

router.get(
    '/status',
    cookieAuth,
    requireScope('save:read'),
    async (req, res, next) => {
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
                revision: save?.revision ?? 0,
                hash: save?.save_hash ?? null,
                updatedAt: save?.updated_at ?? null
            });
        } catch (err) {
            next(err);
        }
    }
);

// --------------------------------------------------
// GET /api/cookie/save
// --------------------------------------------------

router.get(
    '/save',
    cookieAuth,
    requireScope('save:read'),
    async (req, res, next) => {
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

            const decompressed = await decodeStoredSave(save.save_data);

            // Hash the original save string, not its decoded Base64 payload.
            const actualHash = crypto
                .createHash('sha256')
                .update(decompressed)
                .digest('hex');

            if (actualHash !== save.save_hash) {
                logger.error(
                    `Cookie Cloud: Save integrity failure for ${req.user.username}`
                );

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
    }
);

// --------------------------------------------------
// PUT /api/cookie/save
// --------------------------------------------------

router.put(
    '/save',
    cookieAuth,
    requireScope('save:write'),
    async (req, res, next) => {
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

            // Hash the original, unmodified save string.
            const saveHash = crypto
                .createHash('sha256')
                .update(buffer)
                .digest('hex');

            // Decode Base64 and compress the underlying payload.
            const compressed = await encodeStoredSave(saveData);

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
                        SELECT 1
                        FROM cookie_clicker_saves
                        WHERE username = $1
                    )
                    ON CONFLICT (username) DO NOTHING
                    RETURNING revision, updated_at
                )
                SELECT * FROM updated
                UNION ALL
                SELECT * FROM inserted`,
                [
                    req.user.username,
                    compressed,
                    saveHash,
                    expectedRevision
                ]
            );

            if (!result.rows[0]) {
                const current = await db.query(
                    `SELECT revision
                     FROM cookie_clicker_saves
                     WHERE username = $1`,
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
    }
);

// --------------------------------------------------
// DELETE /api/cookie/save
// --------------------------------------------------

router.delete(
    '/save',
    cookieAuth,
    requireScope('save:delete'),
    async (req, res, next) => {
        try {
            const result = await db.query(
                `DELETE FROM cookie_clicker_saves
                 WHERE username = $1
                 RETURNING username`,
                [req.user.username]
            );

            if (!result.rowCount) {
                return res.status(404).json({
                    error: 'No cloud save exists'
                });
            }

            logger.info(
                `Cookie Cloud: Save deleted for ${req.user.username}`
            );

            res.json({
                status: 'success'
            });
        } catch (err) {
            next(err);
        }
    }
);

// --------------------------------------------------
// GET /api/cookie/tokens
// --------------------------------------------------

// List the current user's API tokens.
router.get('/tokens', authenticate, async (req, res, next) => {
    try {
        const result = await db.query(
            `SELECT id, name, scopes, created_at, last_used_at,
                    expires_at, revoked_at
             FROM cookie_api_tokens
             WHERE username = $1
             ORDER BY created_at DESC`,
            [req.user.username]
        );

        res.json({
            tokens: result.rows
        });
    } catch (err) {
        next(err);
    }
});

// --------------------------------------------------
// POST /api/cookie/tokens
// --------------------------------------------------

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

        const token = 'nwc_' +
            crypto.randomBytes(32).toString('base64url');

        const tokenHash = hashToken(token);

        const result = await db.query(
            `INSERT INTO cookie_api_tokens
                (username, name, token_hash, scopes)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, scopes, created_at`,
            [
                req.user.username,
                name.trim(),
                tokenHash,
                selectedScopes
            ]
        );

        logger.info(
            `Cookie Cloud: API token created for ${req.user.username}`
        );

        res.status(201).json({
            ...result.rows[0],
            token
        });
    } catch (err) {
        next(err);
    }
});

// --------------------------------------------------
// DELETE /api/cookie/tokens/:id
// --------------------------------------------------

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

        logger.info(
            `Cookie Cloud: API token revoked by ${req.user.username}`
        );

        res.json({
            status: 'success'
        });
    } catch (err) {
        next(err);
    }
});

module.exports = router;
