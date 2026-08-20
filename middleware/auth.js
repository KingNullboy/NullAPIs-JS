const jwt = require('jsonwebtoken');
const cookie = require('cookie');
const { logger } = require('../logger');
const db = require('../db');

const SECRET_KEY = process.env.SECRET_KEY;
if (!SECRET_KEY) {
    // No insecure fallback secret. If this isn't set, tokens would be
    // forgeable by anyone who guessed the old hardcoded default.
    throw new Error('SECRET_KEY environment variable must be set');
}

const CACHE_TTL_MS = 60000;
const userVersionCache = new Map();

// Periodically evict stale entries so this Map doesn't grow forever.
setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of userVersionCache) {
        if (now - entry.ts > CACHE_TTL_MS) userVersionCache.delete(key);
    }
}, CACHE_TTL_MS).unref();

function verifyJwt(token) {
    return new Promise((resolve, reject) => {
        jwt.verify(token, SECRET_KEY, (err, decoded) => {
            if (err) return reject(err);
            resolve(decoded);
        });
    });
}

async function getCachedVersion(username) {
    const now = Date.now();
    let cached = userVersionCache.get(username);
    if (!cached || now - cached.ts > CACHE_TTL_MS) {
        const result = await db.query('SELECT version FROM users WHERE username = $1', [username]);
        const user = result.rows[0];
        cached = { v: user ? user.version : -1, ts: now };
        userVersionCache.set(username, cached);
    }
    return cached.v;
}

/**
 * Verifies a raw JWT end-to-end: signature validity, then session
 * revocation (the token's embedded version must match the user's current
 * version). Used by both the HTTP `authenticate` middleware and the
 * Socket.IO handshake so the two can't drift out of sync (previously,
 * sockets only checked the signature and ignored revocation entirely).
 *
 * Returns { status: 'ok', user } | { status: 'invalid' } | { status: 'revoked' }
 */
async function verifySession(token) {
    if (!token) return { status: 'invalid' };

    let decoded;
    try {
        decoded = await verifyJwt(token);
    } catch (err) {
        return { status: 'invalid' };
    }

    const currentVersion = await getCachedVersion(decoded.username);
    if (currentVersion !== decoded.v) {
        logger.info(`Session revoked for user: ${decoded.username}`);
        return { status: 'revoked' };
    }

    const fullUser = await db.query('SELECT username, pfp, nickname FROM users WHERE username = $1', [decoded.username]);
    if (!fullUser.rows[0]) return { status: 'invalid' };

    return { status: 'ok', user: fullUser.rows[0] };
}

const authenticate = async (req, res, next) => {
    try {
        const cookies = cookie.parse(req.headers.cookie || '');
        const token = cookies.token || cookies.session_id;

        if (!token) {
            return res.status(401).json({ error: "Authentication required" });
        }

        const result = await verifySession(token);

        if (result.status === 'invalid') {
            return res.status(403).json({ error: "Session invalid or expired" });
        }
        if (result.status === 'revoked') {
            res.clearCookie('token');
            return res.status(403).json({ error: "Session revoked" });
        }

        req.user = result.user;
        next();
    } catch (error) {
        logger.error(`Auth Middleware Crash: ${error.message}`);
        res.status(500).json({ error: "Internal Server Error in Auth" });
    }
};

module.exports = { authenticate, verifySession, SECRET_KEY };
