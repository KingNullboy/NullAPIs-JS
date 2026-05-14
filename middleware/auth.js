const jwt = require('jsonwebtoken');
const cookie = require('cookie');
const { logger } = require('../logger');
const db = require('../db');

const SECRET_KEY = process.env.SECRET_KEY || 'your-fallback-secret';
const userVersionCache = new Map(); 

const authenticate = async (req, res, next) => {
    try {
        // 1. Parse cookies from headers (avoids "undefined" crash)
        const cookies = cookie.parse(req.headers.cookie || '');
        const token = cookies.token || cookies.session_id;

        if (!token) {
            return res.status(401).json({ error: "Authentication required" });
        }

        // 2. Verify JWT
        jwt.verify(token, SECRET_KEY, async (err, decoded) => {
            if (err) {
                return res.status(403).json({ error: "Session invalid or expired" });
            }

            const now = Date.now();
            let cached = userVersionCache.get(decoded.username);

            // 3. Version Check Logic
            if (!cached || now - cached.ts > 60000) {
                try {
                    const result = await db.query('SELECT version FROM users WHERE username = $1', [decoded.username]);
                    const user = result.rows[0];
                    cached = { v: user ? user.version : -1, ts: now };
                    userVersionCache.set(decoded.username, cached);
                } catch (dbErr) {
                    logger.error(`Auth DB Error: ${dbErr.message}`);
                    return res.status(500).json({ error: "Database error during auth" });
                }
            }

            // 4. Session Revocation Check
            if (cached.v !== decoded.v) {
                logger.info(`Session revoked for user: ${decoded.username}`);
                res.clearCookie('token');
                return res.status(403).json({ error: "Session revoked" });
            }

            // 5. Success: Attach the full user info to the request
            // We fetch the full row to ensure req.user has pfp, nickname, etc.
            const fullUser = await db.query('SELECT username, pfp, nickname FROM users WHERE username = $1', [decoded.username]);
            req.user = fullUser.rows[0] || decoded;
            
            next();
        });
    } catch (error) {
        logger.error(`Auth Middleware Crash: ${error.message}`);
        res.status(500).json({ error: "Internal Server Error in Auth" });
    }
};

module.exports = { authenticate };