const jwt = require('jsonwebtoken');
const { logger } = require('../logger');
const { getDB } = require('../db');

const SECRET_KEY = process.env.SECRET_KEY;
const userVersionCache = new Map(); 

const authenticate = (req, res, next) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ error: "Authentication required" });

    jwt.verify(token, SECRET_KEY, async (err, decoded) => {
        if (err) return res.status(403).json({ error: "Session invalid" });

        const now = Date.now();
        let cached = userVersionCache.get(decoded.username);

        if (!cached || now - cached.ts > 60000) {
            const db = getDB();
            const user = await db.get('SELECT version FROM users WHERE username = ?', [decoded.username]);
            cached = { v: user ? user.version : -1, ts: now };
            userVersionCache.set(decoded.username, cached);
        }

        if (cached.v !== decoded.v) {
            logger.info(`Session revoked for user: ${decoded.username}`);
            res.clearCookie('token');
            return res.status(403).json({ error: "Session revoked" });
        }

        req.user = decoded;
        next();
    });
};

module.exports = { authenticate };
