const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const db = require('../db');
const { logger } = require('../logger');
const { SECRET_KEY } = require('../middleware/auth');

const loginLimiter = rateLimit({ 
    windowMs: 15 * 60 * 1000, 
    max: 10,
    message: { error: "Too many login attempts, please try again later" }
});

router.post('/login', loginLimiter, async (req, res, next) => {
    try {
        const { username, password } = req.body;

        // Guard against non-string bodies (e.g. {"username": {"$ne": null}})
        // hitting bcrypt.compare or the DB layer with unexpected types.
        if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
            return res.status(400).json({ error: "Username and password are required" });
        }

        const result = await db.query('SELECT * FROM users WHERE username = $1', [username]);
        const user = result.rows[0];

        if (user && await bcrypt.compare(password, user.password)) {
            const token = jwt.sign({ 
                username: user.username, 
                nickname: user.nickname, 
                pfp: user.pfp, 
                v: user.version 
            }, SECRET_KEY, { expiresIn: '4h' });

            logger.info(`Login successful: ${username}`);
            res.cookie('token', token, {
                httpOnly: true,
                sameSite: 'Strict',
                secure: process.env.NODE_ENV === 'production',
                maxAge: 14400000
            });
            return res.json({ username: user.username, nickname: user.nickname });
        }

        logger.warn(`Login failed attempt for username: ${username}`);
        res.status(401).json({ error: "Login failed" });
    } catch (e) { next(e); }
});

router.post('/logout', (req, res) => {
    res.clearCookie('token').json({ status: "ok" });
});

module.exports = router;
