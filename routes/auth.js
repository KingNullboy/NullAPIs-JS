const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { getDB } = require('../db');
const { logger } = require('../logger');

const SECRET_KEY = process.env.SECRET_KEY;

const loginLimiter = rateLimit({ 
    windowMs: 15 * 60 * 1000, 
    max: 10,
    message: { error: "Too many login attempts, please try again later" }
});

router.post('/login', loginLimiter, async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const db = getDB();
        const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);
        
        if (user && await bcrypt.compare(password, user.password)) {
            const token = jwt.sign({ 
                username: user.username, 
                nickname: user.nickname, 
                pfp: user.pfp, 
                v: user.version 
            }, SECRET_KEY, { expiresIn: '4h' });

            logger.info(`Login successful: ${username}`);
            res.cookie('token', token, { httpOnly: true, sameSite: 'Strict', secure: false, maxAge: 14400000 });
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
