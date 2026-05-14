const express = require('express');
const router = express.Router();
const axios = require('axios');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const { fileTypeFromFile } = require('file-type');
const db = require('../db'); 
const { authenticate } = require('../middleware/auth');
const { ssrfSafeLookup } = require('../middleware/ssrf');
const { logger } = require('../logger');

const UPLOAD_DIR = '/home/kingnullboy/nwusrdata/uploads';
const upload = multer({ dest: '/tmp', limits: { fileSize: 5 * 1024 * 1024 } });

router.get('/ip', (req, res) => res.json({ ip: req.ip.replace('::ffff:', '') }));

router.get('/cors', async (req, res, next) => {
    try {
        const target = req.query.url;
        if (!target) return res.status(400).json({ error: "URL missing" });

        const response = await axios.get(target, {
            lookup: ssrfSafeLookup,
            timeout: 5000,
            responseType: 'stream',
            maxContentLength: 1024 * 1024 * 10 
        });

        res.setHeader('Content-Type', response.headers['content-type'] || 'application/octet-stream');
        response.data.pipe(res);
    } catch (e) { next(e); }
});

router.post('/upload', authenticate, upload.single('image'), async (req, res, next) => {
    if (!req.file) return res.status(400).json({ error: "No file provided" });
    try {
        const type = await fileTypeFromFile(req.file.path);
        const allowed = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };
        if (!type || !allowed[type.mime]) throw new Error("INVALID_FORMAT");

        const finalName = `${uuidv4()}.${allowed[type.mime]}`;
        fs.copyFileSync(req.file.path, path.join(UPLOAD_DIR, finalName));
        res.json({ url: `/api/uploads/${finalName}` });
    } catch (e) { next(e); }
    finally { if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path); }
});

module.exports = router;
