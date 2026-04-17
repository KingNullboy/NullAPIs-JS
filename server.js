const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const cors = require('cors');
const http = require('http'); // Required for Socket.io integration
const { logger } = require('./logger');
const { initDB } = require('./db');
const { initVoxelOps } = require('./games/voxelops');

if (!process.env.SECRET_KEY) {
    logger.error("Configuration error: SECRET_KEY is missing. Terminating process.");
    process.exit(1);
}

// Import Route Handlers
const authRoutes = require('./routes/auth');
const postRoutes = require('./routes/posts');
const utilRoutes = require('./routes/utils');

const app = express();
app.set('trust proxy', 1);

const PORT = 3000;
const UPLOAD_DIR = '/home/kingnullboy/nwusrdata/uploads';

// Global Middleware
app.use(helmet({ 
    contentSecurityPolicy: false // Required for Three.js CDNs and WebSockets
}));
app.use(cookieParser());
app.use(express.json({ limit: '15kb' }));
app.use(cors({ origin: true, credentials: true }));

// Global Request Logger
app.use((req, res, next) => {
    logger.info(`${req.method} ${req.url} - IP: ${req.ip}`);
    next();
});

// Mount Routes
app.use('/api', authRoutes);
app.use('/api', postRoutes);
app.use('/api', utilRoutes);

// Static Uploads Serving
app.use('/api/uploads', (req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'");
    next();
}, express.static(UPLOAD_DIR));

// Global Error Handler
app.use((err, req, res, next) => {
    if (err.message === "INVALID_FORMAT") {
        return res.status(400).json({ error: "File must be a valid image (JPG, PNG, WebP)" });
    }
    logger.error(`Unhandled Exception: ${err.message}`, { stack: err.stack });
    res.status(500).json({ error: "Internal server error" });
});

// Start Database then Server
initDB().then(() => {
    // Note: We use app.listen, which returns a native Node http.Server instance
    const server = app.listen(PORT, '0.0.0.0', () => {
        logger.info(`Main Server operational on port ${PORT}`);
    });

    // Initialize VoxelOps logic and attach to the main server
    initVoxelOps(server);
    logger.info(`VoxelOps logic attached to /api/voxelops`);
});
