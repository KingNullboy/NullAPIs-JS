const express = require('express');
const { Server } = require("socket.io");
const cookieRoutes = require('./routes/cookie');
const { v4: uuidv4 } = require('uuid');
const db = require('./db');
const { logger } = require('./logger');
const { verifySession } = require('./middleware/auth');

// 1. IMPORT ALL ROUTERS
const authRoutes = require('./routes/auth');
const chatRoutes = require('./routes/nullchat');
const socialRoutes = require('./routes/posts');
const toolRoutes = require('./routes/utils');

const app = express();
const server = require('http').createServer(app);

// 2. PROCESS-LEVEL SAFETY NETS
// Without these, an unhandled rejection is just a warning (or a silent
// crash on newer Node versions) and an uncaught exception can leave the
// process in a broken half-alive state instead of restarting cleanly.
process.on('unhandledRejection', (reason) => {
    logger.error(`Unhandled Promise Rejection: ${reason instanceof Error ? reason.stack : reason}`);
});
process.on('uncaughtException', (err) => {
    logger.error(`Uncaught Exception: ${err.stack}`);
    process.exit(1);
});

// 3. MIDDLEWARE
app.use(express.json({ limit: '2mb' }));

// 4. MOUNT API ROUTES
app.use('/api', authRoutes);
app.use('/api', chatRoutes);
app.use('/api', socialRoutes);
app.use('/api', toolRoutes);
app.use('/api/cookie', cookieRoutes);

// 5. CHAT SOCKET.IO SETUP
const io = new Server(server, {
    path: '/api/nullchat/socket.io',
    cors: { origin: true, credentials: true }
});

app.set('socketio', io);

// 6. CHAT SOCKET AUTHENTICATION
// Uses the same verifySession() logic as the HTTP auth middleware
// (signature check + session-revocation/version check), so a session
// that's been revoked over HTTP can't stay connected over a websocket.
io.use(async (socket, next) => {
    try {
        const cookies = cookie.parse(socket.handshake.headers.cookie || '');
        const token = cookies.token;

        if (!token) return next(new Error('Unauthorized: No token'));

        const result = await verifySession(token);
        if (result.status !== 'ok') {
            return next(new Error('Unauthorized: Invalid or expired session'));
        }

        socket.user = result.user;
        next();
    } catch (err) {
        logger.error(`Socket Auth Error: ${err.message}`);
        next(new Error('Internal Auth Error'));
    }
});

// 7. CHAT SOCKET EVENTS
io.on('connection', (socket) => {
    const { username } = socket.user;
    logger.info(`NullChat: ${username} connected.`);

    socket.on('join_channel', (channelId) => {
        socket.rooms.forEach(room => { if (room !== socket.id) socket.leave(room); });
        socket.join(`chan_${channelId}`);
    });

    socket.on('send_message', async ({ channelId, content }) => {
        if (!content || !content.trim()) return;
        const msgId = uuidv4();
        const ts = Date.now();

        try {
            await db.query(
                'INSERT INTO messages (id, channel_id, author_username, content, timestamp) VALUES ($1, $2, $3, $4, $5)',
                [msgId, channelId, username, content, ts]
            );

            io.to(`chan_${channelId}`).emit('new_message', {
                id: msgId,
                channel_id: channelId,
                author_username: username,
                content: content,
                timestamp: ts,
                pfp: socket.user.pfp || 'default.png'
            });
        } catch (err) {
            logger.error(`Messaging DB Error: ${err.message}`);
        }
    });

    socket.on('disconnect', () => logger.info(`NullChat: ${username} disconnected.`));
});

// 8. CENTRAL ERROR HANDLER
// Routes call next(e) on unexpected failures. Without a handler here,
// Express's default handler sends an HTML page (and, outside production,
// a full stack trace) straight to the client. This logs the full error
// server-side and returns a clean, non-leaky JSON error instead.
app.use((err, req, res, next) => {
    logger.error(`Unhandled route error [${req.method} ${req.originalUrl}]: ${err.stack || err.message}`);
    if (res.headersSent) return next(err);
    res.status(err.status || 500).json({ error: "Internal server error" });
});

// 9. START SERVER
// db.initDB() creates/verifies the schema — it was defined in db.js but
// never actually called anywhere, so it never ran.
const PORT = process.env.PORT || 3000;
db.initDB()
    .then(() => {
        server.listen(PORT, '0.0.0.0', () => {
            logger.info(`NullAPIs active on port ${PORT}`);
        });
    })
    .catch((err) => {
        logger.error(`Failed to start server: ${err.message}`);
        process.exit(1);
    });
