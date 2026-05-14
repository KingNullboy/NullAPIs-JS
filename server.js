const express = require('express');
const { Server } = require("socket.io");
const cookie = require('cookie');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const db = require('./db');
const { logger } = require('./logger');

// 1. IMPORT ALL ROUTERS
const authRoutes = require('./routes/auth');
const chatRoutes = require('./routes/nullchat');
const socialRoutes = require('./routes/posts');
const toolRoutes = require('./routes/utils');

// 2. IMPORT GAME LOGIC
const { initVoxelOps } = require('./games/voxelops');

const app = express();
const server = require('http').createServer(app);
const SECRET_KEY = process.env.SECRET_KEY || 'your-fallback-secret';

// 3. MIDDLEWARE
app.use(express.json());

// 4. MOUNT API ROUTES
app.use('/api', authRoutes);
app.use('/api', chatRoutes);
app.use('/api', socialRoutes);
app.use('/api', toolRoutes);

// 5. INITIALIZE VOXELOPS GAME (Passes the httpServer)
initVoxelOps(server);

// 6. CHAT SOCKET.IO SETUP
const io = new Server(server, {
    path: '/api/nullchat/socket.io',
    cors: { origin: true, credentials: true }
});

app.set('socketio', io);

// 7. CHAT SOCKET AUTHENTICATION
io.use(async (socket, next) => {
    try {
        const cookies = cookie.parse(socket.handshake.headers.cookie || '');
        const token = cookies.token;

        if (!token) return next(new Error('Unauthorized: No token'));

        jwt.verify(token, SECRET_KEY, async (err, decoded) => {
            if (err) return next(new Error('Unauthorized: Invalid token'));

            const userRes = await db.query(
                'SELECT username, pfp, nickname FROM users WHERE username = $1', 
                [decoded.username]
            );

            if (userRes.rows.length > 0) {
                socket.user = userRes.rows[0];
                return next();
            }
            next(new Error('Unauthorized: User not found'));
        });
    } catch (err) {
        next(new Error('Internal Auth Error'));
    }
});

// 8. CHAT SOCKET EVENTS
io.on('connection', (socket) => {
    const { username } = socket.user;
    logger.info(`NullChat: ${username} connected.`);

    socket.on('join_channel', (channelId) => {
        socket.rooms.forEach(room => { if(room !== socket.id) socket.leave(room); });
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

// 9. START SERVER
const PORT = 3000;
server.listen(PORT, '0.0.0.0', () => {
    logger.info(`NullAPI Engine & VoxelOps active on port ${PORT}`);
});