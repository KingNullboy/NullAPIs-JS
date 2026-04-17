const { Server } = require("socket.io");

/**
 * VoxelOps Backend Logic - Advanced Edition
 * Handles 3 modes: Arena (PvP), Survival (PvE), Creative (Build)
 */

const initVoxelOps = (httpServer) => {
    if (!httpServer) {
        console.error("VoxelOps: No httpServer provided to module.");
        return;
    }

    // Initialize Socket.io with robust CORS and ping settings
    const io = new Server(httpServer, {
        path: '/api/voxelops/socket.io',
        cors: { 
            origin: "*",
            methods: ["GET", "POST"],
            credentials: true
        },
        pingTimeout: 30000,
        pingInterval: 10000
    });

    // Enhanced World State
    const world = {
        players: {},
        blocks: {}, 
        zombies: {},
        wave: 1,
        startTime: Date.now(),
        stats: {
            totalBlocksPlaced: 0,
            zombiesEliminated: 0
        }
    };

    // --- GAME LOOPS ---

    // Zombie AI & Physics Loop (Runs every 100ms)
    setInterval(() => {
        const zombieIds = Object.keys(world.zombies);
        
        if (zombieIds.length === 0) {
            const survivalPlayers = Object.values(world.players).filter(p => p.mode === 'survival');
            if (survivalPlayers.length > 0) spawnWave();
            return;
        }

        zombieIds.forEach(id => {
            const z = world.zombies[id];
            let nearest = null;
            let minDist = Infinity;

            Object.values(world.players).forEach(p => {
                if (p.mode !== 'survival') return; 
                const d = Math.sqrt((p.x - z.x)**2 + (p.z - z.z)**2);
                if (d < minDist) {
                    minDist = d;
                    nearest = p;
                }
            });

            if (nearest && minDist < 40) {
                const dx = nearest.x - z.x;
                const dz = nearest.z - z.z;
                const angle = Math.atan2(dx, dz);
                
                z.x += Math.sin(angle) * 0.35;
                z.z += Math.cos(angle) * 0.35;

                if (minDist < 2.2 && Date.now() - (z.lastAttack || 0) > 1200) {
                    z.lastAttack = Date.now();
                    io.to(nearest.id).emit('takeDamage', 15);
                }
            } else {
                if (!z.wanderDir || Math.random() < 0.05) {
                    z.wanderDir = Math.random() * Math.PI * 2;
                }
                z.x += Math.sin(z.wanderDir) * 0.1;
                z.z += Math.cos(z.wanderDir) * 0.1;
            }
        });

        io.emit('zombieUpdate', world.zombies);
    }, 100);

    // World Cleanup Loop (Runs every 30 seconds)
    setInterval(() => {
        const now = Date.now();
        Object.keys(world.players).forEach(id => {
            // If we haven't heard from a player in 15 seconds, remove them
            if (now - world.players[id].lastUpdate > 15000) {
                console.log(`VoxelOps: Removing inactive player ${id}`);
                delete world.players[id];
                io.emit('playerDisconnected', id);
            }
        });
    }, 30000);

    // --- HELPER FUNCTIONS ---

    function spawnWave() {
        const count = Math.min(world.wave * 4, 30);
        for (let i = 0; i < count; i++) {
            const id = `zombie_${Date.now()}_${i}`;
            const angle = Math.random() * Math.PI * 2;
            const dist = 40 + Math.random() * 20;
            
            world.zombies[id] = {
                id,
                x: Math.sin(angle) * dist,
                y: 1.5,
                z: Math.cos(angle) * dist,
                hp: 100,
                lastAttack: 0,
                wanderDir: angle
            };
        }
        io.emit('chatMessage', { 
            name: "COMMAND", 
            text: `Wave ${world.wave} deployed. Clear the area.`, 
            color: "#ff3333" 
        });
        world.wave++;
    }

    // --- SOCKET HANDLERS ---

    io.on("connection", (socket) => {
        console.log(`VoxelOps: New player connection [${socket.id}]`);
        
        // 1. Immediately send current world state to the new player
        socket.emit('initWorld', {
            players: world.players,
            blocks: world.blocks,
            zombies: world.zombies,
            wave: world.wave,
            stats: world.stats
        });

        // 2. Movement & Status Synchronization
        socket.on('playerMove', (data) => {
            // Store player data in memory
            world.players[socket.id] = { 
                ...data, 
                id: socket.id,
                lastUpdate: Date.now()
            };
            // Broadast the movement to EVERYONE else
            socket.broadcast.emit('playerUpdate', world.players[socket.id]);
        });

        // 3. Building System
        socket.on('placeBlock', (data) => {
            const id = `${data.x}_${data.y}_${data.z}`;
            if (!world.blocks[id]) {
                world.blocks[id] = data.type;
                world.stats.totalBlocksPlaced++;
                io.emit('blockUpdate', { action: 'add', id, ...data });
            }
        });

        socket.on('breakBlock', (id) => {
            if (world.blocks[id]) {
                delete world.blocks[id];
                io.emit('blockUpdate', { action: 'remove', id });
            }
        });

        // 4. Combat System
        socket.on('dealDamage', (data) => {
            if (data.type === 'player') {
                const target = world.players[data.targetId];
                if (target && target.mode !== 'creative') {
                    io.to(data.targetId).emit('takeDamage', data.amount);
                }
            } 
            else if (data.type === 'zombie') {
                const z = world.zombies[data.targetId];
                if (z) {
                    z.hp -= data.amount;
                    if (z.hp <= 0) {
                        delete world.zombies[data.targetId];
                        world.stats.zombiesEliminated++;
                        io.emit('zombieDied', data.targetId);
                    }
                }
            }
        });

        // 5. Chat System
        socket.on('chatMessage', (data) => {
            if (data.text === "/stats") {
                socket.emit('chatMessage', { 
                    name: "SERVER", 
                    text: `Blocks: ${world.stats.totalBlocksPlaced} | Zombies Slain: ${world.stats.zombiesEliminated}`, 
                    color: "#55ff55" 
                });
                return;
            }
            io.emit('chatMessage', data);
        });

        socket.on('disconnect', (reason) => {
            console.log(`VoxelOps: Player ${socket.id} disconnected (${reason})`);
            if (world.players[socket.id]) {
                delete world.players[socket.id];
                io.emit('playerDisconnected', socket.id);
            }
        });
    });

    console.log("VoxelOps: Advanced Backend logic fully operational.");
};

module.exports = { initVoxelOps };
