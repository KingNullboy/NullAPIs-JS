const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const { logger } = require('./logger');

const DB_PATH = '/home/kingnullboy/nwusrdata/nullmedia.db';
let db;

async function initDB() {
    try {
        db = await open({ filename: DB_PATH, driver: sqlite3.Database });
        await db.run('PRAGMA foreign_keys = ON');
        await db.run('PRAGMA journal_mode = WAL');
        await db.run('PRAGMA busy_timeout = 5000');
        
        await db.exec(`
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, 
                password TEXT NOT NULL, 
                nickname TEXT NOT NULL, 
                pfp TEXT DEFAULT 'default.png',
                version INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS posts (
                id TEXT PRIMARY KEY, 
                sub TEXT NOT NULL, 
                author_username TEXT NOT NULL, 
                author_nickname TEXT NOT NULL,
                title TEXT NOT NULL, 
                content TEXT NOT NULL, 
                pfp TEXT NOT NULL, 
                timestamp INTEGER NOT NULL,
                FOREIGN KEY (author_username) REFERENCES users(username) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_posts_v2 ON posts(sub, timestamp DESC);
        `);
        logger.info("Database initialized and tables verified.");
        return db;
    } catch (err) {
        logger.error(`Database initialization failed: ${err.message}`);
        process.exit(1);
    }
}

module.exports = { initDB, getDB: () => db };
