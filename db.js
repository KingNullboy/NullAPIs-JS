const { Pool } = require('pg');
const { logger } = require('./logger');

// Use environment variables for production!
const pool = new Pool({
    user: 'kingnullboy',
    host: 'localhost',
    database: 'nullmedia',
    password: 'AltruisticP!ckles,Numero123di#!%NullGoat;Goat;Goat:DUCKIES$pineapple',
    port: 5432,
    max: 20, // Max number of concurrent clients
    idleTimeoutMillis: 30000,
});

async function initDB() {
    try {
        // Test the connection
        await pool.query('SELECT NOW()');
        
        // Create Tables
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, 
                password TEXT NOT NULL, 
                nickname TEXT NOT NULL, 
                pfp TEXT DEFAULT 'default.png',
                version INTEGER DEFAULT 1
            );
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS posts (
                id UUID PRIMARY KEY, 
                sub VARCHAR(30) NOT NULL, 
                author_username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE, 
                author_nickname TEXT NOT NULL,
                title VARCHAR(100) NOT NULL, 
                content TEXT NOT NULL, 
                pfp TEXT NOT NULL, 
                timestamp BIGINT NOT NULL
            );
        `);

        await pool.query(`CREATE INDEX IF NOT EXISTS idx_posts_sub_ts ON posts(sub, timestamp DESC);`);
        
        logger.info("PostgreSQL connected and tables verified.");
    } catch (err) {
        logger.error(`Postgres initialization failed: ${err.message}`);
        process.exit(1);
    }
}

module.exports = { 
    initDB, 
    query: (text, params) => pool.query(text, params) 
};
