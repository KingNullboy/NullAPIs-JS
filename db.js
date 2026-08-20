const { Pool } = require('pg');
const { logger } = require('./logger');

const REQUIRED_ENV = ['DB_USER', 'DB_HOST', 'DB_NAME', 'DB_PASSWORD', 'DB_PORT'];
const missing = REQUIRED_ENV.filter((key) => !process.env[key]);
if (missing.length) {
    throw new Error(`Missing required database environment variables: ${missing.join(', ')}`);
}

const pool = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: parseInt(process.env.DB_PORT, 10),
    max: 20,
    idleTimeoutMillis: 30000,
});

// pg emits 'error' on idle clients that lose their connection (e.g. the
// DB restarts). Left unhandled, that's an unhandled 'error' event, which
// crashes the whole Node process.
pool.on('error', (err) => {
    logger.error(`Unexpected error on idle PostgreSQL client: ${err.message}`);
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
