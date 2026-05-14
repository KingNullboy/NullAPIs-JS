const { Client } = require('pg');
const bcrypt = require('bcryptjs');
const readline = require('readline');

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

const ask = (q) => new Promise(resolve => rl.question(q, resolve));

(async () => {
    const pgClient = new Client({
        user: 'kingnullboy',
        host: 'localhost',
        database: 'nullmedia',
        password: 'AltruisticP!ckles,Numero123di#!%NullGoat;Goat;Goat:DUCKIES$pineapple',
        port: 5432,
    });

    try {
        await pgClient.connect();
        console.log("--- NullMedia User Creator (Postgres Edition) ---");

        const username = (await ask("Username: ")).trim();
        const password = (await ask("Password: ")).trim();
        const nickname = (await ask("Display name: ")).trim();
        let pfp = (await ask("PFP filename [default.png]: ")).trim() || "default.png";

        if (!username || !password || !nickname) {
            console.log("❌ Error: Username, password, and nickname are REQUIRED.");
            return;
        }

        const hash = await bcrypt.hash(password, 10);
        const safePfp = pfp.replace(/[^a-zA-Z0-9.-]/g, '');

        await pgClient.query(
            'INSERT INTO users (username, password, nickname, pfp) VALUES ($1, $2, $3, $4)',
            [username, hash, nickname, safePfp]
        );

        console.log(`✅ Success: User '${username}' created.`);
    } catch (err) {
        console.error("❌ Error:", err.message);
    } finally {
        await pgClient.end();
        rl.close();
    }
})();
