const sqlite3 = require("sqlite3");
const { open } = require("sqlite");
const bcrypt = require("bcryptjs");
const readline = require("readline");
const path = require("path");

const DB_PATH = "/home/kingnullboy/nwusrdata/nullmedia.db";

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

function ask(q) {
    return new Promise(resolve => rl.question(q, resolve));
}

(async () => {
    let db;
    try {
        // 1. Open the SQLite Database
        db = await open({
            filename: DB_PATH,
            driver: sqlite3.Database
        });

        console.log("--- NullMedia User Creator (SQLite) ---");

        const username = (await ask("Username: ")).trim();
        const password = (await ask("Password: ")).trim();
        const nickname = (await ask("Display name (Nickname): ")).trim();
        let pfp = (await ask("PFP filename (e.g., cool-cat.png) [default.png]: ")).trim();
        
        if (!pfp) pfp = "default.png";

        // 2. Validation
        if (!username || !password || !nickname) {
            console.log("❌ Error: Username, password, and nickname are REQUIRED.");
            return;
        }

        // 3. Sanitize PFP filename
        const safePfp = pfp.replace(/[^a-zA-Z0-9.-]/g, '');

        // 4. Hash the password
        const hash = await bcrypt.hash(password, 10);

        // 5. Insert into SQLite
        // Using 'INSERT OR IGNORE' or checking first to prevent crashes on duplicates
        await db.run(
            `INSERT INTO users (username, password, nickname, pfp) VALUES (?, ?, ?, ?)`,
            [username, hash, nickname, safePfp]
        );

        console.log(`✅ Success: User '${username}' created in SQLite database.`);

    } catch (err) {
        if (err.message.includes("UNIQUE constraint failed")) {
            console.log(`❌ Error: Username already exists.`);
        } else {
            console.error("FATAL Error adding user:", err.message);
        }
    } finally {
        if (db) await db.close();
        rl.close();
    }
})();
