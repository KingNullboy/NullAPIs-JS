require('dotenv').config();
const blessed = require('neo-blessed');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const db = require('./db');

const MIN_PASSWORD_LENGTH = 6;

(async () => {
    const screen = blessed.screen({
        smartCSR: true,
        title: 'NullAdmin Control Panel'
    });

    // ---------- UI ----------
    const title = blessed.box({
        top: 0,
        left: 'center',
        width: '100%',
        height: 1,
        content: ' NullAdmin Panel ',
        style: { fg: 'white', bg: 'blue' }
    });

    const menu = blessed.list({
        top: 1,
        left: 0,
        width: '30%',
        height: '100%-1',
        label: ' Actions ',
        border: 'line',
        keys: true,
        mouse: true,
        style: { selected: { bg: 'cyan' } },
        items: [
            'Create User',
            'Reset Password',
            'Ban User',
            'Unban User',
            'Delete User',
            'List Users',
            'List Fortunes',
            'Add Fortune',
            'Delete Fortune',
            'Exit'
        ]
    });

    const log = blessed.log({
        top: 1,
        left: '30%',
        width: '70%',
        height: '100%-1',
        label: ' Logs ',
        border: 'line',
        scrollable: true,
        mouse: true,
        keys: true,
        alwaysScroll: false,
        scrollbar: { ch: '█' }
    });

    screen.append(title);
    screen.append(menu);
    screen.append(log);

    menu.focus();

    let autoScroll = true;

    // ---------- SCROLL FIX ----------
    screen.key(['up'], () => {
        autoScroll = false;
        log.scroll(-1);
        screen.render();
    });

    screen.key(['down'], () => {
        log.scroll(1);
        screen.render();
    });

    screen.key(['pageup'], () => {
        autoScroll = false;
        log.scroll(-10);
        screen.render();
    });

    screen.key(['pagedown'], () => {
        log.scroll(10);
        screen.render();
    });

    screen.key(['end'], () => {
        autoScroll = true;
        log.setScrollPerc(100);
        screen.render();
    });

    // ---------- HELPERS ----------
    function notify(msg) {
        log.add(`[+] ${msg}`);

        if (autoScroll) {
            log.setScrollPerc(100);
        }

        screen.render();
    }

    // Any promise rejection that isn't caught somewhere below would
    // otherwise kill the whole TUI silently. Surface it in the log instead.
    process.on('unhandledRejection', (err) => {
        notify(`Unhandled error: ${err instanceof Error ? err.message : err}`);
    });

    // Replaces blessed.prompt with a textbox we control directly, so we can
    // mask password input with `censor: true` — the original prompt echoed
    // passwords in plain text as they were typed, visible on screen (and in
    // terminal scrollback / screen recordings).
    function ask(label, { mask = false } = {}) {
        return new Promise(resolve => {
            const box = blessed.box({
                parent: screen,
                border: 'line',
                height: 4,
                width: '50%',
                top: 'center',
                left: 'center',
                label: ' Input '
            });

            blessed.text({
                parent: box,
                top: 0,
                left: 1,
                content: label
            });

            const input = blessed.textbox({
                parent: box,
                top: 1,
                left: 1,
                right: 1,
                height: 1,
                inputOnFocus: true,
                censor: mask,
                style: { fg: 'white' }
            });

            const finish = (value) => {
                box.destroy();
                screen.render();
                menu.focus();
                resolve((value || '').trim());
            };

            input.on('submit', finish);
            input.on('cancel', () => finish(''));
            input.key(['escape'], () => input.cancel());

            screen.render();
            input.focus();
            input.readInput();
        });
    }

    function askPassword(label) {
        return ask(label, { mask: true });
    }

    // Yes/No confirmation for destructive actions (ban/delete). Defaults to
    // "no" on Escape/close so an accidental keypress can't confirm.
    function confirm(message) {
        return new Promise(resolve => {
            const box = blessed.question({
                parent: screen,
                border: 'line',
                height: 'shrink',
                width: '50%',
                top: 'center',
                left: 'center',
                label: ' Confirm '
            });

            box.ask(message, (err, value) => {
                menu.focus();
                screen.render();
                resolve(!!value);
            });
        });
    }

    function getFortunes() {
        const filePath = path.join(__dirname, 'nullweb.fortune');
        if (!fs.existsSync(filePath)) return [];
        const content = fs.readFileSync(filePath, 'utf8');
        return content.split('\n%\n').map(f => f.trim()).filter(Boolean);
    }

    function saveFortunes(fortunes) {
        const filePath = path.join(__dirname, 'nullweb.fortune');
        const content = fortunes.join('\n%\n') + '\n%\n';
        fs.writeFileSync(filePath, content, 'utf8');

        // Rebuild dat file
        try {
            execSync('strfile nullweb.fortune nullweb.fortune.dat', { cwd: __dirname });
        } catch (e) {
            notify(`strfile error: ${e.message}`);
        }
    }

    async function listUsers() {
        const res = await db.query(
            'SELECT username, nickname, version FROM users ORDER BY username ASC'
        );

        log.add('--- USERS ---');
        for (const u of res.rows) {
            log.add(`${u.username} (${u.nickname}) v=${u.version}`);
        }

        log.setScrollPerc(100);
        screen.render();
    }

    // ---------- USER ACTIONS ----------
    async function createUser() {
        const username = await ask('Username:');
        if (!username) { notify('Cancelled: username required'); return; }

        const password = await askPassword('Password:');
        if (!password || password.length < MIN_PASSWORD_LENGTH) {
            notify(`Cancelled: password must be at least ${MIN_PASSWORD_LENGTH} characters`);
            return;
        }

        const nickname = await ask('Nickname:');
        if (!nickname) { notify('Cancelled: nickname required'); return; }

        const hash = await bcrypt.hash(password, 10);

        try {
            await db.query(
                `INSERT INTO users (username, password, nickname, version, pfp)
                 VALUES ($1, $2, $3, 1, 'default.png')`,
                [username, hash, nickname]
            );
            notify(`User created: ${username}`);
        } catch (e) {
            if (e.code === '23505') { // unique_violation on username PK
                notify(`Username already taken: ${username}`);
            } else {
                throw e;
            }
        }
    }

    async function resetPassword() {
        const username = await ask('Username:');
        if (!username) { notify('Cancelled: username required'); return; }

        const password = await askPassword('New password:');
        if (!password || password.length < MIN_PASSWORD_LENGTH) {
            notify(`Cancelled: password must be at least ${MIN_PASSWORD_LENGTH} characters`);
            return;
        }

        const hash = await bcrypt.hash(password, 10);

        const res = await db.query(
            'UPDATE users SET password = $1 WHERE username = $2',
            [hash, username]
        );

        notify(res.rowCount ? `Password reset: ${username}` : 'User not found');
    }

    async function banUser() {
        const username = await ask('Username:');
        if (!username) { notify('Cancelled: username required'); return; }

        const ok = await confirm(`Ban "${username}"? This revokes all their active sessions.`);
        if (!ok) { notify('Cancelled'); return; }

        const res = await db.query(
            'UPDATE users SET version = version + 1 WHERE username = $1',
            [username]
        );

        notify(res.rowCount ? `Banned: ${username}` : 'User not found');
    }

    async function unbanUser() {
        const username = await ask('Username:');
        if (!username) { notify('Cancelled: username required'); return; }

        const res = await db.query(
            'UPDATE users SET version = 1 WHERE username = $1',
            [username]
        );

        notify(res.rowCount ? `Unbanned: ${username}` : 'User not found');
    }

    async function deleteUser() {
        const username = await ask('Username:');
        if (!username) { notify('Cancelled: username required'); return; }

        const ok = await confirm(`Permanently delete "${username}" and all their posts? This cannot be undone.`);
        if (!ok) { notify('Cancelled'); return; }

        const res = await db.query(
            'DELETE FROM users WHERE username = $1',
            [username]
        );

        notify(res.rowCount ? `Deleted: ${username}` : 'User not found');
    }

    // ---------- FORTUNE ACTIONS ----------
    function listFortunes() {
        const fortunes = getFortunes();
        log.add(`--- FORTUNES (${fortunes.length} Total) ---`);
        fortunes.forEach((f, idx) => {
            log.add(`[${idx + 1}] ${f}`);
        });

        log.setScrollPerc(100);
        screen.render();
    }

    async function addFortune() {
        const newFact = await ask('Enter new fortune/fact:');
        if (!newFact) {
            notify('Operation cancelled');
            return;
        }

        const fortunes = getFortunes();
        fortunes.push(newFact);
        saveFortunes(fortunes);

        notify(`Added fortune. Total: ${fortunes.length}`);
    }

    async function deleteFortune() {
        const indexStr = await ask('Enter fortune number to delete:');
        const idx = parseInt(indexStr, 10) - 1;

        const fortunes = getFortunes();
        if (isNaN(idx) || idx < 0 || idx >= fortunes.length) {
            notify('Invalid fortune number');
            return;
        }

        const ok = await confirm(`Delete fortune [${idx + 1}]: "${fortunes[idx]}"?`);
        if (!ok) { notify('Cancelled'); return; }

        const removed = fortunes.splice(idx, 1);
        saveFortunes(fortunes);

        notify(`Deleted fortune [${idx + 1}]: "${removed[0]}"`);
    }

    // ---------- MENU ----------
    menu.on('select', async (item) => {
        try {
            switch (item.getText()) {
                case 'Create User': await createUser(); break;
                case 'Reset Password': await resetPassword(); break;
                case 'Ban User': await banUser(); break;
                case 'Unban User': await unbanUser(); break;
                case 'Delete User': await deleteUser(); break;
                case 'List Users': await listUsers(); break;
                case 'List Fortunes': listFortunes(); break;
                case 'Add Fortune': await addFortune(); break;
                case 'Delete Fortune': await deleteFortune(); break;
                case 'Exit':
                    process.exit(0);
            }
        } catch (err) {
            notify(`ERROR: ${err.message}`);
        }

        screen.render();
    });

    // ---------- EXIT ----------
    screen.key(['q', 'C-c', 'escape'], () => process.exit(0));

    notify('Admin panel ready (fortune management added)');
    screen.render();
})();
