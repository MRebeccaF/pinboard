const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const path = require('path');
const bcrypt = require('bcrypt');
const app = express();
const PORT = 3000;
const saltRounds = 10;

// Middleware
app.use(bodyParser.json({ limit: '10mb' })); // Increased limit for PFPs
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));
app.use(express.static(path.join(__dirname, '../')));

// SQLite setup
const db = new sqlite3.Database('./users.db', (err) => {
    if (err) {
        return console.error('Could not connect to database', err);
    }
    console.log('Connected to SQLite database');
    // Use serialize to run statements in order
    db.serialize(() => {
        db.run(`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            pfp TEXT
        )`);
        db.run(`CREATE TABLE IF NOT EXISTS friends (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id_1 INTEGER NOT NULL,
            user_id_2 INTEGER NOT NULL,
            status TEXT NOT NULL,
            action_user_id INTEGER NOT NULL,
            UNIQUE(user_id_1, user_id_2)
        )`);
        db.run(`CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            text TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            pinned INTEGER DEFAULT 0
        )`);
    });
});


// --- AUTHENTICATION ENDPOINTS ---

app.post('/api/signup', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ success: false, error: 'Username and password required.' });
    }

    bcrypt.hash(password, saltRounds, (err, hash) => {
        if (err) {
            return res.status(500).json({ success: false, error: 'Server error during hashing.' });
        }
        db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hash], function(err) {
            if (err) {
                if (err.code === 'SQLITE_CONSTRAINT') {
                    return res.status(409).json({ success: false, error: 'Username already exists. Try another.' });
                }
                return res.status(500).json({ success: false, error: 'Database error.' });
            }
            res.json({ success: true, id: this.lastID, username: username });
        });
    });
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
        if (err) {
            return res.status(500).json({ success: false, error: 'Database error.' });
        }
        if (!user) {
            return res.status(401).json({ success: false, error: "Looks like you don't have an account... maybe try Signing up?" });
        }
        bcrypt.compare(password, user.password, (err, isMatch) => {
            if (err) {
                return res.status(500).json({ success: false, error: 'Server error during login.' });
            }
            if (isMatch) {
                res.json({ success: true, id: user.id });
            } else {
                res.status(401).json({ success: false, error: 'Invalid username or password.' });
            }
        });
    });
});


// --- USER & FRIEND DATA ENDPOINTS ---

// THIS IS THE NEW, CRUCIAL ENDPOINT
app.get('/api/users/:id', (req, res) => {
    const userId = parseInt(req.params.id);

    const data = {
        user: null,
        friends: [],
        requests: []
    };

    db.get('SELECT id, username, pfp FROM users WHERE id = ?', [userId], (err, user) => {
        if (err || !user) {
            return res.status(404).json({ error: 'User not found' });
        }
        data.user = user;

        const friendsQuery = `
            SELECT u.id, u.username, u.pfp FROM users u
            JOIN friends f ON (u.id = f.user_id_1 OR u.id = f.user_id_2)
            WHERE (f.user_id_1 = ? OR f.user_id_2 = ?) AND f.status = 'accepted' AND u.id != ?
        `;

        db.all(friendsQuery, [userId, userId, userId], (err, friends) => {
            if (err) return res.status(500).json({ error: 'DB error fetching friends' });
            data.friends = friends;

            const requestsQuery = `
                SELECT u.id, u.username FROM users u
                JOIN friends f ON u.id = f.user_id_1
                WHERE f.user_id_2 = ? AND f.status = 'pending' AND f.action_user_id != ?
            `;
            db.all(requestsQuery, [userId, userId], (err, requests) => {
                if (err) return res.status(500).json({ error: 'DB error fetching requests' });
                data.requests = requests;
                res.json(data);
            });
        });
    });
});

app.get('/api/search', (req, res) => {
    const { username, currentUserId } = req.query;
    const query = `
        SELECT id, username FROM users
        WHERE username LIKE ? AND id != ?
        AND id NOT IN (
            SELECT user_id_2 FROM friends WHERE user_id_1 = ?
            UNION
            SELECT user_id_1 FROM friends WHERE user_id_2 = ?
        )
        LIMIT 10
    `;
    db.all(query, [`%${username}%`, currentUserId, currentUserId, currentUserId], (err, users) => {
        if (err) return res.status(500).json([]);
        res.json(users);
    });
});

app.post('/api/friends/request', (req, res) => {
    const { fromId, toId } = req.body;
    // Ensure user_id_1 is always smaller than user_id_2 to prevent duplicate rows
    const [user_id_1, user_id_2] = [fromId, toId].sort((a, b) => a - b);

    const query = 'INSERT INTO friends (user_id_1, user_id_2, status, action_user_id) VALUES (?, ?, ?, ?)';
    db.run(query, [user_id_1, user_id_2, 'pending', fromId], function(err) {
        if (err) return res.status(500).json({ success: false, error: 'Failed to send request.' });
        res.json({ success: true });
    });
});

app.post('/api/friends/respond', (req, res) => {
    const { actionUserId, senderId, status } = req.body;
    const [user_id_1, user_id_2] = [actionUserId, senderId].sort((a, b) => a - b);
    
    let query;
    if (status === 'accepted') {
        query = 'UPDATE friends SET status = ?, action_user_id = ? WHERE user_id_1 = ? AND user_id_2 = ?';
        db.run(query, ['accepted', actionUserId, user_id_1, user_id_2], (err) => {
            if (err) return res.status(500).json({ success: false });
            res.json({ success: true });
        });
    } else { // rejected
        query = 'DELETE FROM friends WHERE user_id_1 = ? AND user_id_2 = ? AND status = ?';
        db.run(query, [user_id_1, user_id_2, 'pending'], (err) => {
            if (err) return res.status(500).json({ success: false });
            res.json({ success: true });
        });
    }
});


// --- MESSAGING ENDPOINTS ---

app.get('/api/messages/:userId1/:userId2', (req, res) => {
    const { userId1, userId2 } = req.params;
    const query = `
        SELECT * FROM messages
        WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
        ORDER BY timestamp ASC
    `;
    db.all(query, [userId1, userId2, userId2, userId1], (err, rows) => {
        if (err) return res.status(500).json([]);
        res.json(rows);
    });
});

app.post('/api/messages', (req, res) => {
    const { sender_id, receiver_id, text } = req.body;
    const query = 'INSERT INTO messages (sender_id, receiver_id, text) VALUES (?, ?, ?)';
    db.run(query, [sender_id, receiver_id, text], function(err) {
        if (err) return res.status(500).json({ success: false });
        db.get('SELECT timestamp FROM messages WHERE id = ?', [this.lastID], (err, row) => {
            res.json({ success: true, messageId: this.lastID, timestamp: row.timestamp });
        });
    });
});


// --- PFP & PINNING ENDPOINTS ---

app.post('/api/users/:id/pfp', (req, res) => {
    const { pfpDataUrl } = req.body;
    const userId = req.params.id;
    db.run('UPDATE users SET pfp = ? WHERE id = ?', [pfpDataUrl, userId], (err) => {
        if (err) return res.status(500).json({ success: false });
        res.json({ success: true });
    });
});

app.post('/api/messages/:id/pin', (req, res) => {
    const { pinned } = req.body; // should be 1 or 0
    const messageId = req.params.id;
    db.run('UPDATE messages SET pinned = ? WHERE id = ?', [pinned, messageId], (err) => {
        if (err) return res.status(500).json({ success: false });
        res.json({ success: true });
    });
});


// --- SERVE FILES ---

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../login.html'));
});

app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});

