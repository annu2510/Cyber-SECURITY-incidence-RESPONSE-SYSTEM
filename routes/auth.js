// routes/auth.js — Login, logout, session management
const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('../database/db');
const router = express.Router();

// POST /api/auth/login
router.post('/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
    }

    try {
        const [users] = await db.query(
            `SELECT u.*, r.role_name 
       FROM Users u 
       JOIN Roles r ON u.role_id = r.role_id 
       WHERE u.email = ? AND u.is_active = 1`,
            [email]
        );

        if (!users.length) {
            await db.query(
                `INSERT INTO AccessLogs (user_email, action, resource, status, ip_address)
         VALUES (?, ?, ?, ?, ?)`,
                [email, 'Failed login attempt - user not found', 'auth', 'Denied', req.ip || '0.0.0.0']
            );
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        const user = users[0];
        const match = await bcrypt.compare(password, user.password);

        if (!match) {
            await db.query(
                `INSERT INTO AccessLogs (user_id, user_email, action, resource, status, ip_address)
         VALUES (?, ?, ?, ?, ?, ?)`,
                [user.user_id, email, 'Failed login attempt - wrong password', 'auth', 'Denied', req.ip || '0.0.0.0']
            );
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        // Update last login
        await db.query('UPDATE Users SET last_login = NOW() WHERE user_id = ?', [user.user_id]);

        // Log success
        await db.query(
            `INSERT INTO AccessLogs (user_id, user_email, action, resource, status, ip_address)
       VALUES (?, ?, ?, ?, ?, ?)`,
            [user.user_id, email, 'User login successful', 'auth', 'Success', req.ip || '0.0.0.0']
        );

        // Set session
        req.session.user = {
            user_id: user.user_id,
            name: user.name,
            email: user.email,
            role_id: user.role_id,
            role_name: user.role_name,
        };

        res.json({
            message: 'Login successful',
            user: {
                user_id: user.user_id,
                name: user.name,
                email: user.email,
                role_name: user.role_name,
            },
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error during login.' });
    }
});

// POST /api/auth/register
router.post('/register', async (req, res) => {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
        return res.status(400).json({ error: 'Name, email, and password are required.' });
    }

    try {
        // Check if user exists
        const [existing] = await db.query('SELECT user_id FROM Users WHERE email = ?', [email]);
        if (existing.length > 0) {
            return res.status(400).json({ error: 'A user with this email already exists.' });
        }

        // Hash password and assign default role of Analyst (role_id: 3)
        const hash = await bcrypt.hash(password, 12);
        const [result] = await db.query(
            `INSERT INTO Users (name, email, password, role_id, is_active) VALUES (?, ?, ?, 3, 1)`,
            [name, email, hash]
        );

        // Log the registration
        await db.query(
            `INSERT INTO AccessLogs (user_id, user_email, action, resource, status, ip_address)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [result.insertId, email, 'Self-registration successful', 'auth', 'Success', req.ip || '0.0.0.0']
        );

        res.status(201).json({ message: 'Registration successful. You can now log in.' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error during registration.' });
    }
});

// POST /api/auth/forgot-password
router.post('/forgot-password', async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email is required.' });

    try {
        const [users] = await db.query('SELECT user_id FROM Users WHERE email = ?', [email]);
        if (!users.length) {
            // For security, don't reveal if email exists, just say "If an account exists, a link was sent."
            return res.json({ message: 'If an account exists with that email, a recovery link will be provided.' });
        }

        // Generate a 6-character random token for this demo
        const token = Math.random().toString(36).substring(2, 8).toUpperCase();
        // Set expiry to 1 hour from now
        await db.query(
            'UPDATE Users SET reset_token = ?, reset_expiry = DATE_ADD(NOW(), INTERVAL 1 HOUR) WHERE email = ?',
            [token, email]
        );

        // In a real app we'd email this. For our demo, we just return it so the user can test the flow!
        res.json({ 
            message: 'If an account exists with that email, a recovery link will be provided.',
            demo_token_alert: `(DEMO PURPOSE ONLY) Your reset token is: ${token}`
        });

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// POST /api/auth/reset-password
router.post('/reset-password', async (req, res) => {
    const { token, newPassword } = req.body;
    if (!token || !newPassword) return res.status(400).json({ error: 'Token and new password required.' });

    try {
        const [users] = await db.query(
            'SELECT user_id FROM Users WHERE reset_token = ? AND reset_expiry > NOW()',
            [token]
        );

        if (!users.length) {
            return res.status(400).json({ error: 'Invalid or expired reset token.' });
        }

        const hash = await bcrypt.hash(newPassword, 12);
        await db.query(
            'UPDATE Users SET password = ?, reset_token = NULL, reset_expiry = NULL WHERE user_id = ?',
            [hash, users[0].user_id]
        );

        res.json({ message: 'Password has been successfully reset! You can now log in.' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error.' });
    }
});

// POST /api/auth/logout
router.post('/logout', (req, res) => {
    const user = req.session.user;
    if (user) {
        db.query(
            `INSERT INTO AccessLogs (user_id, user_email, action, resource, status, ip_address)
       VALUES (?, ?, ?, ?, ?, ?)`,
            [user.user_id, user.email, 'User logged out', 'auth', 'Success', req.ip || '0.0.0.0']
        ).catch(() => { });
    }
    req.session.destroy();
    res.json({ message: 'Logged out successfully.' });
});

// GET /api/auth/me
router.get('/me', (req, res) => {
    if (!req.session?.user) {
        return res.status(401).json({ error: 'Not authenticated.' });
    }
    res.json({ user: req.session.user });
});

module.exports = router;
