// jshint esversion: 8
require('dotenv').config();
const fs = require('fs');
const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const { Pool } = require('pg');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const csrf = require('csurf');
const cookieParser = require('cookie-parser');
const path = require('path');

const app = express();
const saltRounds = 12;
const isProduction = process.env.NODE_ENV === 'production';

const requiredEnvVars = [
  'DB_HOST',
  'DB_PORT',
  'DB_NAME',
  'DB_USER',
  'DB_PASSWORD',
  'SESSION_SECRET'
];

for (const key of requiredEnvVars) {
  if (!process.env[key]) {
   throw new Error(`Missing required environment variable: ${key}`);
  }
}

const DB_CONFIG = {
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD
};

const SESSION_SECRET = process.env.SESSION_SECRET;
const pool = new Pool(DB_CONFIG);

// Middleware
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: false
}));
app.use(express.static(path.join(__dirname, 'public')));
app.use(cookieParser());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
   secure: isProduction,
   httpOnly: true,
   sameSite: 'lax',
   maxAge: 1000 * 60 * 60 * 24 // 1 day
  }
}));

const csrfProtection = csrf({
  cookie: {
   httpOnly: true,
   sameSite: 'lax',
   secure: isProduction
  }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many login attempts. Please try again later.'
});

// ---------- Helper functions ----------
function escapeHtml(value = '') {
  return String(value).replace(/[&<>"']/g, (char) => ({
   '&': '&amp;',
   '<': '&lt;',
   '>': '&gt;',
   '"': '&quot;',
   "'": '&#39;'
  }[char]));
}

async function hashPassword(plainPassword) {
  return await bcrypt.hash(plainPassword, saltRounds);
}

async function verifyPassword(plainPassword, storedHash) {
  return await bcrypt.compare(plainPassword, storedHash);
}

// ---------- Routes ----------

// Serve the login / register page
app.get('/', csrfProtection, (req, res) => {
  if (req.session.userId) {
    return res.redirect('/dashboard');
  }

  const template = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const csrfToken = req.csrfToken();
  const rendered = template.replace(/{{csrfToken}}/g, csrfToken);

  res.send(rendered);
});

// REGISTER – create user with hashed password
app.post('/register', csrfProtection, authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password || password.length < 8) {
      return res.status(400).send('Email required and password must be at least 8 characters');
    }

    // Check if email already exists
    const existing = await pool.query(
      'SELECT id FROM users WHERE email = $1',
      [email.toLowerCase()]
    );
    if (existing.rows.length > 0) {
      return res.status(409).send('Email already registered');
    }

    const passwordHash = await hashPassword(password);

    const result = await pool.query(
      `INSERT INTO users (email, password_hash)
       VALUES ($1, $2)
       RETURNING id, email`,
      [email.toLowerCase(), passwordHash]
    );

    // Auto-login after register (optional)
    req.session.userId = result.rows[0].id;
    req.session.email   = result.rows[0].email;

    res.redirect('/dashboard');
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).send('Registration failed');
  }
});

// LOGIN
app.post('/login', csrfProtection, authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).send('Email and password required');
    }

    const result = await pool.query(
      'SELECT id, email, password_hash FROM users WHERE email = $1',
      [email.toLowerCase()]
    );

    if (result.rows.length === 0) {
      return res.status(401).send('Invalid credentials');
    }

    const user = result.rows[0];
    const match = await verifyPassword(password, user.password_hash);

    if (!match) {
      return res.status(401).send('Invalid credentials');
    }

    // Successful login – create session
    req.session.userId = user.id;
    req.session.email   = user.email;

    res.redirect('/dashboard');
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).send('Login failed');
  }
});

// Simple protected page
app.get('/dashboard', (req, res) => {
  if (!req.session.userId) {
    return res.redirect('/');
  }
  res.send(`
    <h1>Welcome, ${escapeHtml(req.session.email || '')}</h1>
    <p>You are logged in securely.</p>
    <a href="/logout">Logout</a>
  `);
});

// LOGOUT
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});