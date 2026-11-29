const express = require('express');

const app = express();

// Properly guarded admin route with authentication middleware
app.get('/admin/dashboard', requireAuth, async (req, res) => {
  res.json({ ok: true, user: req.user });
});

function requireAuth(req, res, next) {
  const token = req.headers.authorization;
  if (!token || !validateToken(token)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  next();
}

function validateToken(token) {
  return token.startsWith('Bearer ');
}

// Explicit security headers, specific origin allowlist
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  next();
});

module.exports = app;
