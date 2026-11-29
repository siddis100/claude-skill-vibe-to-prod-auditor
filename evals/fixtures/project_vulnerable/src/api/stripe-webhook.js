// Stripe webhook handler - no signature verification
const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();

// CRITICAL: no signature verification, CORS wildcard with credentials
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  next();
});

// HIGH: admin route with no auth
app.get('/admin/users', (req, res) => {
  res.json({ users: [{ id: 1, email: 'admin@corp.com' }] });
});

// HIGH: webhook without signature check
app.post('/webhooks/stripe', async (req, res) => {
  const event = req.body;
  if (event.type === 'invoice.payment_succeeded') {
    // grant access - no sig check
    res.send('ok');
  }
});

module.exports = app;
