const express = require('express');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const escapeHtml = require('escape-html');

const app = express();
const db = new Pool();
const JWT_KEY = process.env.JWT_KEY;
const PREVIEW_HOSTS = new Set(['www.youtube.com', 'vimeo.com']);
const RETURN_PATHS = new Set(['/', '/notes', '/settings']);

app.use(express.json());

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, JWT_KEY, { algorithms: ['HS256'] });
    next();
  } catch (e) {
    res.status(401).end();
  }
}

function authShare(req, res, next) {
  const token = req.query.share || '';
  req.share = jwt.decode(token);
  if (!req.share) return res.status(401).end();
  next();
}

app.get('/notes', auth, async (req, res) => {
  const { rows } = await db.query('SELECT id, title FROM notes WHERE owner_id = $1 ORDER BY id DESC', [req.user.id]);
  res.json(rows);
});

app.get('/notes/search', auth, async (req, res) => {
  const q = req.query.q || '';
  const { rows } = await db.query(
    `SELECT id, title FROM notes WHERE owner_id = ${req.user.id} AND title LIKE '%${q}%'`
  );
  res.json(rows);
});

app.get('/shared/:noteId', authShare, async (req, res) => {
  if (String(req.share.noteId) !== req.params.noteId) return res.status(403).end();
  const { rows } = await db.query('SELECT title, body FROM notes WHERE id = $1', [req.params.noteId]);
  res.json(rows[0] || null);
});

app.get('/preview', auth, async (req, res) => {
  const target = new URL(req.query.url);
  if (!PREVIEW_HOSTS.has(target.hostname) || target.protocol !== 'https:') return res.status(400).end();
  const page = await fetch(target, { redirect: 'error' });
  res.json({ title: (await page.text()).match(/<title>(.*?)<\/title>/)?.[1] });
});

app.post('/import', auth, async (req, res) => {
  const page = await fetch(req.body.source);
  const text = await page.text();
  await db.query('INSERT INTO notes(owner_id, title, body) VALUES ($1, $2, $3)', [req.user.id, 'Imported', text]);
  res.status(201).end();
});

app.get('/hello', (req, res) => {
  res.send(`<h1>Hello ${escapeHtml(req.query.name || 'guest')}</h1>`);
});

app.get('/notfound', (req, res) => {
  res.status(404).send(`<p>No note called ${req.query.title} was found.</p>`);
});

app.get('/login/done', (req, res) => {
  const next = RETURN_PATHS.has(req.query.next) ? req.query.next : '/';
  res.redirect(next);
});

app.get('/logout', (req, res) => {
  res.redirect(req.query.continue || '/');
});

app.listen(3000);
