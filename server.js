const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const path = require('node:path');
const {
  db, sha256, loadSecret, encryptChoice, audit, verifyAuditChain, parseEmails, tally, seedUsers, seedDemoData,
} = require('./db');

const PORT = Number(process.env.PORT) || 3000;
// Demo mode shows the OTP on screen because no email server is set up.
const SHOW_OTP = process.env.SHOW_OTP !== 'false';

const app = express();
app.use(express.json({ limit: '100kb' }));
app.use(
  session({
    secret: loadSecret('session'),
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 },
  })
);
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
const now = () => new Date().toISOString();
const isEmail = (s) => typeof s === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const text = (v, max = 2000) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

function fail(res, status, error) {
  return res.status(status).json({ error });
}

function currentUser(req) {
  if (!req.session.userId) return null;
  return db.prepare('SELECT id, name, email, role, verified FROM users WHERE id = ?').get(req.session.userId) || null;
}

// auth() = any logged-in user; auth('admin') = admins only, etc.
function auth(...roles) {
  return (req, res, next) => {
    const user = currentUser(req);
    if (!user) return fail(res, 401, 'Please log in.');
    if (roles.length && !roles.includes(user.role)) return fail(res, 403, 'You do not have access to this.');
    req.user = user;
    next();
  };
}

const actorOf = (user) => `${user.role}#${user.id} (${user.email})`;

function getElection(id) {
  return db.prepare('SELECT * FROM elections WHERE id = ?').get(Number(id));
}

function isEligible(election, user) {
  if (user.role !== 'voter') return true;
  const allowed = parseEmails(election.allowed_emails);
  return allowed.length === 0 || allowed.includes(user.email);
}

function canSee(election, user) {
  if (user.role === 'admin') return true;
  if (election.status === 'draft') return false;
  return isEligible(election, user);
}

function electionView(election, user) {
  const candidates = db
    .prepare('SELECT id, name, party, manifesto, photo_url FROM candidates WHERE election_id = ? ORDER BY id')
    .all(election.id);
  const hasVoted =
    user.role === 'voter' &&
    !!db.prepare('SELECT 1 FROM participation WHERE user_id = ? AND election_id = ?').get(user.id, election.id);
  return {
    id: election.id,
    title: election.title,
    description: election.description,
    status: election.status,
    createdAt: election.created_at,
    candidates,
    hasVoted,
    allowedEmails: user.role === 'admin' ? election.allowed_emails : undefined,
  };
}

function issueOtp(user) {
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  db.prepare('UPDATE users SET otp_hash = ?, otp_expires = ? WHERE id = ?').run(
    sha256(code),
    Date.now() + 10 * 60 * 1000,
    user.id
  );
  // In a real deployment this would be emailed. Here it is logged (and shown in demo mode).
  console.log(`[OTP] Verification code for ${user.email}: ${code}`);
  return code;
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => req.session.regenerate((err) => (err ? reject(err) : resolve())));
}

// ---------- live results (Server-Sent Events) ----------
const streams = new Map(); // electionId -> Set of open responses

function broadcast(electionId) {
  const listeners = streams.get(electionId);
  if (!listeners || listeners.size === 0) return;
  const payload = `data: ${JSON.stringify(tally(electionId))}\n\n`;
  for (const res of listeners) res.write(payload);
}

// ---------- auth routes ----------
app.post('/api/register', async (req, res) => {
  const name = text(req.body.name, 100);
  const email = text(req.body.email, 200).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';

  if (!name) return fail(res, 400, 'Please enter your name.');
  if (!isEmail(email)) return fail(res, 400, 'Please enter a valid email address.');
  if (password.length < 8) return fail(res, 400, 'Password must be at least 8 characters.');
  if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) {
    return fail(res, 409, 'An account with this email already exists.');
  }

  const hash = await bcrypt.hash(password, 10);
  const { lastInsertRowid } = db
    .prepare('INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(name, email, hash, 'voter', now());
  const user = { id: Number(lastInsertRowid), email, role: 'voter' };
  const code = issueOtp(user);
  audit(actorOf(user), 'register', {});

  await regenerateSession(req);
  req.session.userId = user.id;
  res.json({ ok: true, demoOtp: SHOW_OTP ? code : undefined });
});

app.post('/api/login', async (req, res) => {
  const email = text(req.body.email, 200).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    audit(`anonymous (${email || 'no email'})`, 'login_failed', {});
    return fail(res, 401, 'Wrong email or password.');
  }
  await regenerateSession(req);
  req.session.userId = user.id;
  audit(actorOf(user), 'login', {});
  res.json({ ok: true, role: user.role, verified: !!user.verified });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  const user = currentUser(req);
  res.json({ user: user ? { ...user, verified: !!user.verified } : null });
});

app.post('/api/verify', auth(), (req, res) => {
  const row = db.prepare('SELECT otp_hash, otp_expires, verified FROM users WHERE id = ?').get(req.user.id);
  if (row.verified) return res.json({ ok: true });
  const code = text(req.body.code, 10);
  if (!row.otp_hash || Date.now() > row.otp_expires) return fail(res, 400, 'This code has expired. Send a new one.');
  if (sha256(code) !== row.otp_hash) return fail(res, 400, 'That code is not correct.');

  db.prepare('UPDATE users SET verified = 1, otp_hash = NULL, otp_expires = NULL WHERE id = ?').run(req.user.id);
  audit(actorOf(req.user), 'email_verified', {});
  res.json({ ok: true });
});

app.post('/api/resend-otp', auth(), (req, res) => {
  if (req.user.verified) return res.json({ ok: true });
  const code = issueOtp(req.user);
  res.json({ ok: true, demoOtp: SHOW_OTP ? code : undefined });
});

// ---------- elections (everyone) ----------
app.get('/api/elections', auth(), (req, res) => {
  // Open elections first, then drafts, then closed; oldest first within each group.
  const all = db
    .prepare("SELECT * FROM elections ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END, id")
    .all();
  res.json({ elections: all.filter((e) => canSee(e, req.user)).map((e) => electionView(e, req.user)) });
});

app.get('/api/elections/:id', auth(), (req, res) => {
  const election = getElection(req.params.id);
  if (!election || !canSee(election, req.user)) return fail(res, 404, 'Election not found.');
  res.json({ election: electionView(election, req.user) });
});

app.post('/api/elections/:id/vote', auth('voter'), (req, res) => {
  const election = getElection(req.params.id);
  if (!election || !canSee(election, req.user)) return fail(res, 404, 'Election not found.');
  if (!req.user.verified) return fail(res, 403, 'Verify your email before voting.');
  if (election.status !== 'open') return fail(res, 400, 'This election is not open for voting.');

  const candidateId = Number(req.body.candidateId);
  const candidate = db
    .prepare('SELECT id FROM candidates WHERE id = ? AND election_id = ?')
    .get(candidateId, election.id);
  if (!candidate) return fail(res, 400, 'Please choose a candidate.');

  if (db.prepare('SELECT 1 FROM participation WHERE user_id = ? AND election_id = ?').get(req.user.id, election.id)) {
    return fail(res, 409, 'You have already voted in this election.');
  }

  const receipt = crypto.randomBytes(6).toString('hex').toUpperCase().match(/.{4}/g).join('-');
  db.exec('BEGIN');
  try {
    db.prepare('INSERT INTO participation (user_id, election_id, voted_at) VALUES (?, ?, ?)').run(
      req.user.id,
      election.id,
      now()
    );
    db.prepare('INSERT INTO ballots (election_id, encrypted_choice, receipt) VALUES (?, ?, ?)').run(
      election.id,
      encryptChoice(candidate.id),
      receipt
    );
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    if (String(err.message).includes('UNIQUE')) return fail(res, 409, 'You have already voted in this election.');
    throw err;
  }

  // The audit log records THAT the voter voted, never WHO they voted for.
  audit(actorOf(req.user), 'vote_cast', { electionId: election.id });
  broadcast(election.id);
  res.json({ ok: true, receipt });
});

app.get('/api/receipts/:code', auth(), (req, res) => {
  const row = db
    .prepare('SELECT b.election_id, e.title FROM ballots b JOIN elections e ON e.id = b.election_id WHERE b.receipt = ?')
    .get(text(req.params.code, 20).toUpperCase());
  res.json(row ? { found: true, electionId: row.election_id, electionTitle: row.title } : { found: false });
});

app.get('/api/elections/:id/results', auth(), (req, res) => {
  const election = getElection(req.params.id);
  if (!election || !canSee(election, req.user)) return fail(res, 404, 'Election not found.');
  res.json(tally(election.id));
});

app.get('/api/elections/:id/stream', auth(), (req, res) => {
  const election = getElection(req.params.id);
  if (!election || !canSee(election, req.user)) return fail(res, 404, 'Election not found.');

  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.flushHeaders();
  res.write(`data: ${JSON.stringify(tally(election.id))}\n\n`);

  if (!streams.has(election.id)) streams.set(election.id, new Set());
  streams.get(election.id).add(res);
  const heartbeat = setInterval(() => res.write(': ping\n\n'), 25000);
  req.on('close', () => {
    clearInterval(heartbeat);
    streams.get(election.id).delete(res);
  });
});

// ---------- admin ----------
app.post('/api/admin/elections', auth('admin'), (req, res) => {
  const title = text(req.body.title, 150);
  if (!title) return fail(res, 400, 'Please enter a title.');
  const description = text(req.body.description);
  const allowedEmails = parseEmails(text(req.body.allowedEmails, 20000)).join('\n');
  const { lastInsertRowid } = db
    .prepare('INSERT INTO elections (title, description, allowed_emails, created_at) VALUES (?, ?, ?, ?)')
    .run(title, description, allowedEmails, now());
  audit(actorOf(req.user), 'election_created', { electionId: Number(lastInsertRowid), title });
  res.json({ ok: true, id: Number(lastInsertRowid) });
});

app.post('/api/admin/elections/:id/status', auth('admin'), (req, res) => {
  const election = getElection(req.params.id);
  if (!election) return fail(res, 404, 'Election not found.');
  const next = req.body.status;
  const allowed = { draft: 'open', open: 'closed' };
  if (allowed[election.status] !== next) {
    return fail(res, 400, `A ${election.status} election cannot be changed to ${next}.`);
  }
  if (next === 'open') {
    const { n } = db.prepare('SELECT COUNT(*) AS n FROM candidates WHERE election_id = ?').get(election.id);
    if (n < 2) return fail(res, 400, 'Add at least two candidates before opening the election.');
  }
  db.prepare('UPDATE elections SET status = ? WHERE id = ?').run(next, election.id);
  audit(actorOf(req.user), `election_${next === 'open' ? 'opened' : 'closed'}`, { electionId: election.id });
  broadcast(election.id);
  res.json({ ok: true });
});

app.delete('/api/admin/elections/:id', auth('admin'), (req, res) => {
  const election = getElection(req.params.id);
  if (!election) return fail(res, 404, 'Election not found.');
  if (election.status !== 'draft') return fail(res, 400, 'Only draft elections can be deleted.');
  db.prepare('DELETE FROM elections WHERE id = ?').run(election.id);
  audit(actorOf(req.user), 'election_deleted', { electionId: election.id, title: election.title });
  res.json({ ok: true });
});

app.post('/api/admin/elections/:id/candidates', auth('admin'), (req, res) => {
  const election = getElection(req.params.id);
  if (!election) return fail(res, 404, 'Election not found.');
  if (election.status !== 'draft') return fail(res, 400, 'Candidates can only be changed while the election is a draft.');
  const name = text(req.body.name, 100);
  if (!name) return fail(res, 400, 'Please enter the candidate name.');
  const photoUrl = text(req.body.photoUrl, 500);
  if (photoUrl && !/^https?:\/\//i.test(photoUrl)) return fail(res, 400, 'Photo URL must start with http:// or https://');

  const { lastInsertRowid } = db
    .prepare('INSERT INTO candidates (election_id, name, party, manifesto, photo_url) VALUES (?, ?, ?, ?, ?)')
    .run(election.id, name, text(req.body.party, 100), text(req.body.manifesto), photoUrl);
  audit(actorOf(req.user), 'candidate_added', { electionId: election.id, candidateId: Number(lastInsertRowid), name });
  res.json({ ok: true });
});

app.delete('/api/admin/candidates/:id', auth('admin'), (req, res) => {
  const candidate = db.prepare('SELECT * FROM candidates WHERE id = ?').get(Number(req.params.id));
  if (!candidate) return fail(res, 404, 'Candidate not found.');
  if (getElection(candidate.election_id).status !== 'draft') {
    return fail(res, 400, 'Candidates can only be changed while the election is a draft.');
  }
  db.prepare('DELETE FROM candidates WHERE id = ?').run(candidate.id);
  audit(actorOf(req.user), 'candidate_removed', { electionId: candidate.election_id, name: candidate.name });
  res.json({ ok: true });
});

app.get('/api/admin/users', auth('admin'), (req, res) => {
  const users = db.prepare('SELECT id, name, email, role, verified, created_at FROM users ORDER BY id').all();
  res.json({ users });
});

app.post('/api/admin/users/:id/role', auth('admin'), (req, res) => {
  const role = req.body.role;
  if (!['voter', 'observer'].includes(role)) return fail(res, 400, 'Role must be voter or observer.');
  const user = db.prepare('SELECT id, role, email FROM users WHERE id = ?').get(Number(req.params.id));
  if (!user) return fail(res, 404, 'User not found.');
  if (user.role === 'admin') return fail(res, 400, 'Admin roles cannot be changed here.');
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, user.id);
  audit(actorOf(req.user), 'role_changed', { userId: user.id, email: user.email, from: user.role, to: role });
  res.json({ ok: true });
});

// ---------- audit (admins + observers) ----------
app.get('/api/audit', auth('admin', 'observer'), (req, res) => {
  const entries = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 500').all();
  res.json({ chain: verifyAuditChain(), entries });
});

// ---------- errors ----------
app.use('/api', (req, res) => fail(res, 404, 'Not found.'));
app.use((err, req, res, next) => {
  console.error(err);
  fail(res, 500, 'Something went wrong on the server.');
});

seedUsers();
seedDemoData();
app.listen(PORT, () => console.log(`Online Voting System running at http://localhost:${PORT}`));
