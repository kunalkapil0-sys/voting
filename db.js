// Database, encryption and audit-log helpers.
// Uses Node's built-in SQLite (node:sqlite), so no database server is needed.
const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');

const dataDir = path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });

const db = new DatabaseSync(path.join(dataDir, 'voting.db'));
db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'voter' CHECK (role IN ('voter','admin','observer')),
  verified      INTEGER NOT NULL DEFAULT 0,
  otp_hash      TEXT,
  otp_expires   INTEGER,
  created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS elections (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  title          TEXT NOT NULL,
  description    TEXT NOT NULL DEFAULT '',
  status         TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','open','closed')),
  allowed_emails TEXT NOT NULL DEFAULT '',
  created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS candidates (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  election_id INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  party       TEXT NOT NULL DEFAULT '',
  manifesto   TEXT NOT NULL DEFAULT '',
  photo_url   TEXT NOT NULL DEFAULT ''
);

-- Who has voted (one row per voter per election). Not linked to the choice.
CREATE TABLE IF NOT EXISTS participation (
  user_id     INTEGER NOT NULL REFERENCES users(id),
  election_id INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
  voted_at    TEXT NOT NULL,
  PRIMARY KEY (user_id, election_id)
);

-- The secret ballots: encrypted choice + receipt code. No voter id, no timestamp.
CREATE TABLE IF NOT EXISTS ballots (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  election_id      INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
  encrypted_choice TEXT NOT NULL,
  receipt          TEXT NOT NULL UNIQUE
);

-- Hash-chained audit log: each row's hash covers the previous row's hash,
-- so editing or deleting any row breaks the chain.
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  details    TEXT NOT NULL,
  created_at TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);
`);

const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');

// Secrets are read from env vars, or generated once and kept in data/.
function loadSecret(name) {
  const envValue = process.env[`${name.toUpperCase()}_SECRET`];
  if (envValue) return envValue;
  const file = path.join(dataDir, `${name}.key`);
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  }
  return fs.readFileSync(file, 'utf8').trim();
}

// ---- Ballot encryption (AES-256-GCM) ----
const ballotKey = Buffer.from(sha256(loadSecret('ballot')), 'hex');

function encryptChoice(candidateId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ballotKey, iv);
  const data = Buffer.concat([cipher.update(String(candidateId), 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('hex')).join(':');
}

function decryptChoice(stored) {
  const [iv, tag, data] = stored.split(':').map((h) => Buffer.from(h, 'hex'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', ballotKey, iv);
  decipher.setAuthTag(tag);
  return Number(Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8'));
}

// ---- Audit log ----
function audit(actor, action, details = {}) {
  const last = db.prepare('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1').get();
  const prevHash = last ? last.hash : 'GENESIS';
  const createdAt = new Date().toISOString();
  const detailsText = JSON.stringify(details);
  const hash = sha256([prevHash, actor, action, detailsText, createdAt].join('|'));
  db.prepare(
    'INSERT INTO audit_log (actor, action, details, created_at, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(actor, action, detailsText, createdAt, prevHash, hash);
}

function verifyAuditChain() {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id').all();
  let prevHash = 'GENESIS';
  for (const row of rows) {
    const expected = sha256([prevHash, row.actor, row.action, row.details, row.created_at].join('|'));
    if (row.prev_hash !== prevHash || row.hash !== expected) {
      return { valid: false, brokenAt: row.id, entries: rows.length };
    }
    prevHash = row.hash;
  }
  return { valid: true, brokenAt: null, entries: rows.length };
}

// ---- Results ----
function parseEmails(text) {
  return (text || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function tally(electionId) {
  const election = db.prepare('SELECT * FROM elections WHERE id = ?').get(electionId);
  if (!election) return null;

  const candidates = db
    .prepare('SELECT id, name, party, photo_url FROM candidates WHERE election_id = ? ORDER BY id')
    .all(electionId)
    .map((c) => ({ ...c, votes: 0 }));
  const byId = new Map(candidates.map((c) => [c.id, c]));

  const ballots = db.prepare('SELECT encrypted_choice FROM ballots WHERE election_id = ?').all(electionId);
  for (const b of ballots) {
    const candidate = byId.get(decryptChoice(b.encrypted_choice));
    if (candidate) candidate.votes += 1;
  }

  const allowed = parseEmails(election.allowed_emails);
  const voters = db.prepare("SELECT email FROM users WHERE role = 'voter' AND verified = 1").all();
  const eligible = allowed.length ? voters.filter((v) => allowed.includes(v.email)).length : voters.length;

  return {
    electionId: election.id,
    title: election.title,
    status: election.status,
    totalVotes: ballots.length,
    eligibleVoters: eligible,
    candidates,
    updatedAt: new Date().toISOString(),
  };
}

// ---- First-run demo accounts ----
function seedUsers() {
  const hasAdmin = db.prepare("SELECT 1 FROM users WHERE role = 'admin'").get();
  if (hasAdmin) return;
  const accounts = [
    ['Election Admin', process.env.ADMIN_EMAIL || 'admin@vote.local', process.env.ADMIN_PASSWORD || 'admin12345', 'admin'],
    ['Election Observer', 'observer@vote.local', 'observer12345', 'observer'],
  ];
  const insert = db.prepare(
    'INSERT OR IGNORE INTO users (name, email, password_hash, role, verified, created_at) VALUES (?, ?, ?, ?, 1, ?)'
  );
  for (const [name, email, password, role] of accounts) {
    insert.run(name, email, bcrypt.hashSync(password, 10), role, new Date().toISOString());
    console.log(`Created ${role} account: ${email}`);
  }
  audit('system', 'seed_accounts', { accounts: accounts.map((a) => a[1]) });
}

// ---- First-run demo elections (skipped if any election exists, or SEED_DEMO=false) ----
const DEMO_PASSWORD = 'demo12345';
const DEMO_VOTERS = [
  'Aarav Mehta', 'Diya Patel', 'Kabir Singh', 'Meera Nair', 'Rohan Gupta', 'Sara Khan',
  'Vikram Rao', 'Ishita Das', 'Arjun Reddy', 'Neha Joshi', 'Tanvi Kulkarni', 'Yash Malhotra',
];
const demoEmail = (i) => `voter${i + 1}@demo.local`;

const DEMO_ELECTIONS = [
  {
    title: 'Student Council President 2026',
    description: 'Elect the president who will represent all students for the 2026–27 academic year.',
    status: 'open',
    candidates: [
      ['Priya Sharma', 'Unity Party', 'Longer library hours, more student clubs, and a monthly open forum with the dean.'],
      ['Rahul Verma', 'Progress Group', 'Fast campus-wide Wi-Fi, a mental-health help desk, and better hostel food.'],
      ['Ananya Iyer', 'Independent', 'A transparent student budget published every term, and cheaper canteen prices.'],
      ['Dev Kapoor', 'Green Campus', 'Solar panels on the main block, zero-plastic canteen, and more cycle stands.'],
    ],
    // How many of the demo voters (in order) already voted, and for which candidate (index).
    votes: [0, 1, 0, 2, 0, 1, 3],
  },
  {
    title: 'Best Campus Fest Theme',
    description: "Pick the theme for this year's annual cultural fest.",
    status: 'open',
    candidates: [
      ['Retro 80s', '', 'Neon lights, synthwave music, and an arcade-games zone.'],
      ['Space Odyssey', '', 'Planetarium shows, galaxy decor, and a rocket-launch opening act.'],
      ['Bollywood Nights', '', 'Classic film songs, dance battles, and a costume parade.'],
    ],
    votes: [2, 1, 2, 0],
  },
  {
    title: 'Class Representative – CSE Year 3',
    description: 'Only students of CSE Year 3 can vote in this election (restricted voter pool).',
    status: 'open',
    allowedVoters: [0, 1, 2, 3, 4, 5],
    candidates: [
      ['Sneha Pillai', 'CSE-3A', 'Regular doubt-clearing sessions and shared notes for every subject.'],
      ['Aditya Bose', 'CSE-3B', 'More hackathons, coding contests, and industry guest lectures.'],
    ],
    votes: [1, 0],
  },
  {
    title: 'Sports Captain 2025',
    description: 'Last year’s election for the college sports captain. Voting is over.',
    status: 'closed',
    candidates: [
      ['Karan Thakur', 'Cricket', 'New practice nets and an inter-college tournament.'],
      ['Riya Fernandes', 'Basketball', 'Floodlights for the courts and a women’s league.'],
      ['Manav Chawla', 'Football', 'A proper turf ground and weekend coaching camps.'],
    ],
    votes: [1, 1, 0, 1, 2, 1, 0, 1, 2, 1],
  },
  {
    title: 'New Canteen Menu Poll',
    description: 'Draft: candidates are still being added. Not visible to voters yet.',
    status: 'draft',
    candidates: [
      ['South Indian Thali', '', 'Dosa, idli, sambar and chutney every weekday.'],
      ['Healthy Bowls', '', 'Salads, grain bowls and fresh juices.'],
    ],
    votes: [],
  },
];

function seedDemoData() {
  if (process.env.SEED_DEMO === 'false') return;
  if (db.prepare('SELECT 1 FROM elections LIMIT 1').get()) return;

  const stamp = new Date().toISOString();
  const passwordHash = bcrypt.hashSync(DEMO_PASSWORD, 10);
  const addUser = db.prepare(
    "INSERT OR IGNORE INTO users (name, email, password_hash, role, verified, created_at) VALUES (?, ?, ?, 'voter', 1, ?)"
  );
  DEMO_VOTERS.forEach((name, i) => addUser.run(name, demoEmail(i), passwordHash, stamp));
  const voterIds = DEMO_VOTERS.map((_, i) => db.prepare('SELECT id FROM users WHERE email = ?').get(demoEmail(i)).id);

  const addElection = db.prepare(
    'INSERT INTO elections (title, description, status, allowed_emails, created_at) VALUES (?, ?, ?, ?, ?)'
  );
  const addCandidate = db.prepare(
    'INSERT INTO candidates (election_id, name, party, manifesto) VALUES (?, ?, ?, ?)'
  );
  const addParticipation = db.prepare('INSERT INTO participation (user_id, election_id, voted_at) VALUES (?, ?, ?)');
  const addBallot = db.prepare('INSERT INTO ballots (election_id, encrypted_choice, receipt) VALUES (?, ?, ?)');

  db.exec('BEGIN');
  try {
    for (const e of DEMO_ELECTIONS) {
      const allowed = (e.allowedVoters || []).map(demoEmail).join('\n');
      const electionId = Number(addElection.run(e.title, e.description, e.status, allowed, stamp).lastInsertRowid);
      const candidateIds = e.candidates.map(([name, party, manifesto]) =>
        Number(addCandidate.run(electionId, name, party, manifesto).lastInsertRowid)
      );
      const pool = e.allowedVoters || DEMO_VOTERS.map((_, i) => i);
      e.votes.forEach((choice, n) => {
        addParticipation.run(voterIds[pool[n]], electionId, stamp);
        const receipt = crypto.randomBytes(6).toString('hex').toUpperCase().match(/.{4}/g).join('-');
        addBallot.run(electionId, encryptChoice(candidateIds[choice]), receipt);
      });
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  audit('system', 'seed_demo_data', { elections: DEMO_ELECTIONS.length, voters: DEMO_VOTERS.length });
  console.log(`Loaded ${DEMO_ELECTIONS.length} demo elections and ${DEMO_VOTERS.length} demo voters (password: ${DEMO_PASSWORD}).`);
}

module.exports = {
  seedDemoData,
  db,
  sha256,
  loadSecret,
  encryptChoice,
  audit,
  verifyAuditChain,
  parseEmails,
  tally,
  seedUsers,
};
