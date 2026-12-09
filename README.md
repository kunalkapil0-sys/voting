# Online Voting System

A simple and secure web voting platform. Registered voters cast one vote per election, admins run elections, and observers watch results and the audit log.

**Stack:** HTML, CSS and plain JavaScript (frontend) · Node.js and Express (backend) · SQLite database (built into Node, nothing to install).

## How to run

You need **Node.js 22.13 or newer** (free from https://nodejs.org).

**Easiest way:** double-click **`start.command`** (Mac) or **`start.bat`** (Windows). It installs the packages the first time, starts the server and opens the browser. Keep that window open while you use the site; close it to stop.

On Mac, if it says the file can't be opened, right-click it → **Open** → **Open**.

**Or from Terminal:**

```bash
npm install
npm start
```

Then open **http://localhost:3000**.

### Demo accounts (created on first run)

| Role     | Email               | Password        |
|----------|---------------------|-----------------|
| Admin    | admin@vote.local    | admin12345      |
| Observer | observer@vote.local | observer12345   |

Voters sign up themselves on the **Register** tab.

### Demo elections and voters

On the first start (when there are no elections yet), the app loads sample data:

| Election | Status | What it shows |
|---|---|---|
| Student Council President 2026 | Open | 4 candidates, 7 votes already cast |
| Best Campus Fest Theme | Open | 3 candidates, 4 votes so far |
| Class Representative – CSE Year 3 | Open | Restricted voter pool: only `voter1`–`voter6` can see it and vote |
| Sports Captain 2025 | Closed | Final results with a winner |
| New Canteen Menu Poll | Draft | Only the admin can see it. Add candidates and open it from the Admin panel. |

There are **12 demo voters**, `voter1@demo.local` to `voter12@demo.local`, all with the password `demo12345`. They're already verified. Voters 1–7 have voted in the president election, so log in as **voter8 to voter12** to cast a vote there yourself. `voter12` hasn't voted in anything yet.

To wipe everything and reload the demo data:

```bash
npm run reset
npm start
```

To start with no demo data at all, run `SEED_DEMO=false npm start` on a fresh database.

> Change the admin login before any real use: set `ADMIN_EMAIL` and `ADMIN_PASSWORD` before the first start.

## Try it in 2 minutes

1. Log in as **admin**, then open **Admin panel**. Create an election, add at least 2 candidates, and click **Open voting**.
2. Log out. **Register** a new voter. The 6-digit verification code shows on screen (demo mode) and in the server console. Enter it.
3. Click **Vote now**, pick a candidate and submit. You get a **receipt code**.
4. Open **Live results** in another window and vote with a second voter account: the bars update on their own.
5. Log in as **observer** or admin and open **Audit log** to see every action and the tamper check.

## Features

| Requirement from the brief | How it's done |
|---|---|
| Voter registration and login | Email and password. Passwords are hashed with bcrypt. |
| OTP / email verification | A 6-digit code, valid for 10 minutes, must be entered before voting. |
| Admin panel | Create and delete elections, add and remove candidates, open and close voting, manage user roles. |
| Role-based access | `voter`, `admin` and `observer`, checked on every API route. |
| Duplicate vote prevention | One row per voter per election, enforced by a database primary key. A second vote is rejected. |
| Encrypted votes | Each ballot's choice is stored encrypted with AES-256-GCM. |
| Secret ballot | "Who voted" and "what was voted" live in separate tables with no link between them. |
| Real-time results | Server-Sent Events push new counts to the results page right after each vote. Shows totals, turnout and a bar chart. |
| Candidate profiles | Name, party, manifesto and photo (by URL), or initials if there is no photo. |
| Multi-election support | Many elections can run at once. Each can have its own voter pool (a list of allowed emails). |
| Audit trail | Every login, vote, admin action and role change is logged in a hash-chained log. Editing or deleting any row is detected. |
| Vote receipts | Voters can check their ballot was counted without revealing their choice. |
| Accessibility | Labels on every field, keyboard focus outlines, a skip link, `aria-live` updates and good colour contrast. |
| Mobile responsive | The layout adapts to phones, tablets and desktops. |

**Election lifecycle:** `draft` (candidates can be edited) → `open` (voting allowed) → `closed` (final results).

## Project structure

```
server.js        Express server and all API routes
db.js            Database tables, ballot encryption, audit log, vote counting
public/
  index.html     Log in / register
  verify.html    Email verification code
  elections.html List of elections and receipt checker
  election.html  Ballot page (voters)
  results.html   Live results dashboard
  admin.html     Admin panel
  audit.html     Audit log (admins and observers)
  app.js         Shared frontend helpers
  style.css      Styles
data/            Created on first run: database and secret keys (do not share)
```

## Settings (optional environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | Port the server listens on |
| `SEED_DEMO` | `true` | Loads the demo elections and voters on first start |
| `SHOW_OTP` | `true` | Shows the verification code on screen. Set to `false` once real email sending is added. |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | see above | Login for the first admin account |
| `SESSION_SECRET` / `BALLOT_SECRET` | auto-generated | Keys for login sessions and ballot encryption. Saved in `data/` if not set. |

To start over with an empty database, stop the server and delete the `data/` folder.

## Notes and limits

- **Email:** no email server is set up, so codes are printed in the console and shown on screen. To send real email, add a mail library such as `nodemailer` in `issueOtp()` in `server.js` and set `SHOW_OTP=false`.
- **Database:** SQLite keeps the project easy to run. To use MySQL instead, swap the `db.prepare(...)` calls for the `mysql2` package. The SQL is nearly the same.
- **HTTPS:** votes are encrypted in the database. To encrypt them in transit too, run the app behind HTTPS (for example, a reverse proxy) when deployed.
- Payments, two-factor login and ID uploads from the end of the brief were left out on purpose, to keep the project simple.
