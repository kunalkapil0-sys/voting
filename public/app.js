// Shared helpers used by every page.

async function api(path, options = {}) {
  const res = await fetch(path, {
    method: options.method || 'GET',
    headers: options.body ? { 'Content-Type': 'application/json' } : {},
    body: options.body ? JSON.stringify(options.body) : undefined,
    credentials: 'same-origin',
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Something went wrong.');
  return data;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
}

function param(name) {
  return new URLSearchParams(location.search).get(name);
}

function showMsg(el, text, type = 'err') {
  el.className = `msg ${type}`;
  el.textContent = text;
}

function avatar(c) {
  if (c.photo_url) return `<img class="avatar" src="${esc(c.photo_url)}" alt="Photo of ${esc(c.name)}">`;
  const initials = c.name.split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase();
  return `<span class="avatar" aria-hidden="true">${esc(initials)}</span>`;
}

function statusBadge(status) {
  return `<span class="badge ${esc(status)}">${esc(status)}</span>`;
}

// Loads the logged-in user, draws the top bar, and sends people who
// are not allowed on this page somewhere else.
async function loadUser(allowedRoles) {
  let user = null;
  try {
    ({ user } = await api('/api/me'));
  } catch {}
  if (!user) {
    location.href = '/';
    return new Promise(() => {});
  }
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    location.href = '/elections.html';
    return new Promise(() => {});
  }
  renderNav(user);
  return user;
}

function renderNav(user) {
  const links = [['/elections.html', 'Elections']];
  if (user.role === 'admin') links.push(['/admin.html', 'Admin panel']);
  if (user.role === 'admin' || user.role === 'observer') links.push(['/audit.html', 'Audit log']);
  if (user.role === 'voter' && !user.verified) links.push(['/verify.html', 'Verify email']);

  const nav = document.getElementById('nav');
  nav.innerHTML =
    links
      .map(([href, label]) => `<a href="${href}"${location.pathname === href ? ' aria-current="page"' : ''}>${label}</a>`)
      .join('') +
    `<span class="who">${esc(user.name)} · ${esc(user.role)}</span>` +
    '<button type="button" id="logout">Log out</button>';

  document.getElementById('logout').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' });
    location.href = '/';
  });
}
