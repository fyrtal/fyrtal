// Fyrtal console.
//
// A client of the same API everything else uses. No framework and no build
// step: this file is served as it is. Text from the server is only ever put
// into the page as text, never as markup.

import * as SpecEdit from '/specedit.js';

const root = document.getElementById('app');
const TOKEN_KEY = 'fyrtal-token';
const session = { token: sessionStorage.getItem(TOKEN_KEY), me: null };
let stopView = () => {};
let renderSeq = 0;

// Light unless the person chose dark. `theme.js` has already put the choice on the
// page before it was drawn; here it is only changed.
const THEME_KEY = 'fyrtal-theme';
const THEME_EVENT = 'fyrtal-theme';
const isDark = () => document.documentElement.classList.contains('dark');
function setTheme(dark) {
  document.documentElement.classList.toggle('dark', dark);
  try { localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light'); } catch { /* not kept */ }
  const bar = document.querySelector('meta[name="theme-color"]');
  if (bar) bar.content = dark ? '#0a0a0a' : '#ffffff';
  document.dispatchEvent(new Event(THEME_EVENT));
}

function safeDecode(text) {
  try { return decodeURIComponent(text); } catch { return text; }
}

function safeCheckoutUrl(url) {
  if (typeof url !== 'string') return null;
  try {
    const parsed = new URL(url, location.origin);
    if (parsed.protocol === 'https:') return parsed.href;
    if (parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)) return parsed.href;
  } catch { /* invalid URL */ }
  return null;
}

// ---------- small helpers ----------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  append(el, children);
  return el;
}

function s(tag, attrs, ...children) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  setAttrs(el, attrs);
  append(el, children);
  return el;
}

function setAttrs(el, attrs) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key === 'class') el.setAttribute('class', value);
    else if (key === 'value') el.value = value;
    else if (value === true) el.setAttribute(key, '');
    else el.setAttribute(key, value);
  }
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

// The sidebar: how wide the person made it, and whether they folded it down to its
// icons. Kept in the browser, and put on every shell that is drawn.
const SIDEBAR_KEY = 'fyrtal-sidebar';
const SIDEBAR = { min: 200, max: 420, fold: 120 };
const sidebar = { width: 256, collapsed: false };
try {
  const kept = JSON.parse(localStorage.getItem(SIDEBAR_KEY)) || {};
  if (Number.isFinite(kept.width)) sidebar.width = Math.min(SIDEBAR.max, Math.max(SIDEBAR.min, kept.width));
  sidebar.collapsed = kept.collapsed === true;
} catch { /* the defaults do */ }
const narrowScreen = () => matchMedia('(max-width: 860px)').matches;
function applySidebar(el, keep) {
  el.style.setProperty('--sidebar-w', `${sidebar.width}px`);
  el.classList.toggle('sidebar-collapsed', sidebar.collapsed);
  const toggle = el.querySelector('.sidebar-toggle');
  if (toggle) toggle.setAttribute('aria-expanded', sidebar.collapsed ? 'false' : 'true');
  if (keep) { try { localStorage.setItem(SIDEBAR_KEY, JSON.stringify(sidebar)); } catch { /* not kept */ } }
}
// Folds the sidebar or opens it again. On a narrow screen, where it lies over the
// page instead, brings it out or puts it away.
function toggleSidebar() {
  const el = document.querySelector('.shell');
  if (!el) return;
  if (narrowScreen()) { el.classList.toggle('sidebar-open'); return; }
  sidebar.collapsed = !sidebar.collapsed;
  applySidebar(el, true);
}
// The sidebar's right edge: dragged, it sets the width, and folds the sidebar when
// pulled most of the way in; clicked, it folds or opens it.
function sidebarRail() {
  const rail = h('div', { class: 'sidebar-rail', title: 'Drag to resize · click to fold (⌘B)' });
  rail.addEventListener('pointerdown', (event) => {
    if (event.button !== 0) return;
    const el = rail.closest('.shell');
    event.preventDefault();
    rail.setPointerCapture(event.pointerId);
    const from = event.clientX;
    let moved = false;
    const move = (e) => {
      if (!moved && Math.abs(e.clientX - from) < 4) return;
      moved = true;
      el.classList.add('sidebar-resizing');
      sidebar.collapsed = e.clientX < SIDEBAR.fold;
      if (!sidebar.collapsed) sidebar.width = Math.round(Math.min(SIDEBAR.max, Math.max(SIDEBAR.min, e.clientX)));
      applySidebar(el, false);
    };
    const done = (e) => {
      rail.removeEventListener('pointermove', move);
      rail.removeEventListener('pointerup', done);
      rail.removeEventListener('pointercancel', done);
      el.classList.remove('sidebar-resizing');
      const cancelled = e.type === 'pointercancel';
      if (!moved && !cancelled) sidebar.collapsed = !sidebar.collapsed;
      if (moved || !cancelled) applySidebar(el, true);
    };
    rail.addEventListener('pointermove', move);
    rail.addEventListener('pointerup', done);
    rail.addEventListener('pointercancel', done);
  });
  return rail;
}
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'b') {
    if (!document.querySelector('.shell')) return;
    event.preventDefault();
    toggleSidebar();
  }
});

// What a database's engine is called. For SQLite the version is that of libSQL's server.
const ENGINE_NAMES = { postgres: 'PostgreSQL', redis: 'Redis', sqlite: 'libSQL server' };

// Line icons, drawn on a 24 by 24 grid in the manner of Lucide.
const ICONS = {
  projects: [['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1 }], ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1 }], ['rect', { x: 14, y: 14, width: 7, height: 7, rx: 1 }], ['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1 }]],
  organization: [['path', { d: 'M20 7h-9M14 17H5' }], ['circle', { cx: 17, cy: 17, r: 3 }], ['circle', { cx: 7, cy: 7, r: 3 }]],
  support: [['circle', { cx: 12, cy: 12, r: 10 }], ['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'm4.93 4.93 4.24 4.24M14.83 9.17l4.24-4.24M14.83 14.83l4.24 4.24M9.17 14.83l-4.24 4.24' }]],
  organizations: [['rect', { x: 4, y: 2, width: 16, height: 20, rx: 2 }], ['path', { d: 'M9 22v-4h6v4M8 6h.01M16 6h.01M12 6h.01M12 10h.01M12 14h.01M16 10h.01M16 14h.01M8 10h.01M8 14h.01' }]],
  invoices: [['path', { d: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7ZM14 2v4a2 2 0 0 0 2 2h4M10 9H8M16 13H8M16 17H8' }]],
  volumes: [['ellipse', { cx: 12, cy: 5, rx: 9, ry: 3 }], ['path', { d: 'M3 5v14a9 3 0 0 0 18 0V5M3 12a9 3 0 0 0 18 0' }]],
  zones: [['circle', { cx: 12, cy: 12, r: 10 }], ['path', { d: 'M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20' }]],
  hosts: [['rect', { x: 2, y: 2, width: 20, height: 8, rx: 2 }], ['rect', { x: 2, y: 14, width: 20, height: 8, rx: 2 }], ['path', { d: 'M6 6h.01M6 18h.01' }]],
  search: [['circle', { cx: 11, cy: 11, r: 8 }], ['path', { d: 'm21 21-4.3-4.3' }]],
  sun: [['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41' }]],
  moon: [['path', { d: 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z' }]],
  updown: [['path', { d: 'm7 15 5 5 5-5M7 9l5-5 5 5' }]],
  chevron: [['path', { d: 'm9 18 6-6-6-6' }]],
  panel: [['rect', { x: 3, y: 3, width: 18, height: 18, rx: 2 }], ['path', { d: 'M9 3v18' }]],
};
function icon(name) {
  return s('svg', { class: 'icon', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, (ICONS[name] || []).map(([tag, attrs]) => s(tag, attrs)));
}

function replace(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

class ApiError extends Error {
  constructor(status, body) {
    super((body && body.error) || `request failed (${status})`);
    this.status = status;
    this.problems = (body && body.problems) || [];
    // Sign-in answers this way when the password was right and a code is wanted next.
    this.secondFactor = Boolean(body && body.second_factor);
  }
}

// `quiet` leaves a refusal to the caller instead of showing the sign-in screen.
async function api(method, path, body, quiet) {
  // The header marks the request as the console's own; a session cookie counts only next to it.
  const options = { method, headers: { 'X-Fyrtal-Console': '1' } };
  // A token pasted by hand takes the place of a session.
  if (session.token) options.headers.Authorization = `Bearer ${session.token}`;
  if (body !== undefined) {
    options.body = typeof body === 'string' ? body : JSON.stringify(body);
    options.headers['Content-Type'] = typeof body === 'string' ? 'text/plain' : 'application/json';
  }
  const response = await fetch(path, options);
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
  if (response.status === 401 && !quiet) {
    signOut(true);
    throw new ApiError(401, { error: 'signed out' });
  }
  if (!response.ok) throw new ApiError(response.status, data);
  return data;
}

// 0.1 + 0.2 must not be shown as 0.30000000000000004.
const vcpu = (n) => String(Number(Number(n || 0).toFixed(2)));
const count = (n, one, many) => `${n} ${n === 1 ? one : many || `${one}s`}`;
const money = (amount) => `€${Number(amount || 0).toFixed(2)}`;
const isOwner = () => session.me && session.me.role === 'owner';
const isOperator = () => isOwner() && session.me.operator;
const canWrite = () => session.me && session.me.role !== 'viewer';

function ago(seconds) {
  if (seconds === null || seconds === undefined) return 'never';
  const n = Math.max(0, Math.round(seconds));
  if (n < 90) return `${n} s ago`;
  if (n < 5400) return `${Math.round(n / 60)} min ago`;
  if (n < 129600) return `${Math.round(n / 3600)} h ago`;
  return `${Math.round(n / 86400)} d ago`;
}

// How long until something due, in words.
function dueIn(seconds) {
  const n = Math.round(seconds);
  if (n <= 0) return 'any moment';
  if (n < 90) return `in ${n} s`;
  if (n < 5400) return `in ${Math.round(n / 60)} min`;
  if (n < 129600) return `in ${Math.round(n / 3600)} h`;
  return `in ${Math.round(n / 86400)} d`;
}

function size(mb) {
  if (mb === null || mb === undefined) return '—';
  return mb >= 1024 ? `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB` : `${Math.round(mb)} MB`;
}

function when(epochSeconds) {
  return new Date(epochSeconds * 1000).toLocaleString();
}

function failure(error) {
  return h('div', { class: 'notice bad' },
    error.message,
    error.problems && error.problems.length ? h('ul', null, error.problems.map((p) => h('li', null, p))) : null);
}

// Non-blocking toast notifications for action results and errors.
function toast(message, kind = '') {
  let host = document.getElementById('toasts');
  if (!host) {
    host = h('div', { id: 'toasts', class: 'toasts', 'aria-live': 'polite', 'aria-atomic': 'false' });
    document.body.append(host);
  }
  const el = h('div', { class: `toast ${kind}`.trim(), role: kind === 'bad' ? 'alert' : 'status' }, String(message));
  host.append(el);
  setTimeout(() => el.remove(), kind === 'bad' ? 6000 : 3500);
}

// Visibility-aware polling: pauses in background tabs, prevents overlapping calls, and refreshes on return.
function poll(fn, ms) {
  let busy = false;
  const tick = async () => {
    if (document.hidden || busy) return;
    busy = true;
    try { await fn(); } finally { busy = false; }
  };
  const timer = setInterval(tick, ms);
  const onVis = () => { if (!document.hidden) tick(); };
  document.addEventListener('visibilitychange', onVis);
  return () => {
    clearInterval(timer);
    document.removeEventListener('visibilitychange', onVis);
  };
}

function badge(text, kind) {
  return h('span', { class: `badge ${kind || ''}` }, text);
}

// Bytes per second, in the unit that reads best.
function rate(bps) {
  const n = Number(bps || 0);
  if (n < 1) return '0 B/s';
  if (n < 1000) return `${Math.round(n)} B/s`;
  if (n < 1e6) return `${(n / 1000).toFixed(n < 1e4 ? 1 : 0)} kB/s`;
  return `${(n / 1e6).toFixed(1)} MB/s`;
}

// A small line of values over time. `ceiling` draws the limit the values are held to.
function sparkline(values, ceiling) {
  const W = 300, H = 44;
  const known = values.filter((v) => v !== null && v !== undefined);
  const top = Math.max(ceiling || 0, ...known, 1e-9) * 1.08;
  const x = (i) => (values.length > 1 ? (i / (values.length - 1)) * W : W);
  const y = (v) => H - 1 - (Math.max(0, v) / top) * (H - 4);
  let d = '';
  values.forEach((v, i) => {
    if (v === null || v === undefined) return;
    d += `${d ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)} `;
  });
  return s('svg', { class: 'spark', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img' },
    ceiling ? s('path', { class: 'ceiling', d: `M0,${y(ceiling).toFixed(1)} L${W},${y(ceiling).toFixed(1)}` }) : null,
    d ? s('path', { class: 'line', d }) : null);
}

function duration(seconds) {
  const n = Math.max(0, Math.round(seconds));
  return n < 90 ? `${n} s` : `${Math.floor(n / 60)} min ${n % 60} s`;
}

// A small form in a dialog. `fields` are { key, label, value, placeholder, type, options, hint }.
// `onSubmit(values)` may throw; the message is shown and the dialog stays open.
function formDialog({ title, intro, fields, submit, danger, onSubmit }) {
  const dialog = h('dialog', { class: 'dialog form', 'aria-label': title });
  const close = () => { dialog.close(); dialog.remove(); };
  const problem = h('div');
  const inputs = {};
  const rows = (fields || []).map((f) => {
    const id = `field-${f.key}`;
    let input;
    if (f.options) {
      input = h('select', { id }, f.options.map((o) => h('option', { value: o, selected: o === f.value }, o)));
    } else if (f.type === 'checkbox') {
      input = h('input', { id, type: 'checkbox', checked: Boolean(f.value) });
    } else {
      input = h('input', { id, type: f.type || 'text', value: f.value ?? '', placeholder: f.placeholder || '', autocomplete: 'off', spellcheck: 'false' });
    }
    inputs[f.key] = input;
    return f.type === 'checkbox'
      ? h('label', { class: 'check', for: id }, input, f.label)
      : h('div', null, h('label', { for: id }, f.label), input, f.hint ? h('p', { class: 'muted' }, f.hint) : null);
  });
  const button = h('button', { class: danger ? 'primary danger-fill' : 'primary', type: 'submit' }, submit || 'Save');
  const form = h('form', {
    class: 'stack',
    onsubmit: async (event) => {
      event.preventDefault();
      const values = {};
      for (const [key, input] of Object.entries(inputs)) values[key] = input.type === 'checkbox' ? input.checked : input.value.trim();
      button.disabled = true;
      try {
        await onSubmit(values);
        close();
      } catch (error) {
        replace(problem, failure(error));
        button.disabled = false;
      }
    },
  },
    h('h2', null, title),
    intro ? h('p', { class: 'muted' }, intro) : null,
    rows, problem,
    h('div', { class: 'row' }, button, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel')));
  replace(dialog, form);
  dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  const first = Object.values(inputs)[0];
  if (first) first.focus();
}

// ---------- shell and routing ----------

// `already` is for a session the server no longer knows: there is nothing left to end there.
async function signOut(already) {
  if (!session.token && already !== true) {
    const endpoint = caps().accounts ? '/v1/auth/signout' : '/v1/auth/standalone-oidc/signout';
    try { await api('POST', endpoint, undefined, true); } catch { /* signed out here either way */ }
  }
  sessionStorage.removeItem(TOKEN_KEY);
  session.token = null;
  session.me = null;
  render();
}

async function switchOrganization(name) {
  try { await api('POST', '/v1/auth/switch', { organization: name }); } catch { return; }
  session.me = null;
  location.hash = '#/projects';
  render();
}

// A menu that opens from the sidebar. `items` are links, buttons or headings; choosing
// one closes it, and so does a click elsewhere or Escape.
function dropdown(kind, summary, items) {
  const menu = h('details', { class: `menu ${kind}` },
    h('summary', null, summary),
    h('div', { class: 'menu-items', role: 'menu' }, items));
  // Going where one already is changes no address, so the menu is closed by hand.
  menu.querySelector('.menu-items').addEventListener('click', (event) => { if (event.target.closest('a, button')) menu.open = false; });
  // Both listen on the whole page, and take themselves away once the menu is gone from it.
  const away = (event) => {
    if (!menu.isConnected) { document.removeEventListener('click', away); document.removeEventListener('keydown', escape); return; }
    if (!menu.contains(event.target)) menu.open = false;
  };
  const escape = (event) => {
    if (!menu.isConnected) { document.removeEventListener('click', away); document.removeEventListener('keydown', escape); return; }
    if (event.key !== 'Escape' || !menu.open) return;
    menu.open = false;
    // Back to where the menu was opened from, if the keyboard was in it.
    if (menu.contains(document.activeElement)) menu.querySelector('summary').focus();
  };
  document.addEventListener('click', away);
  document.addEventListener('keydown', escape);
  return menu;
}

// What features this control plane exposes (`standalone` vs `cloud`).
function caps() {
  return session.me?.capabilities || session.caps || {
    edition: 'cloud', accounts: true, billing: true, support: true, sso: true, oidc: true, multi_org: true,
  };
}

// What only the installation's operators see: a group of its own in the sidebar.
const INSTALLATION = [['organizations', 'Organizations'], ['invoices', 'Invoices'], ['volumes', 'Volumes'], ['zones', 'Zones'], ['hosts', 'Hosts']];
function installationPages() {
  const c = caps();
  return INSTALLATION.filter(([key]) => (key !== 'organizations' || c.multi_org) && (key !== 'invoices' || c.billing));
}

// A new password for the person signed in. Asked from the menu and from the account page.
function changePassword() {
  formDialog({
    title: 'Change password',
    intro: 'Every other session of yours is signed out.',
    fields: [{ key: 'current', label: 'Current password', type: 'password' }, { key: 'new', label: 'New password', type: 'password', hint: 'At least 10 characters.' }],
    submit: 'Change',
    onSubmit: async (values) => {
      await api('POST', '/v1/auth/password', values);
      // Said on the account page, where it is shown once.
      session.flash = 'The password is changed.';
      if (location.hash === '#/account') render(); else location.hash = '#/account';
    },
  });
}

// Who is signed in, and what they can do about that: at the foot of the sidebar.
function userMenu(active) {
  const me = session.me;
  const orgs = me.organizations || [];
  return dropdown(`user ${active === 'account' ? 'active' : ''}`,
    [
      h('span', { class: 'avatar', 'aria-hidden': 'true' }, (me.name || '?').trim().slice(0, 1).toUpperCase()),
      h('span', { class: 'who-text' }, h('b', null, me.name), h('span', { class: 'muted' }, me.organization)),
      icon('updown'),
    ],
    [
      h('div', { class: 'menu-head' }, h('b', null, me.name), h('div', { class: 'muted' }, `${me.role} of ${me.organization}`, me.person ? '' : ' · an API token')),
      orgs.length > 1 ? [
        h('h3', null, 'Organization'),
        orgs.map((o) => h('button', {
          type: 'button', role: 'menuitemradio', 'aria-checked': o.name === me.organization ? 'true' : 'false',
          class: o.name === me.organization ? 'active' : '',
          onclick: () => { if (o.name !== me.organization) switchOrganization(o.name); },
        }, o.name, o.name === me.organization ? h('span', { class: 'muted' }, ' · here') : null)),
        h('hr'),
      ] : null,
      me.person ? h('a', { href: '#/account', role: 'menuitem', class: active === 'account' ? 'active' : '' }, 'Your account') : null,
      me.person ? h('button', { type: 'button', role: 'menuitem', onclick: changePassword }, 'Change password') : null,
      me.person ? h('hr') : null,
      h('button', { type: 'button', role: 'menuitem', onclick: () => signOut() }, 'Sign out'),
    ]);
}

// Where the page shown is, from the top down, as the bar above it says: pairs of a
// name and, for all but the last, the address it leads to.
const PROJECT_TABS = { map: 'Map', cost: 'Map', doctor: 'Doctor', deploys: 'Deploys', gitops: 'GitOps', volumes: 'Volumes', secrets: 'Secrets', settings: 'Settings' };
function trail(active) {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(safeDecode);
  if (active === 'projects') {
    if (parts[0] === 'new') return [['Projects', '#/projects'], ['New project']];
    if (parts[0] === 'projects' && parts[1]) {
      return [['Projects', '#/projects'], [parts[1], `#/projects/${encodeURIComponent(parts[1])}`], [PROJECT_TABS[parts[2] || 'map'] || 'Map']];
    }
    return [['Projects']];
  }
  if (active === 'organization') {
    const top = caps().accounts ? session.me.organization : 'Settings';
    const pages = organizationPages().flatMap(([, items]) => items);
    if (parts[1] === 'billing' && parts[2]) return [[top, '#/organization'], ['Billing', '#/organization/billing'], ['Invoice']];
    const here = pages.find(([key]) => key === parts[1]) || pages[0];
    return here ? [[top, '#/organization'], [here[1]]] : [[top]];
  }
  if (active === 'support') return parts[1] ? [['Support', '#/support'], ['Ticket']] : [['Support']];
  if (active === 'account') return [['Your account']];
  const installation = INSTALLATION.find(([key]) => key === active);
  return installation ? [['Installation'], [installation[1]]] : [];
}

// The organization's projects, by name, listed under "Projects" in the sidebar so
// that any of them is one click away. Kept between pages and asked for again now and
// then; the list of projects itself keeps it fresh while it is open.
const projectLinks = { names: null, at: 0, organization: null };
function drawProjectLinks(box = document.querySelector('.nav-sub')) {
  if (!box) return;
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(safeDecode);
  const current = parts[0] === 'projects' ? parts[1] : null;
  // Going from one project to another keeps the tab: from one's deploys to the other's.
  const tab = current && parts[2] && parts[2] !== 'map' && parts[2] !== 'cost' && PROJECT_TABS[parts[2]] ? `/${parts[2]}` : '';
  const names = projectLinks.organization === session.me?.organization ? (projectLinks.names || []) : [];
  replace(box,
    names.map((name) => h('a', {
      href: `#/projects/${encodeURIComponent(name)}${tab}`, title: name,
      class: name === current ? 'active' : '', 'aria-current': name === current ? 'page' : null,
    }, h('span', { class: 'grow' }, name))),
    canWrite() ? h('a', { href: '#/new', class: parts[0] === 'new' ? 'new active' : 'new' }, h('span', { class: 'grow' }, '+ New project')) : null);
}
function setProjectLinks(names) {
  const organization = session.me?.organization;
  const same = projectLinks.organization === organization && (projectLinks.names || []).join('\n') === names.join('\n') && projectLinks.names;
  Object.assign(projectLinks, { names, at: Date.now(), organization });
  if (!same) drawProjectLinks();
}
async function refreshProjectLinks() {
  const organization = session.me?.organization;
  if (projectLinks.organization === organization && Date.now() - projectLinks.at < 10000) return;
  if (projectLinks.organization !== organization) projectLinks.names = null;
  Object.assign(projectLinks, { at: Date.now(), organization });
  try {
    const data = await api('GET', '/v1/projects');
    if (session.me?.organization !== organization) return;
    setProjectLinks(data.projects.map((p) => p.name));
  } catch { /* the list stays as it was */ }
}

// The sidebar at the left, and the page beside it. Under a certain width the sidebar
// is put away, and a bar at the top brings it out over the page.
function shell(active, content, flush) {
  // Inside a project it is the project's own line below that is lit, not "Projects".
  const inProject = /^#\/(projects\/.|new)/.test(location.hash);
  const link = (key, label, extra) => {
    const here = active === key && !(key === 'projects' && inProject);
    return h('a', { href: `#/${key}`, title: label, class: here ? 'active' : '', 'aria-current': here ? 'page' : null },
      icon(key), h('span', { class: 'grow' }, label), extra);
  };
  const projects = h('div', { class: 'nav-sub' });
  drawProjectLinks(projects);
  refreshProjectLinks();
  const installation = isOperator() ? installationPages() : [];
  const where = trail(active);
  // The tab says the same, the nearest first, so several of them can be told apart.
  document.title = [...where.map(([label]) => label).reverse(), 'Fyrtal'].join(' · ');
  const brand = () => h('a', { class: 'brand', href: '#/projects' }, h('span', { class: 'mark' }, h('i'), h('i'), h('i'), h('i')), h('span', { class: 'brand-name' }, 'Fyrtal'));
  const theme = h('button', { class: 'icon-button', type: 'button' });
  const drawTheme = () => {
    const label = isDark() ? 'Switch to the light theme' : 'Switch to the dark theme';
    theme.title = label;
    theme.setAttribute('aria-label', label);
    replace(theme, icon(isDark() ? 'sun' : 'moon'));
  };
  theme.addEventListener('click', () => { setTheme(!isDark()); drawTheme(); });
  drawTheme();
  const el = h('div', { class: 'shell' },
    h('aside', { class: 'sidebar', id: 'sidebar' },
      h('div', { class: 'sidebar-head' }, brand()),
      h('button', {
        class: 'kbd-trigger', type: 'button', title: 'Command palette (⌘K / Ctrl+K)',
        onclick: () => openCommandPalette(),
      }, icon('search'), h('span', { class: 'grow' }, 'Jump…'), h('kbd', null, '⌘K')),
      h('nav', { class: 'nav', 'aria-label': 'Main' },
        h('h3', null, 'Platform'),
        link('projects', 'Projects'),
        projects,
        link('organization', caps().accounts ? 'Organization' : 'Settings'),
        caps().support ? link('support', 'Support',
          // How many tickets wait for this side.
          session.me.tickets_waiting ? h('span', { class: 'count' }, session.me.tickets_waiting) : null) : null,
        // The installation itself, for those who run it: a group apart from what
        // everyone has, so an operator's own organization is not mixed up with all of them.
        installation.length ? [h('h3', null, 'Installation'), installation.map(([key, label]) => link(key, label))] : null),
      h('div', { class: 'sidebar-foot' }, userMenu(active), theme),
      sidebarRail()),
    h('div', { class: 'sidebar-scrim', onclick: () => el.classList.remove('sidebar-open') }),
    h('div', { class: 'main' },
      h('header', { class: 'topbar' },
        h('button', {
          class: 'icon-button sidebar-toggle', type: 'button', title: 'Fold or open the sidebar (⌘B)', 'aria-label': 'Fold or open the sidebar', 'aria-controls': 'sidebar',
          onclick: () => toggleSidebar(),
        }, icon('panel')),
        h('span', { class: 'topbar-sep' }),
        h('nav', { class: 'crumbs', 'aria-label': 'Where you are' }, where.map(([label, href], index) => [
          index ? icon('chevron') : null,
          href && index < where.length - 1 ? h('a', { href }, label) : h('span', { class: index === where.length - 1 ? 'here' : '', 'aria-current': index === where.length - 1 ? 'page' : null }, label),
        ]))),
      session.me.email_confirmed === false ? confirmBar() : null,
      session.me.delete_after ? leavingBar() : null,
      h('main', { class: flush ? 'page flush' : 'page' }, content)));
  // Choosing a page that is already open changes no address, so the sidebar is put away by hand.
  el.querySelector('.nav').addEventListener('click', (event) => { if (event.target.closest('a')) el.classList.remove('sidebar-open'); });
  applySidebar(el, false);
  return el;
}

// Shown from the moment a person asks for their account to be deleted until it is, or until they take that back.
async function keepAccount() {
  await api('POST', '/v1/account/keep');
  session.me = null;
  render();
}

function leavingBar() {
  const said = h('span', { class: 'grow' }, 'You asked to delete your account. It will be deleted on ', h('b', null, when(session.me.delete_after)), '.');
  const keep = h('button', { class: 'small', onclick: async () => {
    keep.disabled = true;
    try { await keepAccount(); } catch (error) { replace(said, error.message); keep.disabled = false; }
  } }, 'Keep the account');
  return h('div', { class: 'notice warn row confirm-bar', role: 'status' }, said, keep);
}

// Shown until the person has opened the link that was sent to their address.
function confirmBar() {
  const said = h('span', { class: 'grow' }, 'Confirm your email address before the first deploy: we sent a link to ', h('b', null, session.me.name), '.');
  const again = h('button', { class: 'small', onclick: async () => {
    again.disabled = true;
    try {
      const done = await api('POST', '/v1/auth/verify/again');
      if (done.confirmed) { session.me = null; render(); return; }
      replace(said, 'Sent again to ', h('b', null, done.email), '. It can take a minute to arrive.');
    } catch (error) {
      replace(said, error.message);
      again.disabled = false;
    }
  } }, 'Send again');
  return h('div', { class: 'notice warn row confirm-bar', role: 'status' }, said, again);
}

async function render() {
  const seq = ++renderSeq;
  stopView();
  stopView = () => {};

  // On a developer's own machine a token may arrive in the address, for scripted checks.
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const handed = location.hash.match(/^#token=([^&]+)(?:&to=(.*))?$/);
  if (local && handed) {
    if (!session.token && !session.me) {
      session.token = safeDecode(handed[1]);
      sessionStorage.setItem(TOKEN_KEY, session.token);
    }
    history.replaceState(null, '', `#${handed[2] ? safeDecode(handed[2]) : '/projects'}`);
  }

  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(safeDecode);
  if (!session.me) {
    try {
      const me = await api('GET', '/v1/me', undefined, true);
      if (seq !== renderSeq) return;
      session.me = me;
    } catch (error) {
      if (seq !== renderSeq) return;
      if (error.status !== 401 && error.status !== 403) return replace(root, h('div', { class: 'signin' }, failure(error)));
      // A pasted token that was refused is forgotten; a missing session is simply not signed in.
      const refused = Boolean(session.token);
      sessionStorage.removeItem(TOKEN_KEY);
      session.token = null;
      if (parts[0] === 'join' && parts[1]) return joinView(parts[1], false);
      if (parts[0] === 'reset' && parts[1]) return resetView(parts[1]);
      if (parts[0] === 'verify' && parts[1]) return verifyView(parts[1], false);
      if (parts[0] === 'forgot') return forgotView();
      if (parts[0] === 'signup') return signUpView();
      return signInView(refused ? 'That token was not accepted.' : null);
    }
  }
  if (parts[0] === 'join' && parts[1]) return joinView(parts[1], true);
  if (parts[0] === 'verify' && parts[1]) return verifyView(parts[1], true);
  if (session.mail === undefined) {
    // Whether this installation sends email decides what a few dialogs offer.
    try {
      const cfg = await api('GET', '/v1/auth/config', undefined, true);
      if (seq !== renderSeq) return;
      session.mail = Boolean(cfg.mail);
    } catch {
      if (seq !== renderSeq) return;
      session.mail = false;
    }
  }
  if (seq !== renderSeq) return;
  if (parts[0] === 'signup' || parts[0] === 'reset' || parts[0] === 'forgot') { location.hash = '#/projects'; return undefined; }

  if (parts[0] === 'zones' && isOperator()) return zonesView();
  if (parts[0] === 'hosts' && isOperator()) return hostsView();
  if (parts[0] === 'volumes' && isOperator()) return volumesView();
  if (parts[0] === 'organizations' && isOperator() && caps().multi_org) return organizationsView();
  if (parts[0] === 'organization') return organizationView(parts[1] || (caps().accounts ? 'team' : 'tokens'), parts[2]);
  if (parts[0] === 'invoices' && isOperator() && caps().billing) return invoicesView();
  if (parts[0] === 'account' && session.me.person) return accountView();
  if (parts[0] === 'support' && caps().support) return parts[1] ? ticketView(parts[1]) : supportView();
  // Addresses from before these moved under the organization.
  if (parts[0] === 'settings') { location.hash = '#/organization'; return undefined; }
  if (parts[0] === 'audit') { location.hash = '#/organization/audit'; return undefined; }
  if (parts[0] === 'new') return newProjectView();
  if (parts[0] === 'projects' && parts[1]) return projectView(parts[1], parts[2] || 'map');
  return projectsView();
}

window.addEventListener('hashchange', render);

// ---------- sign in ----------

// The card every screen before sign-in is drawn in.
function entrance(title, onsubmit, ...content) {
  replace(root, h('div', { class: 'signin' },
    h('form', { class: 'card stack', onsubmit: (event) => { event.preventDefault(); onsubmit(); } },
      h('div', { class: 'brand' }, h('span', { class: 'mark' }, h('i'), h('i'), h('i'), h('i')), 'Fyrtal'),
      title ? h('h2', null, title) : null,
      content)));
  const first = root.querySelector('input');
  if (first) first.focus();
}

const field = (id, label, attrs, hint) => {
  const input = h('input', { id, autocomplete: 'off', spellcheck: 'false', ...attrs });
  return { input, row: h('div', null, h('label', { for: id }, label), input, hint ? h('p', { class: 'muted' }, hint) : null) };
};

// Runs a sign-in step and shows its failure in `problem`; on success the page is drawn anew.
async function enter(problem, button, step, then) {
  button.disabled = true;
  try {
    await step();
    session.me = null;
    if (then) location.hash = then;
    render();
  } catch (error) {
    replace(problem, failure(error));
    button.disabled = false;
  }
}

async function signInView(note) {
  let c = { edition: 'cloud', accounts: true, billing: true, support: true, sso: true, oidc: true, standalone_oidc: false, multi_org: true };
  try { c = await api('GET', '/v1/capabilities', undefined, true); session.caps = c; } catch { /* older control plane */ }
  let config = { signup: 'invite' };
  if (c.accounts) {
    try { config = await api('GET', '/v1/auth/config', undefined, true); } catch { /* the form still works */ }
  }
  const email = field('email', 'Email', { type: 'email', autocomplete: 'username' });
  const password = field('password', 'Password', { type: 'password', autocomplete: 'current-password' });
  const token = field('token', 'API token', { type: 'password', placeholder: 'Paste an API token' });
  const code = field('code', 'Code from your authenticator app', { autocomplete: 'one-time-code', inputmode: 'numeric', placeholder: '123456' },
    'Or one of your recovery codes, if you do not have the device.');
  // A provider that sent the person back with a problem says so in the address.
  const ssoError = location.hash.match(/[#?&](?:sso_error|oidc_error)=([^&]*)/);
  if (ssoError) history.replaceState(null, '', '#/');
  const shown = note || (ssoError ? safeDecode(ssoError[1]) : null);
  const problem = h('div', null, shown ? h('div', { class: 'notice bad' }, shown) : null);
  const button = h('button', { class: 'primary', type: 'submit' }, 'Sign in');
  const providers = (config.sso || []).map((p) => h('a', { class: 'button wide', href: `/v1/auth/sso/${encodeURIComponent(p.name)}/start` }, `Sign in with ${p.title}`));
  const standaloneOidcButton = c.standalone_oidc
    ? h('div', { class: 'stack' },
        h('a', { class: 'button primary wide', href: '/v1/auth/standalone-oidc/start' }, 'Sign in with SSO'),
        h('p', { class: 'muted center' }, 'or use an API token'))
    : null;
  let byToken = !c.accounts;
  // Signing in through the provider of the organization that claimed the address's domain.
  let byCompany = false;
  // Set once the password was accepted and the account turned out to have a second factor.
  let wantsCode = false;
  const signIn = async () => {
    const body = { email: email.input.value, password: password.input.value };
    if (wantsCode) body.code = code.input.value;
    try {
      await api('POST', '/v1/auth/signin', body, true);
    } catch (error) {
      if (!error.secondFactor) throw error;
      const first = !wantsCode;
      wantsCode = true;
      draw();
      code.input.focus();
      // Being asked for the code is not a failure; a wrong code is.
      if (first) { replace(problem); button.disabled = false; return 'asked'; }
      throw error;
    }
    return 'in';
  };
  const draw = () => entrance(null,
    () => {
      if (byCompany) {
        const address = email.input.value.trim();
        if (address) location.href = `/v1/auth/oidc/start?email=${encodeURIComponent(address)}`;
        return;
      }
      if (byToken) {
        session.token = token.input.value.trim();
        if (!session.token) return;
        sessionStorage.setItem(TOKEN_KEY, session.token);
        render();
        return;
      }
      button.disabled = true;
      signIn().then((how) => { if (how === 'in') { session.me = null; render(); } })
        .catch((error) => { replace(problem, failure(error)); button.disabled = false; });
    },
    byToken ? [standaloneOidcButton, token.row] : wantsCode ? code.row : byCompany ? email.row : [email.row, password.row],
    problem, byCompany ? h('button', { class: 'primary', type: 'submit' }, 'Continue to your company\'s sign-in') : button,
    providers.length && !byToken && !wantsCode && !byCompany ? h('div', { class: 'stack' }, h('p', { class: 'muted center' }, 'or'), providers) : null,
    config.oidc && !byToken && !wantsCode ? h('p', { class: 'center' }, h('a', { href: '#', onclick: (event) => {
      event.preventDefault(); byCompany = !byCompany; replace(problem); draw(); email.input.focus();
    } }, byCompany ? 'Sign in with a password instead' : 'Sign in with your company\'s SSO')) : null,
    h('p', { class: 'muted' },
      c.accounts && config.signup === 'open' && !byToken ? [h('a', { href: '#/signup' }, 'Create an account'), ' · '] : null,
      c.accounts && config.mail && !byToken ? [h('a', { href: '#/forgot' }, 'Forgot password?'), ' · '] : null,
      c.accounts ? h('a', { href: '#', onclick: (event) => { event.preventDefault(); byToken = !byToken; replace(problem); draw(); } },
        byToken ? 'Sign in with email' : 'Use an API token') : null,
      byToken ? `${c.accounts ? ' · ' : ''}a token is kept for this browser tab only` : null));
  draw();
}

// The fields a new person fills in, shared by signing up and joining.
function newPersonFields(min) {
  return {
    name: field('name', 'Your name', { autocomplete: 'name' }),
    email: field('email', 'Email', { type: 'email', autocomplete: 'username' }),
    password: field('password', 'Password', { type: 'password', autocomplete: 'new-password' }, `At least ${min || 10} characters.`),
  };
}

async function signUpView() {
  let config = { signup: 'invite' };
  try { config = await api('GET', '/v1/auth/config', undefined, true); } catch { /* treated as closed */ }
  if (config.signup !== 'open') {
    return entrance('By invitation only', () => {},
      h('p', { class: 'muted' }, 'This installation takes new people by invitation. Ask someone who is in for an invitation link.'),
      h('p', null, h('a', { href: '#/' }, 'Sign in')));
  }
  const person = newPersonFields(config.min_password);
  const organization = field('organization', 'Organization', { placeholder: 'acme' },
    'Lower-case letters, digits and dashes. It becomes part of your services\' default hostnames.');
  const problem = h('div');
  const button = h('button', { class: 'primary', type: 'submit' }, 'Create account');
  return entrance('Create an account',
    () => enter(problem, button, () => api('POST', '/v1/auth/signup', {
      name: person.name.input.value, email: person.email.input.value, password: person.password.input.value,
      organization: organization.input.value.trim(),
    }, true), '#/projects'),
    person.name.row, person.email.row, person.password.row, organization.row, problem, button,
    h('p', { class: 'muted' }, 'Have an account? ', h('a', { href: '#/' }, 'Sign in')));
}

// An invitation link: someone signed in joins with one click, anyone else makes an account first.
async function joinView(token, signedIn) {
  let invite;
  try {
    invite = await api('GET', `/v1/auth/links/${encodeURIComponent(token)}`, undefined, true);
    if (invite.purpose !== 'invite') throw new Error('This is not an invitation link.');
  } catch (error) {
    return entrance('Invitation', () => {}, failure(error), h('p', null, h('a', { href: '#/' }, 'Go to the console')));
  }
  const what = h('p', null, 'You are invited to ', h('b', null, invite.organization), ' as ', h('b', null, invite.role), '.');
  const problem = h('div');
  if (signedIn) {
    const button = h('button', { class: 'primary', type: 'submit' }, `Join as ${session.me.name}`);
    return entrance('Invitation',
      () => enter(problem, button, () => api('POST', '/v1/auth/accept', { link: token }), '#/projects'),
      what, problem, button, h('p', { class: 'muted' }, h('a', { href: '#/projects' }, 'Not now')));
  }
  const person = newPersonFields();
  const button = h('button', { class: 'primary', type: 'submit' }, 'Create account and join');
  return entrance('Invitation',
    () => enter(problem, button, () => api('POST', '/v1/auth/signup', {
      name: person.name.input.value, email: person.email.input.value, password: person.password.input.value, invite: token,
    }, true), '#/projects'),
    what, person.name.row, person.email.row, person.password.row, problem, button,
    h('p', { class: 'muted' }, 'Have an account? Sign in first, then open this link again.'));
}

// The link from a confirmation message. It works whoever is signed in, or nobody.
async function verifyView(token, signedIn) {
  let outcome;
  try {
    const done = await api('POST', '/v1/auth/verify', { link: token }, true);
    outcome = h('div', { class: 'notice ok' }, h('b', null, done.email), ' is confirmed.');
    if (session.me) session.me = null;
    // The link works once; a reload should not show it failing after it worked.
    history.replaceState(null, '', signedIn ? '#/projects' : '#/');
  } catch (error) {
    outcome = failure(error);
  }
  return entrance('Email address', () => {}, outcome,
    h('p', null, h('a', { href: signedIn ? '#/projects' : '#/' }, signedIn ? 'Go to your projects' : 'Sign in')));
}

async function forgotView() {
  const email = field('email', 'Email', { type: 'email', autocomplete: 'username' });
  const problem = h('div');
  const button = h('button', { class: 'primary', type: 'submit' }, 'Send the link');
  return entrance('Forgot password',
    async () => {
      button.disabled = true;
      try {
        await api('POST', '/v1/auth/forgot', { email: email.input.value }, true);
        replace(problem, h('div', { class: 'notice ok' },
          'If there is an account with this address, a link to set a new password is on its way. It is good for two hours.'));
      } catch (error) {
        replace(problem, failure(error));
        button.disabled = false;
      }
    },
    h('p', { class: 'muted' }, 'Enter the address you sign in with. We send a link to set a new password.'),
    email.row, problem, button,
    h('p', { class: 'muted' }, h('a', { href: '#/' }, 'Back to sign in')));
}

async function resetView(token) {
  let link;
  try {
    link = await api('GET', `/v1/auth/links/${encodeURIComponent(token)}`, undefined, true);
    if (link.purpose !== 'reset') throw new Error('This is not a link for a new password.');
  } catch (error) {
    return entrance('New password', () => {}, failure(error), h('p', null, h('a', { href: '#/' }, 'Sign in')));
  }
  const password = field('password', 'New password', { type: 'password', autocomplete: 'new-password' }, 'At least 10 characters.');
  const problem = h('div');
  const button = h('button', { class: 'primary', type: 'submit' }, 'Set password');
  return entrance('New password',
    () => enter(problem, button, () => api('POST', '/v1/auth/reset', { link: token, password: password.input.value }, true), '#/'),
    h('p', null, 'For ', h('b', null, link.email), '. Every session of this account is signed out.'),
    password.row, problem, button);
}

// ---------- team: members, invitations, tokens, one's own account ----------

// Shows something that exists only now, such as a new token or link, with a button to copy it.
function showOnce(title, intro, text) {
  const dialog = h('dialog', { class: 'dialog form', 'aria-label': title });
  const close = () => { dialog.close(); dialog.remove(); };
  const box = h('textarea', { class: 'code once', readonly: true, rows: Math.min(10, Math.max(3, text.split('\n').length)), spellcheck: 'false' });
  box.value = text;
  const copy = h('button', {
    class: 'primary', type: 'button',
    onclick: async () => { try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; } catch { box.select(); } },
  }, 'Copy');
  replace(dialog, h('div', { class: 'stack' }, h('h2', null, title), h('p', { class: 'muted' }, intro), box,
    h('div', { class: 'row' }, copy, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Done'))));
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  box.select();
}

// Everything that belongs to the organization as a whole, under one heading:
// who is in it, the tokens that act for it, its volumes and its audit log.
// The organization's pages, grouped by what they are for: the groups are told apart
// in the row of tabs, so it can grow without becoming a row of unrelated ones.
function organizationPages() {
  const c = caps();
  const owner = isOwner();
  return [
    ...(c.accounts ? [['People', [['team', 'Team'], ...(owner && c.oidc ? [['sso', 'Single sign-on']] : [])]]] : []),
    ['Access', [['tokens', 'API tokens']]],
    ['Operations', [...(owner ? [['alerts', 'Alerts']] : []), ['volumes', 'Volumes']]],
    ...(c.billing ? [['Money', [['billing', 'Billing'], ['invoices', 'Invoices']]]] : []),
    ...(owner ? [['Records', [['audit', 'Audit log']]]] : []),
  ];
}

async function organizationView(tab, item) {
  const c = caps();
  if (tab === 'billing' && item && c.billing) return invoiceView(item);
  const groups = organizationPages();
  const pages = groups.flatMap(([, items]) => items);
  const current = pages.some(([key]) => key === tab) ? tab : (pages[0]?.[0] || 'tokens');
  const body = h('div');
  replace(root, shell('organization', h('div', { class: 'settings' },
    h('nav', { class: 'side-nav', 'aria-label': 'Organization' },
      groups.map(([title, items]) => [
        h('h2', null, title),
        items.map(([key, label]) => h('a', { href: `#/organization/${key}`, class: key === current ? 'active' : '', 'aria-current': key === current ? 'page' : null }, label)),
      ])),
    // No title of its own: the tabs and the bar above say which page this is, and each page has its headings.
    h('div', { class: 'narrow settings-body' }, body))));
  if (current === 'volumes') return volumesView(body, '/v1/organization/volumes');
  if (current === 'audit') return auditView(body);
  if (current === 'alerts') return alertsView(body);
  if (current === 'sso') return ssoView(body);
  if (current === 'billing' || current === 'invoices') return billingView(body, current);
  return settingsView(body, current);
}

async function settingsView(body, tab) {
  const me = session.me;
  const roles = ['viewer', 'developer', 'owner'];
  const mine = roles.slice(0, roles.indexOf(me.role) + 1);
  const section = (title, action, content) => [h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, title), action), content];
  const table = (head, rows, empty) => (rows.length
    ? h('div', { class: 'card' }, h('table', null, h('thead', null, h('tr', null, head.map((t) => h('th', null, t)))), h('tbody', null, rows)))
    : h('div', { class: 'card empty' }, empty));
  const act = (label, run, danger) => h('button', { class: `small ${danger ? 'danger' : ''}`, onclick: async (event) => {
    event.target.disabled = true;
    try { await run(); } catch (error) { replace(problem, failure(error)); }
    await load();
  } }, label);
  const problem = h('div');

  const load = async () => {
    let members = { members: [] }, invites = { invites: [] }, tokens, organization = null, projects;
    try {
      const wantTeam = tab === 'team' && caps().accounts;
      [members, tokens, organization, projects, invites] = await Promise.all([
        wantTeam ? api('GET', '/v1/members') : Promise.resolve({ members: [] }),
        api('GET', '/v1/tokens'),
        wantTeam ? api('GET', '/v1/organization') : Promise.resolve(null),
        api('GET', '/v1/projects'),
        wantTeam && isOwner() ? api('GET', '/v1/invites') : Promise.resolve({ invites: [] }),
      ]);
    } catch (error) { return replace(body, failure(error)); }
    const limit = organization ? organization.limit : {};
    const of = (used, most, show) => (most === null ? `${show(used)}, no limit` : `${show(used)} of ${show(most)}`);
    replace(body,
      tab !== 'team' || !organization ? null : h('div', { class: 'card pad facts-row' },
        h('div', null, h('div', { class: 'muted' }, 'vCPU reserved'), h('b', { class: 'num' }, of(organization.reserved.cpu, limit.cpu, vcpu))),
        h('div', null, h('div', { class: 'muted' }, 'Memory'), h('b', { class: 'num' }, of(organization.reserved.memory_mb, limit.memory_mb, size))),
        h('div', null, h('div', { class: 'muted' }, 'Storage'), h('b', { class: 'num' }, of(organization.reserved.volume_mb, limit.volume_mb, size))),
        h('div', null, h('div', { class: 'muted' }, 'Projects'), h('b', { class: 'num' }, organization.projects))),
      problem,
      tab !== 'team' ? null : section('Members',
        isOwner() ? h('button', { class: 'primary', onclick: () => formDialog({
          title: 'Invite someone',
          intro: session.mail
            ? 'The invitation is good for a week and for one person. With an address it is sent there; without one you get a link to hand over yourself.'
            : 'This makes a link, good for a week and for one person. Send it yourself: this installation sends no email.',
          fields: [
            session.mail ? { key: 'email', label: 'Email', type: 'email', placeholder: 'ada@example.com' } : { key: 'note', label: 'Who is it for', placeholder: 'ada@example.com' },
            { key: 'role', label: 'Role', options: roles, value: 'developer' }],
          submit: session.mail ? 'Invite' : 'Make the link',
          onSubmit: async (values) => {
            const made = await api('POST', '/v1/invites', values);
            await load();
            if (made.emailed) replace(problem, h('div', { class: 'notice ok' }, `The invitation is on its way to ${values.email}.`));
            else showOnce('Invitation link', 'It is shown only now. Whoever opens it can join as ' + made.role + '.', location.origin + made.path);
          },
        }) }, 'Invite') : null,
        table(['Name', 'Email', 'Role', 'Per environment', ''], members.members.map((m) => h('tr', null,
          h('td', null, h('b', null, m.name), m.you ? h('span', { class: 'muted' }, ' · you') : null),
          h('td', null, m.email),
          h('td', null, isOwner() && me.person
            ? h('select', { 'aria-label': `Role of ${m.email}`, onchange: async (event) => {
                try { await api('PUT', `/v1/members/${m.id}`, { role: event.target.value }); replace(problem); } catch (error) { replace(problem, failure(error)); }
                if (m.you) session.me = null;
                await (m.you ? render() : load());
              } }, roles.map((r) => h('option', { value: r, selected: r === m.role }, r)))
            : m.role),
          h('td', null, capsCell(m, isOwner() && !m.you, async () => { replace(problem); await load(); }, problem)),
          h('td', { class: 'right' }, h('div', { class: 'row end' },
            isOwner() && !m.you ? act('Reset password', async () => {
              const made = await api('POST', `/v1/members/${m.id}/reset`);
              showOnce('Link for a new password',
                made.emailed ? `Sent to ${made.email}, good for a day. Here it is as well, in case the message does not arrive.` : `For ${made.email}, good for a day. Hand it over yourself.`,
                location.origin + made.path);
            }) : null,
            isOwner() || m.you ? act(m.you ? 'Leave' : 'Remove', async () => {
              await api('DELETE', `/v1/members/${m.id}`);
              if (m.you) { session.me = null; render(); }
            }, true) : null)))),
          'Nobody has signed up here yet: this organization is reached with API tokens only.')),
      tab === 'team' && invites.invites.length ? section('Open invitations', null,
        table(['For', 'Role', 'Made by', 'Good until', ''], invites.invites.map((i) => h('tr', null,
          h('td', null, i.note || h('span', { class: 'muted' }, 'anyone with the link')),
          h('td', null, i.role), h('td', null, i.created_by), h('td', { class: 'num' }, when(i.expires)),
          h('td', { class: 'right' }, act('Withdraw', () => api('DELETE', `/v1/invites/${i.id}`), true)))), '')) : null,
      tab !== 'tokens' ? null : section('Tokens for programs & AI agents',
        h('div', { class: 'row row-wrap' },
          h('button', { class: 'primary', onclick: () => formDialog({
            title: 'New API token',
            intro: 'For a program that acts on this organization: a CI pipeline, a script, or an agent. Give it no more than it needs.',
            fields: [{ key: 'name', label: 'Name', placeholder: 'github-actions' },
              { key: 'role', label: 'Role', options: mine, value: mine.includes('developer') ? 'developer' : 'viewer' },
              { key: 'project', label: 'Limited to', options: ['every project', ...projects.projects.map((x) => x.name)], value: 'every project',
                hint: 'A pipeline that deploys one project needs a developer\'s token limited to it.' }],
            submit: 'Make the token',
            onSubmit: async (values) => {
              const made = await api('POST', '/v1/tokens', { ...values, project: values.project === 'every project' ? null : values.project });
              await load();
              showOnce('API token', 'It is shown only now; Fyrtal keeps a fingerprint of it, not the token.', made.token);
            },
          }) }, 'New token'),
          h('button', { onclick: () => formDialog({
            title: 'New AI agent token (MCP)',
            intro: 'Agent tokens (fya_...) are marked in the audit log, can never hold owner privileges, and require human approval before deleting databases or volumes.',
            fields: [
              { key: 'name', label: 'Agent name', placeholder: 'claude-code' },
              { key: 'role', label: 'Role', options: mine.filter((r) => r !== 'owner'), value: mine.includes('developer') ? 'developer' : 'viewer' },
              { key: 'projects', label: 'Allowed projects (comma-separated, empty = all)', placeholder: projects.projects.map((x) => x.name).slice(0, 2).join(', ') },
              { key: 'expires_in_days', label: 'Expires in days (optional, 1-365)', placeholder: '30' },
            ],
            submit: 'Create agent token',
            onSubmit: async (values) => {
              const list = (values.projects || '').split(',').map((s) => s.trim()).filter(Boolean);
              const days = values.expires_in_days ? parseInt(values.expires_in_days, 10) : null;
              const made = await api('POST', '/v1/tokens', {
                name: values.name,
                role: values.role,
                agent: true,
                projects: list.length ? list : null,
                expires_in_days: Number.isFinite(days) && days > 0 ? days : null,
              });
              await load();
              const mcpUrl = `${window.location.origin}/mcp`;
              showOnce(
                'MCP Agent Token',
                `Shown once. Connect Claude Code:\nclaude mcp add --transport http fyrtal ${mcpUrl} --header "Authorization: Bearer ${made.token}"`,
                made.token,
              );
            },
          }) }, 'New MCP agent token')),
        h('div', { class: 'inset-box' },
          h('div', { class: 'muted' }, 'Connect an MCP client (Claude Code, Cursor, etc.) to this control plane:'),
          h('pre', null,
            `claude mcp add --transport http fyrtal ${window.location.origin}/mcp \\\n  --header "Authorization: Bearer <token>"`)),
        table(['Name', 'Type', 'Role', 'Reaches', 'Made by', 'Made', ''], tokens.tokens.map((t) => h('tr', null,
          h('td', null, h('b', null, t.name), t.this ? h('span', { class: 'muted' }, ' · in use here') : null),
          h('td', null, t.agent ? h('span', { class: 'badge' }, 'agent') : h('span', { class: 'muted' }, 'token')),
          h('td', null, t.role),
          h('td', null, t.projects && t.projects.length ? t.projects.map((p) => h('code', { class: 'tag-gap' }, p)) : (t.project ? h('code', null, t.project) : h('span', { class: 'muted' }, 'every project'))),
          h('td', null, t.created_by || h('span', { class: 'muted' }, 'the installation')),
          h('td', { class: 'num' }, when(t.created)),
          h('td', { class: 'right' }, act('Revoke', () => api('DELETE', `/v1/tokens/${t.id}`), true)))),
          'No tokens. A program or AI agent needs one to deploy or to read.')),
      null);
  };
  await load();
}

// What a member may do per environment: their role everywhere, unless an owner narrowed it somewhere.
function capsCell(member, editable, reload, problem) {
  const caps = Object.entries(member.environments || {});
  const text = caps.length ? caps.map(([env, cap]) => `${env}: ${cap}`).join(', ') : 'same everywhere';
  if (!editable) return h('span', { class: caps.length ? '' : 'muted' }, text);
  return h('button', { class: 'small quiet', title: 'Narrow this role in named environments', onclick: () => formDialog({
    title: `${member.name} per environment`,
    intro: `Their role is ${member.role} in every environment that is not named here. Name an environment to narrow it there: none, viewer or developer. A limit never raises a role.`,
    fields: [{ key: 'environments', label: 'Limits', placeholder: 'production=viewer, preview=none',
      value: caps.map(([env, cap]) => `${env}=${cap}`).join(', '), hint: 'Empty means the same role everywhere.' }],
    submit: 'Save',
    onSubmit: async (values) => {
      const environments = {};
      for (const pair of values.environments.split(',').map((x) => x.trim()).filter(Boolean)) {
        const [env, cap] = pair.split('=').map((x) => (x || '').trim());
        if (!env || !cap) throw new Error(`"${pair}" is not environment=role`);
        environments[env] = cap;
      }
      await api('PUT', `/v1/members/${member.id}/environments`, { environments });
      await reload();
    },
  }) }, text);
}

// Where the organization's notices go besides email: Slack channels and other URLs.
async function alertsView(body) {
  const problem = h('div');
  const load = async () => {
    let hooks;
    try { hooks = (await api('GET', '/v1/organization/hooks')).hooks; } catch (error) { return replace(body, failure(error)); }
    const act = (label, run, danger) => h('button', { class: `small ${danger ? 'danger' : ''}`, onclick: async (event) => {
      event.target.disabled = true;
      try { await run(); replace(problem, h('div', { class: 'notice ok' }, 'Done.')); } catch (error) { replace(problem, failure(error)); }
      await load();
    } }, label);
    replace(body,
      h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Alerts'),
        h('button', { class: 'primary', onclick: () => formDialog({
          title: 'Send notices to',
          intro: 'A failed deploy or job, a service that keeps stopping, a service that answers with errors, a month over budget. Each goes to every hook here, as well as by email.',
          fields: [{ key: 'kind', label: 'Kind', options: ['slack', 'webhook'], value: 'slack', hint: 'Slack: an incoming webhook\'s address. Webhook: any HTTPS address, sent JSON with a signature.' },
            { key: 'name', label: 'Name', placeholder: '#ops' },
            { key: 'url', label: 'Address', placeholder: 'https://hooks.slack.com/services/…' }],
          submit: 'Add',
          onSubmit: async (values) => {
            const made = await api('POST', '/v1/organization/hooks', values);
            await load();
            if (made.secret) showOnce('Signing secret', 'Every message carries X-Fyrtal-Signature: sha256=<HMAC of the body with this secret>. It is shown only now.', made.secret);
          },
        }) }, 'Add a hook')),
      problem,
      hooks.length
        ? h('div', { class: 'card' }, h('table', null,
          h('thead', null, h('tr', null, ['Name', 'Kind', 'Goes to', 'Last sent', ''].map((t) => h('th', null, t)))),
          h('tbody', null, hooks.map((x) => h('tr', null,
            h('td', null, h('b', null, x.name), x.last_error ? h('div', null, badge(x.last_error, 'bad')) : null),
            h('td', null, x.kind), h('td', null, h('code', null, x.host)),
            h('td', { class: 'num' }, x.last_sent_at ? when(x.last_sent_at) : h('span', { class: 'muted' }, 'never')),
            h('td', { class: 'right' }, h('div', { class: 'row end' },
              act('Send a test', () => api('POST', `/v1/organization/hooks/${x.id}/test`)),
              act('Remove', () => api('DELETE', `/v1/organization/hooks/${x.id}`), true))))))))
        : h('div', { class: 'card empty' }, 'Notices go by email only. Add a Slack channel or a webhook to have them there as well.'),
      h('p', { class: 'muted' }, 'Pods\' request rates, errors and durations are also served for Prometheus at ', h('code', null, '/v1/projects/<name>/metrics'), ', read with a token.'));
  };
  await load();
}

// Signing in through Google, Microsoft or GitHub, and the domains that join this organization that way.
async function ssoView(body) {
  let settings;
  try { settings = await api('GET', '/v1/organization/sso'); } catch (error) { return replace(body, failure(error)); }
  const problem = h('div');
  const providers = settings.providers.map((p) => p.title).join(', ');
  replace(body,
    h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Single sign-on'),
      h('button', { class: 'primary', onclick: () => formDialog({
        title: 'Single sign-on',
        intro: 'People whose verified address is in these domains join this organization when they sign in through a provider. You can claim the domain of your own address.',
        fields: [{ key: 'domains', label: 'Domains', placeholder: 'example.com', value: settings.domains.join(', ') },
          { key: 'role', label: 'They join as', options: ['viewer', 'developer'], value: settings.role },
          { key: 'required', label: 'Members sign in', options: ['with a password or a provider', 'through a provider only'],
            value: settings.required ? 'through a provider only' : 'with a password or a provider',
            hint: 'Only a provider: password sessions stop counting here. Sign in through a provider yourself first. API tokens keep working.' }],
        submit: 'Save',
        onSubmit: async (values) => {
          await api('PUT', '/v1/organization/sso', {
            domains: values.domains.split(',').map((d) => d.trim()).filter(Boolean),
            role: values.role, required: values.required === 'through a provider only',
          });
          await ssoView(body);
        },
      }) }, 'Change')),
    problem,
    h('div', { class: 'card pad facts-row' },
      h('div', null, h('div', { class: 'muted' }, 'Providers'), h('b', null, providers || 'none on this installation')),
      h('div', null, h('div', { class: 'muted' }, 'Domains'), h('b', null, settings.domains.join(', ') || 'none claimed')),
      h('div', null, h('div', { class: 'muted' }, 'They join as'), h('b', null, settings.role)),
      h('div', null, h('div', { class: 'muted' }, 'Passwords'), h('b', null, settings.required ? 'not accepted' : 'accepted'))),
    !settings.providers.length && !settings.own ? h('p', { class: 'muted' }, 'The operator of this installation offers no provider; add your own below.') : null,
    h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Your own provider'),
      settings.own ? h('button', { class: 'danger', onclick: async () => {
        try { await api('DELETE', '/v1/organization/oidc'); await ssoView(body); } catch (error) { replace(problem, failure(error)); }
      } }, 'Remove') : null,
      h('button', { class: settings.own ? '' : 'primary', onclick: () => formDialog({
        title: 'Your own provider',
        intro: `Okta, Auth0, Keycloak, JumpCloud, your Entra ID tenant: any OpenID Connect provider. Register a web application there with the redirect address ${settings.redirect_uri} and the scopes openid, email and profile.`,
        fields: [{ key: 'issuer', label: 'Issuer', placeholder: 'https://acme.okta.com', value: settings.own ? settings.own.issuer : '',
          hint: 'Where /.well-known/openid-configuration is found. For Entra ID: https://login.microsoftonline.com/<tenant id>/v2.0' },
          { key: 'client_id', label: 'Client id', value: settings.own ? settings.own.client_id : '' },
          { key: 'client_secret', label: 'Client secret', type: 'password', placeholder: settings.own ? 'unchanged' : '', hint: settings.own ? 'Leave empty to keep the one there is.' : '' }],
        submit: 'Save',
        onSubmit: async (values) => {
          await api('PUT', '/v1/organization/oidc', { ...values, client_secret: values.client_secret || null });
          await ssoView(body);
        },
      }) }, settings.own ? 'Change' : 'Add')),
    settings.own
      ? h('div', { class: 'card pad facts-row' },
        h('div', null, h('div', { class: 'muted' }, 'Issuer'), h('b', null, settings.own.issuer)),
        h('div', null, h('div', { class: 'muted' }, 'Client'), h('code', null, settings.own.client_id)),
        h('div', null, h('div', { class: 'muted' }, 'Redirect address'), h('code', null, settings.redirect_uri)))
      : h('p', { class: 'muted' }, 'People in your claimed domains choose "Sign in with your company\'s SSO" and type their address. Your provider signs in addresses in those domains only, into this organization only.'));
}

// ---------- your account ----------

// A QR code from its rows of 0 and 1, drawn as one path so it stays sharp at any size.
function qrCode(rows, label) {
  const quiet = 4;
  const size = rows.length + 2 * quiet;
  let path = '';
  rows.forEach((row, y) => { [...row].forEach((dark, x) => { if (dark === '1') path += `M${x + quiet} ${y + quiet}h1v1h-1z`; }); });
  return s('svg', { class: 'qr', viewBox: `0 0 ${size} ${size}`, role: 'img', 'aria-label': label, 'shape-rendering': 'crispEdges' },
    s('rect', { width: size, height: size, fill: '#fff' }), s('path', { d: path, fill: '#000' }));
}

// The second step of adding a second factor: the secret is shown, and a code proves the app has it.
function secondFactorSetup(made) {
  const dialog = h('dialog', { class: 'dialog form', 'aria-label': 'Add a second factor' });
  const close = () => { dialog.close(); dialog.remove(); };
  const problem = h('div');
  const code = h('input', { id: 'second-factor-code', autocomplete: 'one-time-code', inputmode: 'numeric', placeholder: '123456', spellcheck: 'false' });
  const button = h('button', { class: 'primary', type: 'submit' }, 'Switch on');
  replace(dialog, h('form', { class: 'stack', onsubmit: async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      const done = await api('POST', '/v1/account/second-factor/confirm', { code: code.value.trim() });
      close();
      accountView();
      showOnce('Recovery codes',
        'The second factor is on. Each of these codes lets you sign in once without your device. They are shown only now: keep them somewhere that is not this device.',
        done.recovery_codes.join('\n'));
    } catch (error) {
      replace(problem, failure(error));
      button.disabled = false;
    }
  } },
    h('h2', null, 'Add a second factor'),
    h('p', { class: 'muted' }, 'Scan this with an authenticator app, such as Aegis, Google Authenticator or 1Password. Then enter the code the app shows.'),
    h('div', { class: 'qr-box' }, qrCode(made.qr, 'QR code for the authenticator app')),
    h('p', { class: 'muted' }, 'If you cannot scan it, type this into the app: ', h('code', { class: 'secret' }, made.secret.replace(/(.{4})/g, '$1 ').trim())),
    h('div', null, h('label', { for: 'second-factor-code' }, 'Code from the app'), code),
    problem,
    h('div', { class: 'row' }, button, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel'))));
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  code.focus();
}

async function accountView() {
  const body = h('div');
  const notice = h('div');
  replace(root, shell('account', h('div', { class: 'narrow' }, h('div', { class: 'page-head' }, h('h1', null, 'Your account')), notice, body)));
  let a;
  try { a = await api('GET', '/v1/account'); } catch (error) { return replace(body, failure(error)); }
  // Something that was just done elsewhere, said once.
  if (session.flash) { replace(notice, h('div', { class: 'notice ok' }, session.flash)); session.flash = null; }
  const blocked = a.organizations.filter((o) => o.on_delete === 'blocked');
  const closing = a.organizations.filter((o) => o.on_delete === 'close').map((o) => o.name);
  const after = { leave: 'you leave it', close: 'it is closed', blocked: 'has to be settled first' };
  replace(body,
    h('div', { class: 'card pad facts-row' },
      h('div', null, h('div', { class: 'muted' }, 'Name'), h('b', null, a.name)),
      h('div', null, h('div', { class: 'muted' }, 'Email'), h('b', null, a.email),
        session.mail ? h('div', { class: 'muted' }, a.email_confirmed ? 'confirmed' : 'not confirmed yet') : null),
      h('div', null, h('div', { class: 'muted' }, 'Since'), h('b', { class: 'num' }, when(a.created)))),

    h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Password'),
      h('button', { onclick: changePassword }, 'Change password')),
    h('p', { class: 'muted' }, 'Changing it signs out every other browser you are signed in with.'),

    !a.mail ? null : [
      h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Notices')),
      h('label', { class: 'check', for: 'account-notices' },
        h('input', { id: 'account-notices', type: 'checkbox', checked: a.notices, onchange: async (event) => {
          try { await api('PUT', '/v1/account/notices', { on: event.target.checked }); replace(notice); }
          catch (error) { replace(notice, failure(error)); event.target.checked = !event.target.checked; }
        } }),
        'Email me when something goes wrong in my organizations'),
      h('p', { class: 'muted' }, 'A deploy that failed, a job that failed, a service that keeps stopping, a month that passed its budget. Not more than once in a while for the same thing.'),
    ],

    h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Second factor'),
      a.second_factor
        ? h('button', { onclick: () => formDialog({
            title: 'Switch the second factor off',
            intro: 'Signing in will need your password only. Both are asked now, so that a session left open is not enough to do this.',
            fields: [{ key: 'password', label: 'Your password', type: 'password' },
              { key: 'code', label: 'Code from your app, or a recovery code' }],
            submit: 'Switch off',
            danger: true,
            onSubmit: async (values) => { await api('POST', '/v1/account/second-factor/off', values); accountView(); },
          }) }, 'Switch off')
        : h('button', { onclick: () => formDialog({
            title: 'Add a second factor',
            intro: 'Signing in will then need a code from an authenticator app on your phone besides the password. First, your password.',
            fields: [{ key: 'password', label: 'Your password', type: 'password' }],
            submit: 'Continue',
            onSubmit: async (values) => secondFactorSetup(await api('POST', '/v1/account/second-factor/start', values)),
          }) }, 'Add a second factor')),
    h('p', { class: 'muted' }, a.second_factor
      ? `On: signing in needs a code from your authenticator app. ${count(a.recovery_codes_left, 'recovery code')} left.`
      : 'Off: signing in needs your password only.'),

    h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Delete account'),
      a.delete_after
        ? h('button', { onclick: (event) => { event.target.disabled = true; keepAccount().catch((error) => replace(notice, failure(error))); } }, 'Keep the account')
        : h('button', { class: 'danger', disabled: blocked.length > 0, onclick: () => formDialog({
            title: 'Ask to delete your account',
            intro: `The account is deleted ${a.delete_after_days} days from now. Until then you can sign in and keep it. `
              + `After that it cannot be undone: ${a.email} leaves every organization`
              + (closing.length ? `; ${closing.join(' and ')} is closed, with its API tokens and invitations.` : '.')
              + ' Invoices and the audit log are kept, as accounting requires.',
            fields: [{ key: 'password', label: 'Your password', type: 'password' }],
            submit: 'Ask to delete',
            danger: true,
            onSubmit: async (values) => {
              await api('POST', '/v1/account/delete', values);
              session.me = null;
              render();
            },
          }) }, 'Ask to delete')),
    a.delete_after
      ? h('p', { class: 'muted' }, 'You asked for it. The account will be deleted on ', h('b', null, when(a.delete_after)), '.')
      : blocked.length
        ? h('div', { class: 'notice warn' }, 'Before you can ask for the account to be deleted:', h('ul', null, blocked.map((o) => h('li', null, o.why))))
        : h('p', { class: 'muted' }, `A request waits ${a.delete_after_days} days and can be taken back until then.`),
    a.organizations.length ? h('div', { class: 'card' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Organization'), h('th', null, 'Your role'), h('th', null, 'When the account is deleted'))),
      h('tbody', null, a.organizations.map((o) => h('tr', null,
        h('td', null, h('b', null, o.name)), h('td', null, o.role),
        h('td', null, o.on_delete === 'blocked' ? badge(after.blocked, 'warn') : after[o.on_delete])))))) : null);
}

// ---------- support ----------

const ticketState = (t, support) => badge(
  t.state === 'open' ? (support ? 'waits for you' : 'waits for support') : t.state === 'answered' ? (support ? 'answered' : 'answered: your turn') : 'closed',
  t.state === 'closed' ? '' : (t.state === 'open') === support ? 'warn' : 'ok');

// The count beside "Support" in the top bar is read when signing in; it is refreshed whenever the tickets are looked at.
async function refreshWaiting() {
  try { session.me.tickets_waiting = (await api('GET', '/v1/me')).tickets_waiting; } catch { /* stays as it was */ }
}

async function supportView() {
  const body = h('div', { class: 'narrow' });
  await refreshWaiting();
  replace(root, shell('support', body));
  const compose = (projects) => {
    const dialog = h('dialog', { class: 'dialog form wide', 'aria-label': 'New ticket' });
    const close = () => { dialog.close(); dialog.remove(); };
    const subject = h('input', { id: 'ticket-subject', autocomplete: 'off', placeholder: 'The deploy of shop stops at the migration' });
    const project = h('select', { id: 'ticket-project' }, h('option', { value: '' }, 'No project in particular'),
      projects.map((p) => h('option', { value: p.name }, p.name)));
    const message = h('textarea', { id: 'ticket-body', rows: 9, placeholder: 'What you did, what you expected, and what happened instead.' });
    const problem = h('div');
    const button = h('button', { class: 'primary', type: 'submit' }, 'Send');
    replace(dialog, h('form', { class: 'stack', onsubmit: async (event) => {
      event.preventDefault();
      button.disabled = true;
      try {
        const made = await api('POST', '/v1/tickets', { subject: subject.value, body: message.value, project: project.value || null });
        close();
        location.hash = `#/support/${made.id}`;
      } catch (error) { replace(problem, failure(error)); button.disabled = false; }
    } },
      h('h2', null, 'New ticket'),
      h('p', { class: 'muted' }, 'Everyone in your organization can read it and write in it. If it is about a project, name the project: its state right now is sent along, so nobody has to ask what you are looking at. Never paste a password or a token.'),
      h('div', null, h('label', { for: 'ticket-subject' }, 'Subject'), subject),
      h('div', null, h('label', { for: 'ticket-project' }, 'About'), project),
      h('div', null, h('label', { for: 'ticket-body' }, 'Message'), message),
      problem,
      h('div', { class: 'row' }, button, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel'))));
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    subject.focus();
  };
  const load = async () => {
    let data, projects = { projects: [] };
    try {
      data = await api('GET', '/v1/tickets');
      if (!data.support) projects = await api('GET', '/v1/projects');
    } catch (error) { return replace(body, failure(error)); }
    replace(body,
      h('div', { class: 'page-head' }, h('h1', { class: 'grow' }, data.support ? 'Tickets of every organization' : 'Support'),
        h('button', { class: data.support ? '' : 'primary', onclick: () => compose(projects.projects) }, 'New ticket')),
      data.support ? null : h('p', { class: 'muted' }, 'Write to the people who run this installation. Answers appear here; no email is sent, so look in again.'),
      data.tickets.length ? h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, '#'), h('th', null, 'Subject'), data.support ? h('th', null, 'Organization') : null,
          h('th', null, 'About'), h('th', null, ''), h('th', { class: 'right' }, 'Last written in'))),
        h('tbody', null, data.tickets.map((t) => h('tr', { class: 'link', onclick: () => { location.hash = `#/support/${t.id}`; } },
          h('td', { class: 'num muted' }, t.id),
          h('td', null, h('b', null, t.subject), h('span', { class: 'muted' }, ` · ${count(t.messages, 'message')}`)),
          data.support ? h('td', null, t.organization) : null,
          h('td', null, t.project || h('span', { class: 'muted' }, '—')),
          h('td', null, ticketState(t, data.support)),
          h('td', { class: 'num right muted' }, ago(Date.now() / 1000 - t.updated_at)))))))
        : h('div', { class: 'card empty' }, data.support ? 'No tickets.' : 'No tickets yet.'));
  };
  await load();
  stopView = poll(load, 15000);
}

async function ticketView(id) {
  const body = h('div', { class: 'narrow' });
  replace(root, shell('support', body));
  const message = h('textarea', { id: 'ticket-reply', rows: 5, placeholder: 'Write an answer' });
  const problem = h('div');
  const load = async () => {
    let t;
    try { t = await api('GET', `/v1/tickets/${encodeURIComponent(id)}`); } catch (error) { return replace(body, failure(error)); }
    const send = h('button', { class: 'primary', type: 'submit' }, t.state === 'closed' ? 'Send and reopen' : 'Send');
    const c = t.context;
    replace(body,
      h('div', { class: 'page-head' }, h('a', { href: '#/support' }, '← Tickets'), h('span', { class: 'grow' }), ticketState(t, t.support),
        t.state === 'closed' ? null : h('button', { class: 'small', onclick: async () => {
          try { await api('POST', `/v1/tickets/${t.id}/close`); } catch (error) { replace(problem, failure(error)); }
          await load();
        } }, 'Close the ticket')),
      h('h1', null, t.subject),
      h('p', { class: 'muted' }, `#${t.id} · ${t.organization}${t.project ? ` · about ${t.project}` : ''} · opened by ${t.created_by} on ${when(t.created_at)}`),
      // For whoever answers: what the project looked like when the ticket was written.
      c ? h('div', { class: 'card pad stack tight' },
        h('h3', null, `${t.project} when the ticket was written`),
        h('div', null, `revision ${c.revision} on ${c.host || 'no host'} · ${vcpu(c.reserved.cpu)} vCPU · ${size(c.reserved.memory_mb)}`,
          c.deploy ? ` · deploy ${c.deploy.number} ${c.deploy.state}${c.deploy.message ? `: ${c.deploy.message}` : ''}` : ''),
        c.pods.length ? h('table', null, h('tbody', null, c.pods.map((p) => h('tr', null,
          h('td', null, h('code', null, p.id)), h('td', null, p.phase || 'not reported'), h('td', null, p.health || ''),
          h('td', { class: 'muted' }, p.restarts ? count(p.restarts, 'restart') : ''),
          h('td', { class: 'muted' }, p.last_exit_reason || p.error || ''))))) : h('span', { class: 'muted' }, 'No pods.')) : null,
      h('div', { class: 'thread' }, t.messages.map((m) => h('div', { class: `card pad message ${m.from_support ? 'theirs' : ''}` },
        h('div', { class: 'row' }, h('b', { class: 'grow' }, m.author), h('span', { class: 'muted num' }, when(m.at))),
        h('div', { class: 'pre' }, m.body)))),
      h('form', { class: 'stack', onsubmit: async (event) => {
        event.preventDefault();
        send.disabled = true;
        try {
          await api('POST', `/v1/tickets/${t.id}/messages`, { body: message.value });
          message.value = '';
          replace(problem);
        } catch (error) { replace(problem, failure(error)); }
        await load();
      } }, message, problem, h('div', null, send)));
  };
  await load();
  refreshWaiting();
}

// ---------- billing ----------

// The member states first, then the countries customers most often come from besides.
const COUNTRIES = [['AT', 'Austria'], ['BE', 'Belgium'], ['BG', 'Bulgaria'], ['HR', 'Croatia'], ['CY', 'Cyprus'], ['CZ', 'Czechia'], ['DK', 'Denmark'],
  ['EE', 'Estonia'], ['FI', 'Finland'], ['FR', 'France'], ['DE', 'Germany'], ['GR', 'Greece'], ['HU', 'Hungary'], ['IE', 'Ireland'], ['IT', 'Italy'],
  ['LV', 'Latvia'], ['LT', 'Lithuania'], ['LU', 'Luxembourg'], ['MT', 'Malta'], ['NL', 'Netherlands'], ['PL', 'Poland'], ['PT', 'Portugal'],
  ['RO', 'Romania'], ['SK', 'Slovakia'], ['SI', 'Slovenia'], ['ES', 'Spain'], ['SE', 'Sweden'],
  ['GB', 'United Kingdom'], ['CH', 'Switzerland'], ['NO', 'Norway'], ['UA', 'Ukraine'], ['US', 'United States'], ['CA', 'Canada'], ['AU', 'Australia']];

const invoiceState = (i) => badge(i.state === 'open' ? 'to pay' : i.state, i.state === 'paid' ? 'ok' : i.state === 'open' ? 'warn' : '');
const share = (n) => String(Number(Number(n || 0).toFixed(3)));

// The lines of an invoice, or of a month so far: what was held, for what share of the month, and what it comes to.
function billingLines(lines) {
  return h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Project'),
      h('th', { class: 'right' }, 'vCPU × months'), h('th', { class: 'right' }, 'Memory, GB × months'), h('th', { class: 'right' }, 'Storage, GB × months'),
      h('th', { class: 'right' }, 'Amount'))),
    h('tbody', null, lines.map((l) => h('tr', null,
      h('td', null, h('b', null, l.project), l.kind === 'jobs' ? h('span', { class: 'muted' }, ' · runs of its jobs') : null),
      h('td', { class: 'num right' }, share(l.cpu_months), h('span', { class: 'muted' }, ` · ${money(l.cost.cpu)}`)),
      h('td', { class: 'num right' }, share(l.memory_gb_months), h('span', { class: 'muted' }, ` · ${money(l.cost.memory)}`)),
      h('td', { class: 'num right' }, share(l.volume_gb_months), h('span', { class: 'muted' }, ` · ${money(l.cost.volume)}`)),
      h('td', { class: 'num right' }, h('b', null, money(l.amount)))))));
}

// Two pages from one answer: `billing` is the month so far, the card and who is invoiced;
// `invoices` is the list of invoices, with paying them.
async function billingView(body, part) {
  const problem = h('div');
  const load = async () => {
    let b;
    try { b = await api('GET', '/v1/billing'); } catch (error) { return replace(body, failure(error)); }
    if (!b.enabled) {
      return replace(body, h('div', { class: 'card empty' }, session.me.operator
        ? 'This is the organization that runs the installation. It is not invoiced.'
        : 'This installation does not invoice. What a spec would cost is still shown in every plan.'));
    }
    const d = b.details || {};
    const input = (id, value, attrs) => h('input', { id, value: value || '', autocomplete: 'off', ...attrs });
    const name = input('bill-name', d.name);
    const address = h('textarea', { id: 'bill-address', rows: 3 });
    address.value = d.address || '';
    const vat = input('bill-vat', d.vat_id, { placeholder: 'DE123456789' });
    const known = COUNTRIES.some(([code]) => code === d.country);
    const country = h('select', { id: 'bill-country' },
      h('option', { value: '', selected: !d.country }, 'Choose…'),
      COUNTRIES.map(([code, label]) => h('option', { value: code, selected: code === d.country }, label)),
      // A country that is not in the list stays what it was.
      d.country && !known ? h('option', { value: d.country, selected: true }, d.country) : null);
    // What the EU's register said about the number, since it decides the tax.
    const checked = !d.vat ? null : d.vat.valid === true ? badge(`confirmed${d.vat.name ? `: ${d.vat.name}` : ''}`, 'ok')
      : d.vat.valid === false ? badge('not a number the EU register knows', 'bad')
      : b.tax ? badge('could not be checked yet; it is checked again before the next invoice', 'warn') : null;
    const email = input('bill-email', d.email, { type: 'email' });
    const budget = input('bill-budget', b.budget ?? '', { placeholder: 'none', inputmode: 'decimal' });
    const save = h('button', { class: 'primary', type: 'submit' }, 'Save');
    const missing = !(d.name && d.address);
    const pay = b.payments || { enabled: false };
    const attempts = pay.invoices || {};
    // Leaves for the provider's page; whoever comes back lands on this tab again.
    const leaveFor = async (event, ask) => {
      event.stopPropagation();
      event.target.disabled = true;
      try {
        const answer = await ask();
        if (answer.checkout) {
          const dest = safeCheckoutUrl(answer.checkout);
          if (!dest) throw new Error('The payment provider returned an invalid checkout URL.');
          location.href = dest;
          return;
        }
        replace(problem);
      } catch (error) { replace(cardProblem, failure(error)); }
      await load();
    };
    const cardProblem = h('div');
    const card = pay.card;
    const cardSection = !pay.enabled ? null : [
      h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Card'),
        !isOwner() ? null : card
          ? h('button', { class: 'danger', onclick: async (event) => {
              event.target.disabled = true;
              try { await api('DELETE', '/v1/billing/card'); } catch (error) { replace(cardProblem, failure(error)); }
              await load();
            } }, 'Remove the card')
          : h('button', { class: 'primary', onclick: (event) => leaveFor(event, () => api('POST', '/v1/billing/card')) }, 'Add a card')),
      cardProblem,
      h('div', { class: 'card pad' }, card
        ? [h('b', null, `${card.label || 'Card'} ending in ${card.last4 || '····'}`),
            card.expires ? h('span', { class: 'muted' }, ` · good until ${String(card.expires).slice(0, 7)}`) : null,
            h('p', { class: 'muted' }, 'Each invoice is charged to it when it is issued. The card itself is kept by the payment provider, not here.')]
        : h('span', { class: 'muted' }, 'No card. Invoices are paid one by one, with the button beside each, or as the invoice says. Adding a card charges nothing.')),
      pay.test ? h('p', { class: 'muted' }, 'Payments are in test mode: no money moves.') : null,
    ];
    const invoiceList =
      b.invoices.length ? h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, 'Month'), h('th', null, 'Number'), h('th', { class: 'right' }, 'Amount'),
          h('th', { class: 'right' }, 'Credit'), h('th', { class: 'right' }, 'To pay'), h('th', null, ''))),
        h('tbody', null, b.invoices.map((i) => h('tr', { class: 'link', onclick: () => { location.hash = `#/organization/billing/${encodeURIComponent(i.number)}`; } },
          h('td', null, h('b', null, i.period)), h('td', { class: 'mono' }, i.number),
          h('td', { class: 'num right' }, money(i.subtotal)), h('td', { class: 'num right' }, i.credit ? `−${money(i.credit)}` : ''),
          h('td', { class: 'num right' }, h('b', null, money(i.total))),
          h('td', { class: 'right' }, h('div', { class: 'row end' },
            i.state === 'open' && attempts[i.number] === 'failed' ? badge('the card was refused', 'bad') : null,
            i.state === 'open' && ['open', 'pending'].includes(attempts[i.number]) ? badge('payment under way', 'warn') : invoiceState(i),
            pay.enabled && isOwner() && i.state === 'open' && i.total > 0
              ? h('button', { class: 'small primary', onclick: (event) => leaveFor(event, () => api('POST', `/v1/billing/invoices/${encodeURIComponent(i.number)}/pay`)) },
                  card ? 'Charge the card' : 'Pay')
              : null)))))))
        : h('div', { class: 'card empty' }, 'No invoices yet. The first comes after the first month has ended.');
    const unpaid = b.suspended ? h('div', { class: 'notice bad' }, 'Deploys are on hold because an invoice is unpaid. What runs keeps running. Once the payment is recorded, the hold is lifted.') : null;
    if (part === 'invoices') {
      return replace(body,
        unpaid,
        h('div', { class: 'page-head' }, h('h2', { class: 'grow' }, 'Invoices')),
        cardProblem,
        h('div', { class: 'card pad facts-row' },
          h('div', null, h('div', { class: 'muted' }, 'To pay'), h('b', { class: 'num' }, money(b.unpaid))),
          h('div', null, h('div', { class: 'muted' }, 'Credit'), h('b', { class: 'num' }, money(b.credit))),
          h('div', null, h('div', { class: 'muted' }, 'Paid by'), h('b', null, pay.enabled ? (card ? `${card.label || 'card'} ending in ${card.last4 || '····'}` : 'one by one, no card') : 'as each invoice says'))),
        invoiceList,
        h('p', { class: 'muted' }, 'An invoice covers one calendar month and is issued after it has ended. The card and who the invoices go to are under ', h('a', { href: '#/organization/billing' }, 'Billing'), '.'));
    }
    replace(body,
      b.suspended ? h('div', { class: 'notice bad' }, 'Deploys are on hold because an invoice is unpaid. What runs keeps running. Once the payment is recorded, the hold is lifted.') : null,
      missing ? h('div', { class: 'notice warn' }, 'Before the first deploy, say below who the invoices go to.') : null,
      b.over_budget ? h('div', { class: 'notice warn' }, `This month has passed the ${money(b.budget)} you set as its budget. Nothing is stopped by that.`) : null,
      h('div', { class: 'card pad facts-row' },
        h('div', null, h('div', { class: 'muted' }, `${b.month.period} so far`), h('b', { class: 'num' }, money(b.month.so_far))),
        h('div', null, h('div', { class: 'muted' }, 'A whole month at what is reserved now'), h('b', { class: 'num' }, money(b.month.at_this_rate))),
        h('div', null, h('div', { class: 'muted' }, 'Credit'), h('b', { class: 'num' }, money(b.credit))),
        h('div', null, h('div', { class: 'muted' }, 'To pay'), h('b', { class: 'num' }, money(b.unpaid)))),
      h('p', { class: 'muted' }, `You pay for what the specs reserve, by the hour: ${money(b.prices.cpu)} per vCPU, ${money(b.prices.memory_gb)} per GB of memory and ${money(b.prices.volume_gb)} per GB of storage for a whole month. Each month is invoiced after it has ended, and credit is taken off first. `,
        b.tax ? `Prices are without VAT. An invoice adds ${b.tax.rate}% VAT, except for a business elsewhere in the EU whose VAT number the EU register confirms, and for customers outside the EU.`
          : 'Amounts are without tax.'),
      b.month.lines.length ? [h('div', { class: 'page-head' }, h('h2', null, 'This month so far')), h('div', { class: 'card' }, billingLines(b.month.lines))] : null,
      b.unpaid > 0 ? h('p', null, h('a', { href: '#/organization/invoices' }, `${money(b.unpaid)} to pay: see the invoices`)) : null,
      cardSection,
      h('div', { class: 'page-head' }, h('h2', null, 'Who the invoices go to')),
      isOwner() ? h('form', { class: 'card pad stack', onsubmit: async (event) => {
        event.preventDefault();
        save.disabled = true;
        try {
          await api('PUT', '/v1/billing/details', {
            name: name.value, address: address.value, country: country.value, vat_id: vat.value, email: email.value,
            budget: budget.value.trim() === '' ? null : Number(budget.value),
          });
          replace(problem);
          await load();
        } catch (error) { replace(problem, failure(error)); save.disabled = false; }
      } },
        h('div', null, h('label', { for: 'bill-name' }, 'Name of the company or person'), name),
        h('div', null, h('label', { for: 'bill-address' }, 'Address'), address),
        h('div', { class: 'row wrap top' },
          h('div', { class: 'grow' }, h('label', { for: 'bill-country' }, 'Country'), country),
          h('div', { class: 'grow' }, h('label', { for: 'bill-vat' }, 'VAT number, if there is one'), vat, checked ? h('p', null, checked) : null)),
        h('div', null, h('label', { for: 'bill-email' }, 'Where to send questions about invoices'), email),
        h('div', null, h('label', { for: 'bill-budget' }, 'A month should stay under'), budget,
          h('p', { class: 'muted' }, 'This page warns once a month passes the amount. Nothing is stopped.')),
        problem, h('div', null, save))
        : h('div', { class: 'card pad' }, d.name ? [h('b', null, d.name), h('div', { class: 'pre' }, d.address)] : h('span', { class: 'muted' }, 'Not filled in yet; an owner does that.')));
  };
  await load();
}

// One invoice, laid out to be printed or saved as a PDF from the browser.
async function invoiceView(number) {
  const body = h('div', { class: 'narrow' });
  replace(root, shell(session.me.operator ? 'invoices' : 'organization', body));
  let i;
  try { i = await api('GET', `/v1/billing/invoices/${encodeURIComponent(number)}`); } catch (error) { return replace(body, failure(error)); }
  const to = (i.content.to && i.content.to.details) || {};
  replace(body,
    h('div', { class: 'page-head no-print' },
      h('a', { href: session.me.operator && i.organization !== session.me.organization ? '#/invoices' : '#/organization/invoices' }, '← Invoices'),
      h('span', { class: 'grow' }),
      h('button', { onclick: () => window.print() }, 'Print or save as PDF')),
    h('div', { class: 'card pad invoice' },
      h('div', { class: 'row top' },
        h('div', { class: 'grow' }, h('h1', null, 'Invoice'), h('div', { class: 'mono' }, i.number)),
        h('div', { class: 'right' }, invoiceState(i), h('div', { class: 'muted' }, `issued ${new Date(i.issued_at * 1000).toLocaleDateString()}`),
          i.settled_at ? h('div', { class: 'muted' }, `${i.state} ${new Date(i.settled_at * 1000).toLocaleDateString()}${i.settled_note ? ` · ${i.settled_note}` : ''}`) : null)),
      h('div', { class: 'row top parties' },
        h('div', { class: 'grow' }, h('div', { class: 'muted' }, 'From'), h('div', { class: 'pre' }, i.content.from || 'The operators of this installation')),
        h('div', { class: 'grow' }, h('div', { class: 'muted' }, 'To'), h('b', null, to.name || i.organization),
          h('div', { class: 'pre' }, to.address || ''),
          to.country ? h('div', null, (COUNTRIES.find(([code]) => code === to.country) || [null, to.country])[1]) : null,
          to.vat_id ? h('div', null, `VAT number ${to.vat_id}`) : null)),
      h('p', null, 'For what the projects of ', h('b', null, i.organization), ' reserved in ', h('b', null, i.period), '.'),
      billingLines(i.content.lines),
      h('dl', { class: 'kv totals' },
        h('dt', null, 'Amount'), h('dd', { class: 'num' }, money(i.subtotal)),
        i.credit ? [h('dt', null, 'Credit'), h('dd', { class: 'num' }, `−${money(i.credit)}`)] : null,
        i.content.tax ? [h('dt', null, 'Without VAT'), h('dd', { class: 'num' }, money(i.net)),
          h('dt', null, `VAT ${i.vat_rate}%`), h('dd', { class: 'num' }, money(i.vat))] : null,
        h('dt', null, h('b', null, 'To pay')), h('dd', { class: 'num' }, h('b', null, money(i.total)))),
      i.content.tax ? h('p', null, i.content.tax.note) : null,
      h('p', { class: 'muted' }, `A whole month costs ${money(i.content.prices.cpu)} per vCPU, ${money(i.content.prices.memory_gb)} per GB of memory and ${money(i.content.prices.volume_gb)} per GB of storage; part of a month costs that part. Amounts are in ${i.currency}${i.content.tax ? '' : ', without tax'}.`)));
}

// Every invoice of the installation, for its operators: issue a month, record a payment, take one back.
async function invoicesView() {
  const body = h('div', { class: 'narrow' });
  replace(root, shell('invoices', body));
  const problem = h('div');
  const lastMonth = (() => { const d = new Date(); d.setUTCDate(1); d.setUTCMonth(d.getUTCMonth() - 1); return d.toISOString().slice(0, 7); })();
  const load = async () => {
    let data;
    try { data = await api('GET', '/v1/invoices'); } catch (error) { return replace(body, failure(error)); }
    const settle = (i, how) => formDialog({
      title: how === 'paid' ? `Invoice ${i.number} was paid` : `Take invoice ${i.number} back`,
      intro: how === 'paid' ? `Records that ${i.organization} paid ${money(i.total)}. This cannot be undone.`
        : `Voids the invoice of ${i.organization}. Credit it had taken is given back. This cannot be undone.`,
      fields: [{ key: 'note', label: 'Note', placeholder: how === 'paid' ? 'bank transfer of 3 December' : 'issued by mistake' }],
      submit: how === 'paid' ? 'Record the payment' : 'Void it', danger: how !== 'paid',
      onSubmit: async (values) => { await api('POST', `/v1/invoices/${encodeURIComponent(i.number)}/${how}`, { note: values.note }); await load(); },
    });
    replace(body,
      h('div', { class: 'page-head' }, h('h1', { class: 'grow' }, 'All invoices'),
        h('button', { class: 'primary', onclick: () => formDialog({
          title: 'Issue a month\'s invoices',
          intro: 'Writes the invoice of every organization that reserved something in that month and has none for it yet. This happens by itself within an hour of a month ending; here it can be done at once.',
          fields: [{ key: 'period', label: 'Month', value: lastMonth }],
          submit: 'Issue',
          onSubmit: async (values) => {
            const done = await api('POST', '/v1/invoices/issue', { period: values.period });
            replace(problem, h('div', { class: 'notice ok' }, done.issued.length ? `Issued ${done.issued.join(', ')}.` : 'There was nothing left to issue for that month.'));
            await load();
          },
        }) }, 'Issue a month')),
      problem,
      data.invoices.length ? h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, 'Organization'), h('th', null, 'Month'), h('th', null, 'Number'),
          h('th', { class: 'right' }, 'To pay'), h('th', null, ''), h('th', null, ''))),
        h('tbody', null, data.invoices.map((i) => h('tr', null,
          h('td', null, h('b', null, i.organization)), h('td', null, i.period),
          h('td', null, h('a', { class: 'mono', href: `#/organization/billing/${encodeURIComponent(i.number)}` }, i.number)),
          h('td', { class: 'num right' }, h('b', null, money(i.total)), i.credit ? h('span', { class: 'muted' }, ` after ${money(i.credit)} of credit`) : null),
          h('td', null, invoiceState(i), i.settled_note ? h('span', { class: 'muted' }, ` ${i.settled_note}`) : null),
          h('td', { class: 'right' }, i.state === 'open' ? h('div', { class: 'row end' },
            h('button', { class: 'small', onclick: () => settle(i, 'paid') }, 'Paid'),
            h('button', { class: 'small danger', onclick: () => settle(i, 'void') }, 'Void')) : null))))))
        : h('div', { class: 'card empty' }, 'No invoices have been issued.'));
  };
  await load();
}

// ---------- organizations, for the installation's operators ----------

async function organizationsView() {
  const body = h('div', { class: 'narrow' });
  replace(root, shell('organizations', body));
  const load = async () => {
    let data;
    try { data = await api('GET', '/v1/organizations'); } catch (error) { return replace(body, failure(error)); }
    const cell = (used, most, show) => h('td', { class: 'num right' }, show(used), h('span', { class: 'muted' }, most === null ? '' : ` of ${show(most)}`));
    replace(body,
      h('div', { class: 'page-head' }, h('h1', null, 'All organizations')),
      h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, 'Name'), h('th', { class: 'right' }, 'Members'), h('th', { class: 'right' }, 'Projects'),
          h('th', { class: 'right' }, 'vCPU'), h('th', { class: 'right' }, 'Memory'), h('th', { class: 'right' }, 'Storage'),
          h('th', { class: 'right' }, 'Credit'), h('th', { class: 'right' }, 'Unpaid'), h('th', null, ''))),
        h('tbody', null, data.organizations.map((o) => h('tr', null,
          h('td', null, h('b', null, o.name), o.operator ? h('span', { class: 'muted' }, ' · runs the installation') : null,
            o.suspended ? [' ', badge('deploys on hold', 'bad')] : null,
            o.closed ? [' ', badge('closed', '')] : null),
          h('td', { class: 'num right' }, o.members), h('td', { class: 'num right' }, o.projects),
          cell(o.reserved.cpu, o.limit.cpu, vcpu), cell(o.reserved.memory_mb, o.limit.memory_mb, size), cell(o.reserved.volume_mb, o.limit.volume_mb, size),
          h('td', { class: 'num right' }, o.operator ? '' : money(o.credit)),
          h('td', { class: 'num right' }, o.operator ? '' : o.unpaid ? h('b', null, money(o.unpaid)) : money(0)),
          h('td', { class: 'right' }, h('div', { class: 'row end' },
            o.operator ? null : h('button', { class: 'small', onclick: () => formDialog({
              title: `Credit for ${o.name}`,
              intro: `It has ${money(o.credit)} now. Credit is taken off its next invoices before anything is owed. A negative amount takes credit away.`,
              fields: [{ key: 'amount', label: 'Amount', placeholder: '50' }, { key: 'note', label: 'What for', placeholder: 'paid in advance' }],
              submit: 'Give credit',
              onSubmit: async (values) => {
                await api('POST', `/v1/organizations/${encodeURIComponent(o.name)}/credit`, { amount: Number(values.amount), note: values.note });
                await load();
              },
            }) }, 'Credit'),
            o.operator ? null : h('button', { class: `small ${o.suspended ? '' : 'danger'}`, onclick: async () => {
              try { await api('PUT', `/v1/organizations/${encodeURIComponent(o.name)}/suspended`, { suspended: !o.suspended }); } catch { /* shown on reload */ }
              await load();
            } }, o.suspended ? 'Lift the hold' : 'Hold deploys'),
            h('button', { class: 'small', onclick: () => formDialog({
            title: `Limits of ${o.name}`,
            intro: 'What its projects may reserve together. An empty field is no limit. Lowering a limit stops nothing that runs; it refuses growth.',
            fields: [
              { key: 'cpu', label: 'vCPU', value: o.limit.cpu ?? '' },
              { key: 'memory_mb', label: 'Memory, MB', value: o.limit.memory_mb ?? '' },
              { key: 'volume_mb', label: 'Storage, MB', value: o.limit.volume_mb ?? '' }],
            onSubmit: async (values) => {
              const number = (text) => (text === '' ? null : Number(text));
              const limits = { cpu: number(values.cpu), memory_mb: number(values.memory_mb), volume_mb: number(values.volume_mb) };
              if (Object.values(limits).some((v) => v !== null && !(v >= 0))) throw new Error('A limit is a number, or empty for none.');
              await api('PUT', `/v1/organizations/${encodeURIComponent(o.name)}/limit`, limits);
              await load();
            },
          }) }, 'Limits')))))))));
  };
  await load();
}

// ---------- projects ----------

async function projectsView() {
  const body = h('div', { class: 'narrow' });
  replace(root, shell('projects', body));
  const load = async () => {
    let data;
    try { data = await api('GET', '/v1/projects'); } catch (error) { return replace(body, failure(error)); }
    setProjectLinks(data.projects.map((p) => p.name));
    const rows = data.projects.map((p) => h('tr', { class: 'link', onclick: () => { location.hash = `#/projects/${encodeURIComponent(p.name)}`; } },
      h('td', null, h('b', null, p.name)),
      h('td', null, p.zone || h('span', { class: 'muted' }, 'not placed')),
      h('td', null, p.host || '—'),
      h('td', { class: 'num right' }, p.pods),
      h('td', { class: 'num right' }, `${vcpu(p.reserved.cpu)} vCPU · ${p.reserved.memory_mb} MB`),
      h('td', { class: 'num right' }, money(p.cost_monthly))));
    replace(body,
      h('div', { class: 'page-head' },
        h('h1', { class: 'grow' }, 'Projects'),
        canWrite() ? h('button', { class: 'primary', onclick: () => { location.hash = '#/new'; } }, 'New project') : null),
      data.projects.length
        ? h('div', { class: 'card' }, h('table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'Name'), h('th', null, 'Zone'), h('th', null, 'Host'),
              h('th', { class: 'right' }, 'Pods'), h('th', { class: 'right' }, 'Reserved'), h('th', { class: 'right' }, 'Per month'))),
            h('tbody', null, rows)))
        : h('div', { class: 'card empty' }, 'No projects yet. A project starts with its first spec.'));
  };
  await load();
  stopView = poll(load, 5000);
}

// ---------- the terminal's drawing code, fetched when first needed ----------

let terminalLibrary = null;
function loadTerminalLibrary() {
  if (!terminalLibrary) {
    const script = (src) => new Promise((resolve, reject) => {
      const el = document.createElement('script');
      el.src = src;
      el.onload = resolve;
      el.onerror = () => reject(new Error(`Cannot load ${src}.`));
      document.head.append(el);
    });
    document.head.append(h('link', { rel: 'stylesheet', href: '/vendor/xterm.css' }));
    terminalLibrary = script('/vendor/xterm.js').then(() => script('/vendor/addon-fit.js'))
      .catch((error) => { terminalLibrary = null; throw error; });
  }
  return terminalLibrary;
}

// The sixteen colours programs ask for by name, chosen to read well on each background.
const TERMINAL_COLOURS = {
  light: {
    black: '#0a0a0a', red: '#dc2626', green: '#15803d', yellow: '#a16207', blue: '#2563eb', magenta: '#9333ea', cyan: '#0e7490', white: '#737373',
    brightBlack: '#525252', brightRed: '#b91c1c', brightGreen: '#166534', brightYellow: '#854d0e', brightBlue: '#1d4ed8', brightMagenta: '#7e22ce', brightCyan: '#155e75', brightWhite: '#0a0a0a',
  },
  dark: {
    black: '#404040', red: '#f87171', green: '#4ade80', yellow: '#facc15', blue: '#60a5fa', magenta: '#c084fc', cyan: '#22d3ee', white: '#d4d4d4',
    brightBlack: '#a3a3a3', brightRed: '#fca5a5', brightGreen: '#86efac', brightYellow: '#fde047', brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#67e8f9', brightWhite: '#fafafa',
  },
};

// Written out rather than read from the stylesheet: the terminal understands fewer
// ways of naming a colour than the stylesheet uses. The background is the card's.
function terminalTheme() {
  const dark = isDark();
  return {
    background: dark ? '#171717' : '#ffffff', foreground: dark ? '#fafafa' : '#0a0a0a',
    cursor: dark ? '#f0c648' : '#c99a12', cursorAccent: dark ? '#171717' : '#ffffff',
    selectionBackground: dark ? 'rgba(250, 250, 250, 0.22)' : 'rgba(10, 10, 10, 0.14)',
    ...(dark ? TERMINAL_COLOURS.dark : TERMINAL_COLOURS.light),
  };
}

// How a shell's end reads to a person.
function shellEnding(exit) {
  if (exit.message) return exit.message;
  if (exit.code === 0) return 'The shell ended.';
  if (exit.code === 126 || exit.code === 127) return 'This image has no shell to start, so there is nothing to type into.';
  if (exit.code === 125) return 'The pod\'s container is not running.';
  if (exit.code === 137 || exit.code === null || exit.code === undefined) return 'The shell was stopped; the pod may have been replaced.';
  return `The shell ended with exit code ${exit.code}.`;
}

// ---------- the side panel can be made wider or narrower ----------
//
// The width is a convenience of this browser, not project state.

const SIDE_KEY = 'fyrtal.side-width';
const SIDE_DEFAULT = 480;
const SIDE_MIN = 320;
const MAP_MIN = 280;

function savedSideWidth() {
  try {
    const value = Number(localStorage.getItem(SIDE_KEY));
    return Number.isFinite(value) && value > 0 ? value : SIDE_DEFAULT;
  } catch { return SIDE_DEFAULT; }
}

function applySideWidth(workspace, width) {
  const room = workspace.clientWidth || window.innerWidth;
  const clamped = Math.round(Math.max(SIDE_MIN, Math.min(width, Math.max(SIDE_MIN, room - MAP_MIN))));
  workspace.style.setProperty('--side', `${clamped}px`);
  return clamped;
}

function sideSplitter(workspaceOf) {
  const el = h('div', {
    class: 'splitter', role: 'separator', tabindex: '0',
    'aria-orientation': 'vertical', 'aria-label': 'Width of the side panel',
    title: 'Drag to resize. Double-click to reset.',
  });
  const set = (width, keep) => {
    const applied = applySideWidth(workspaceOf(), width);
    el.setAttribute('aria-valuenow', String(applied));
    if (keep) { try { localStorage.setItem(SIDE_KEY, String(applied)); } catch { /* not kept */ } }
    return applied;
  };
  const current = () => el.parentElement.getBoundingClientRect().width;
  el.addEventListener('pointerdown', (down) => {
    if (down.button !== 0) return;
    down.preventDefault();
    const workspace = workspaceOf();
    const right = workspace.getBoundingClientRect().right;
    let width = current();
    el.setPointerCapture(down.pointerId);
    workspace.classList.add('resizing');
    const move = (event) => { width = set(right - event.clientX, false); };
    const up = () => {
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
      el.removeEventListener('pointercancel', up);
      workspace.classList.remove('resizing');
      set(width, true);
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
    el.addEventListener('pointercancel', up);
  });
  el.addEventListener('dblclick', () => set(SIDE_DEFAULT, true));
  el.addEventListener('keydown', (event) => {
    const step = event.shiftKey ? 80 : 20;
    if (event.key === 'ArrowLeft') set(current() + step, true);
    else if (event.key === 'ArrowRight') set(current() - step, true);
    else if (event.key === 'Home') set(SIDE_DEFAULT, true);
    else return;
    event.preventDefault();
  });
  return el;
}

// ---------- copyable snippets, ANSI logs, and YAML diffs ----------

function copySnippet(codeText, label) {
  const btn = h('button', {
    type: 'button', class: 'small copy-btn',
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(codeText);
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = label || 'Copy'; }, 1600);
      } catch { /* clipboard unavailable */ }
    },
  }, label || 'Copy');
  return h('div', { class: 'snippet' }, h('pre', { class: 'mono' }, codeText), btn);
}

function diffView(before, after) {
  const diff = SpecEdit.diffLines(before || '', after || '');
  if (!diff.changed) return h('p', { class: 'muted' }, 'No lines changed.');
  return h('div', { class: 'diff', role: 'region', 'aria-label': 'Spec changes' },
    diff.hunks.map((hunk) => [
      h('div', { class: 'diff-hunk' }, hunk.header),
      hunk.lines.map((l) => h('div', { class: `diff-line ${l.kind}` },
        h('span', { class: 'ln' }, l.oldNo ?? ''),
        h('span', { class: 'ln' }, l.newNo ?? ''),
        h('span', { class: 'sig' }, l.kind === 'add' ? '+' : l.kind === 'del' ? '−' : ' '),
        h('span', null, l.text))),
    ]));
}

const ANSI_FG = {
  30: 'ansi-gray', 31: 'ansi-red', 32: 'ansi-green', 33: 'ansi-yellow',
  34: 'ansi-blue', 35: 'ansi-magenta', 36: 'ansi-cyan', 37: '',
  90: 'ansi-gray', 91: 'ansi-red', 92: 'ansi-green', 93: 'ansi-yellow',
  94: 'ansi-blue', 95: 'ansi-magenta', 96: 'ansi-cyan', 97: '',
};

// Renders text containing ANSI SGR colour/style codes into safe DOM nodes (never innerHTML).
function renderAnsi(raw) {
  const text = String(raw ?? '');
  if (!text.includes('\x1b')) return text;
  const cleaned = text.replace(/\x1b\[[0-9;?]*[A-Za-ln-z]/g, '');
  const parts = cleaned.split(/\x1b\[([0-9;]*)m/);
  if (parts.length === 1) return cleaned;
  const out = [];
  let fg = '', bold = false, dim = false;
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 1) {
      const codes = parts[i] === '' ? [0] : parts[i].split(';').map((x) => Number(x || 0));
      for (const c of codes) {
        if (c === 0) { fg = ''; bold = false; dim = false; }
        else if (c === 1) bold = true;
        else if (c === 2) dim = true;
        else if (c === 22) { bold = false; dim = false; }
        else if (c === 39) fg = '';
        else if (Object.hasOwn(ANSI_FG, c)) fg = ANSI_FG[c];
      }
      continue;
    }
    if (!parts[i]) continue;
    const cls = [fg, bold ? 'ansi-bold' : '', dim ? 'ansi-dim' : ''].filter(Boolean).join(' ');
    out.push(cls ? h('span', { class: cls }, parts[i]) : parts[i]);
  }
  return out;
}

// Extracts 1-based line numbers mentioned in parser/validation errors.
function errorLineNumbers(error) {
  const set = new Set();
  const texts = [error && error.message, ...((error && error.problems) || [])].filter(Boolean);
  for (const t of texts) {
    for (const m of String(t).matchAll(/\bline\s+(\d+)\b/gi)) set.add(Number(m[1]));
  }
  return set;
}

// ---------- the spec editor: plan first, then apply ----------

// `name()` gives the project the spec is for. `onPlan(result)` is told about
// every plan, and `onApplied(result)` once a spec has been applied.
function specEditor({ name, text, baseText, onPlan, onApplied, onEdit }) {
  const area = h('textarea', { class: 'code', spellcheck: 'false', 'aria-label': 'Application spec', value: text });
  const gutter = h('div', { class: 'code-gutter', 'aria-hidden': 'true' });
  const wrap = h('div', { class: 'code-wrap' }, gutter, area);
  const out = h('div', { class: 'stack tight' });
  const planButton = h('button', null, 'Plan');
  const applyButton = h('button', { class: 'primary', disabled: true }, 'Apply');
  let plannedText = null;
  let badLines = new Set();

  const updateGutter = () => {
    const total = Math.max(1, area.value.split('\n').length);
    replace(gutter, Array.from({ length: total }, (_, idx) => {
      const ln = idx + 1;
      return h('div', { class: badLines.has(ln) ? 'err' : '' }, String(ln));
    }));
    gutter.scrollTop = area.scrollTop;
  };
  area.addEventListener('scroll', () => { gutter.scrollTop = area.scrollTop; });
  updateGutter();

  const path = () => `/v1/projects/${encodeURIComponent(name())}/spec`;
  const busy = (on) => { planButton.disabled = on; if (on) applyButton.disabled = true; };

  const showPlan = (result, applied) => {
    const cost = result.cost;
    const prevText = typeof baseText === 'function' ? baseText() : (baseText || '');
    const showDiff = !applied && result.changed && prevText && prevText !== area.value;
    replace(out,
      applied ? h('div', { class: 'notice ok' }, `Revision ${result.revision} is being deployed. The map shows its progress.`) : null,
      !result.changed ? h('div', { class: 'notice' }, 'Nothing to change: this is the spec that is already running.') : null,
      cost ? h('div', { class: 'plan-cost' },
        h('span', { class: 'now num' }, money(cost.monthly)), h('span', { class: 'muted' }, 'per month'),
        cost.previous_monthly !== cost.monthly && cost.previous_monthly > 0
          ? h('span', { class: 'muted num' }, `was ${money(cost.previous_monthly)}`) : null) : null,
      result.reserved ? h('div', { class: 'muted num' },
        `${vcpu(result.reserved.cpu)} vCPU · ${result.reserved.memory_mb} MB memory · ${result.reserved.volume_mb} MB volumes · host ${result.host}`) : null,
      result.plan && result.plan.notes.length ? h('ul', { class: 'notice' }, result.plan.notes.map((n) => h('li', null, n))) : null,
      showDiff ? h('details', { open: true },
        h('summary', { class: 'muted' }, 'Changes against the running spec'),
        diffView(prevText, area.value)) : null,
      result.not_yet_applied && result.not_yet_applied.length
        ? h('div', { class: 'notice warn' }, 'Accepted but not acted on yet:', h('ul', null, result.not_yet_applied.map((n) => h('li', null, n)))) : null);
  };

  const plan = async () => {
    busy(true);
    badLines = new Set();
    updateGutter();
    replace(out, h('span', { class: 'muted' }, 'Working out the plan…'));
    try {
      const result = await api('PUT', `${path()}?dry_run=true`, area.value);
      plannedText = area.value;
      showPlan(result, false);
      applyButton.disabled = !result.changed || !canWrite();
      if (onPlan) onPlan(result);
    } catch (error) {
      plannedText = null;
      badLines = errorLineNumbers(error);
      updateGutter();
      replace(out, failure(error));
      if (onPlan) onPlan(null);
    }
    planButton.disabled = false;
  };
  planButton.addEventListener('click', plan);

  applyButton.addEventListener('click', async () => {
    // Only the exact text that was planned can be applied.
    if (area.value !== plannedText) return;
    busy(true);
    try {
      const result = await api('PUT', path(), area.value);
      showPlan(result, true);
      plannedText = null;
      if (onApplied) onApplied(result);
    } catch (error) {
      badLines = errorLineNumbers(error);
      updateGutter();
      replace(out, failure(error));
    }
    planButton.disabled = false;
  });

  area.addEventListener('input', () => {
    applyButton.disabled = true;
    if (badLines.size) badLines = new Set();
    updateGutter();
    if (onEdit) onEdit(area.value);
  });
  // Tab indents instead of leaving the editor; Cmd/Ctrl+S or Cmd/Ctrl+Enter plans.
  area.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && (event.key.toLowerCase() === 's' || event.key === 'Enter')) {
      event.preventDefault();
      if (!planButton.disabled) plan();
      return;
    }
    if (event.key !== 'Tab' || event.shiftKey) return;
    event.preventDefault();
    area.setRangeText('  ', area.selectionStart, area.selectionEnd, 'end');
    area.dispatchEvent(new Event('input'));
  });

  const foot = h('div', { class: 'editor-foot' },
    h('div', { class: 'row' }, planButton, applyButton,
      h('span', { class: 'muted grow' }, 'A plan changes nothing. Apply runs the plan you last saw.')),
    out);
  return {
    area, wrap, foot, plan,
    setText(value) { area.value = value; applyButton.disabled = true; plannedText = null; badLines = new Set(); updateGutter(); replace(out); },
    // Puts the lines of one resource in view and marks them.
    reveal(startLine, endLine) {
      const lines = area.value.split('\n');
      const offset = (n) => lines.slice(0, n).join('\n').length + (n > 0 ? 1 : 0);
      area.focus();
      area.setSelectionRange(offset(startLine), Math.max(offset(startLine), offset(endLine) - 1));
      const lineHeight = parseFloat(getComputedStyle(area).lineHeight) || 20;
      area.scrollTop = Math.max(0, startLine * lineHeight - 40);
      gutter.scrollTop = area.scrollTop;
    },
  };
}

const STARTER_TEMPLATES = [
  {
    key: 'web',
    label: 'Web service',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  services:
    web:
      image: docker.io/library/nginx:1.27
      port: 80
      public: true
      replicas: 1
      resources:
        cpu: 0.2
        memory: 128Mi
`,
  },
  {
    key: 'fullstack',
    label: 'Web + Postgres + Redis',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  services:
    api:
      image: ghcr.io/acme/api:v1
      port: 8080
      public: true
      replicas: 2
      uses: [main, cache]
      resources:
        cpu: 0.5
        memory: 512Mi
  jobs:
    migrate:
      image: ghcr.io/acme/api:v1
      command: ["./migrate", "up"]
      run: beforeDeploy
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 10Gi
    cache:
      engine: redis
      storage: 2Gi
`,
  },
  {
    key: 'grpc',
    label: 'gRPC / HTTP2',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  services:
    rpc:
      image: ghcr.io/acme/rpc:v1
      port: 50051
      protocol: grpc
      public: true
      replicas: 2
      placement: spread
      resources:
        cpu: 0.5
        memory: 256Mi
`,
  },
  {
    key: 'worker',
    label: 'Cron + S3 bucket',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  secrets: [S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY]
  buckets:
    reports:
      endpoint: https://s3.eu-central-1.amazonaws.com
      bucket: my-reports
      region: eu-central-1
      accessKeySecret: S3_ACCESS_KEY_ID
      secretKeySecret: S3_SECRET_ACCESS_KEY
  jobs:
    nightly:
      image: ghcr.io/acme/worker:v1
      command: ["./export-reports"]
      run: schedule
      schedule: "0 2 * * *"
      uses: [reports]
`,
  },
  {
    key: 'observability',
    label: 'Loki + Prometheus',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  logs:
    loki: loki
  services:
    loki:
      image: docker.io/grafana/loki:3.0.0
      port: 3100
      volume:
        mount: /loki
        size: 10Gi
        uid: 10001
        gid: 10001
      resources:
        cpu: 0.5
        memory: 512Mi
    prometheus:
      image: docker.io/prom/prometheus:v2.53.0
      port: 9090
      scrapes: true
      volume:
        mount: /prometheus
        size: 10Gi
        uid: 65534
        gid: 65534
      resources:
        cpu: 0.5
        memory: 512Mi
`,
  },
  {
    key: 'victorialogs',
    label: 'VictoriaLogs',
    build: (name, zone) => `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: ${name || 'my-app'}
spec:
  zone: ${zone}
  logs:
    victoriaLogs: vlogs
  services:
    vlogs:
      image: docker.io/victoriametrics/victoria-logs:v1.15.0
      port: 9428
      public: true
      volume:
        mount: /victoria-logs-data
        size: 10Gi
      resources:
        cpu: 0.25
        memory: 256Mi
`,
  },
];

function specTemplate(name, zone, key = 'web') {
  const found = STARTER_TEMPLATES.find((t) => t.key === key) || STARTER_TEMPLATES[0];
  return found.build(name, zone);
}

async function newProjectView() {
  let zone = 'eu-de-1';
  try {
    const zones = (await api('GET', '/v1/zone-names')).zones;
    if (zones.length) zone = zones[0];
  } catch { /* the default stays */ }

  const nameInput = h('input', { id: 'project-name', placeholder: 'my-app', autocomplete: 'off' });
  let untouched = true;
  let chosenTemplate = 'web';
  const templateBar = h('div', { class: 'templates' });
  const editor = specEditor({
    name: () => nameInput.value.trim() || 'my-app',
    text: specTemplate('', zone, chosenTemplate),
    onEdit: () => { untouched = false; },
    onApplied: () => { location.hash = `#/projects/${encodeURIComponent(nameInput.value.trim() || 'my-app')}`; },
  });
  const drawTemplates = () => replace(templateBar, STARTER_TEMPLATES.map((t) => h('button', {
    type: 'button', class: `pill ${chosenTemplate === t.key ? 'active' : ''}`,
    onclick: () => {
      chosenTemplate = t.key;
      untouched = true;
      editor.setText(specTemplate(nameInput.value.trim(), zone, chosenTemplate));
      drawTemplates();
    },
  }, t.label)));
  drawTemplates();
  nameInput.addEventListener('input', () => {
    if (untouched) editor.setText(specTemplate(nameInput.value.trim(), zone, chosenTemplate));
  });
  editor.area.rows = 22;

  // Coming from another platform: its configuration is translated into a first spec.
  const importer = h('div', { class: 'card pad stack' });
  const found = h('div', { class: 'stack' });
  const source = h('select', { id: 'import-source' },
    [['', 'Recognise it'], ['compose', 'docker-compose.yml'], ['heroku', 'Heroku Procfile'], ['fly', 'fly.toml'], ['kubernetes', 'Kubernetes manifests']]
      .map(([value, label]) => h('option', { value }, label)));
  const main = h('textarea', { id: 'import-main', class: 'code', rows: 8, spellcheck: 'false', placeholder: 'Paste a docker-compose.yml, a Procfile, a fly.toml or Kubernetes manifests (what helm template prints)' });
  const extra = h('textarea', { id: 'import-extra', class: 'code', rows: 4, spellcheck: 'false', placeholder: 'app.json, if the app has one' });
  const image = h('input', { id: 'import-image', placeholder: 'ghcr.io/you/app:1.0', autocomplete: 'off', spellcheck: 'false' });
  const extraRow = h('div', null, h('label', { for: 'import-extra' }, 'app.json'), extra);
  const imageRow = h('div', null, h('label', { for: 'import-image' }, 'Image'), image,
    h('p', { class: 'muted' }, 'Fyrtal runs images and does not build them. Where the file names no image, this one is used.'));
  const fromFile = h('input', { type: 'file', class: 'quiet', 'aria-label': 'Choose the file', onchange: async (event) => {
    const file = event.target.files[0];
    if (file) { main.value = await file.text(); showFor(); }
  } });
  // app.json belongs to Heroku only; compose files name their images themselves.
  const showFor = () => {
    const kind = source.value || (/^\s*[A-Za-z0-9_-]+:\s+\S/m.test(main.value) && !/^\s*(services|apiVersion):/m.test(main.value) ? 'heroku' : '');
    extraRow.hidden = kind !== 'heroku';
  };
  source.addEventListener('change', showFor);
  main.addEventListener('input', showFor);
  const translate = h('button', { class: 'primary', type: 'button', onclick: async () => {
    const project = nameInput.value.trim();
    if (!project) { replace(found, h('div', { class: 'notice bad' }, 'Give the project a name first.')); nameInput.focus(); return; }
    translate.disabled = true;
    try {
      const result = await api('POST', '/v1/import', { project, source: source.value, main: main.value, extra: extra.value, image: image.value, zone });
      untouched = false;
      editor.setText(result.spec);
      const withValue = result.secrets.filter((x) => x.value !== null);
      const without = result.secrets.filter((x) => x.value === null);
      const setNow = h('button', { class: 'small primary', type: 'button', onclick: async () => {
        setNow.disabled = true;
        try {
          await api('POST', `/v1/projects/${encodeURIComponent(project)}/secrets`, Object.fromEntries(withValue.map((x) => [x.name, x.value])));
          setNow.replaceWith(badge('stored', 'ok'));
          editor.plan();
        } catch (error) { setNow.disabled = false; found.append(failure(error)); }
      } }, count(withValue.length, 'Store it', `Store all ${withValue.length}`));
      const order = { warning: 0, info: 1 };
      replace(found,
        h('div', { class: 'notice ok' }, 'The spec below is the translation. Read it, then plan and apply it like any other.'),
        result.problems.length ? h('div', { class: 'notice bad' }, 'It is not valid yet:', h('ul', null, result.problems.map((x) => h('li', null, x)))) : null,
        withValue.length ? h('div', { class: 'notice' }, h('div', { class: 'row wrap' },
          h('span', { class: 'grow' }, `${count(withValue.length, 'secret was', 'secrets were')} found with a value: `,
            withValue.map((x, i) => [i ? ', ' : '', h('code', null, x.name)]), '. A deploy needs them stored.'), setNow)) : null,
        without.length ? h('div', { class: 'notice warn' }, 'To set by hand on the Secrets tab, their values are not in the file: ',
          without.map((x, i) => [i ? ', ' : '', h('code', null, x.name)]), '.') : null,
        result.notes.length ? h('ul', { class: 'import-notes' }, [...result.notes].sort((a, b) => order[a.level] - order[b.level]).map((n) =>
          h('li', { class: n.level }, badge(n.level === 'warning' ? 'check' : 'note', n.level === 'warning' ? 'warn' : ''), ' ',
            n.about ? [h('b', null, n.about), ': '] : null, n.text))) : null);
      editor.plan();
    } catch (error) {
      replace(found, failure(error));
    }
    translate.disabled = false;
  } }, 'Translate into a spec');
  const opened = h('details', null,
    h('summary', null, h('b', null, 'Coming from another platform?'), h('span', { class: 'muted' }, ' Translate a docker-compose.yml, a Heroku Procfile, a fly.toml or Kubernetes manifests into a spec.')),
    h('div', { class: 'stack import-form' },
      h('div', { class: 'row wrap' }, h('div', null, h('label', { for: 'import-source' }, 'What is it'), source), fromFile),
      h('div', null, h('label', { for: 'import-main' }, 'The file'), main),
      extraRow, imageRow,
      h('div', null, translate)));
  replace(importer, opened, found);
  showFor();

  replace(root, shell('projects', h('div', { class: 'narrow stack' },
    h('div', { class: 'page-head' }, h('h1', null, 'New project')),
    h('div', { class: 'card pad stack' },
      h('div', null, h('label', { for: 'project-name' }, 'Name'), nameInput,
        h('p', { class: 'muted' }, 'Lowercase letters, digits and dashes. It must match metadata.name in the spec.'))),
    importer,
    h('div', { class: 'card pad stack' },
      h('div', { class: 'stack tight' }, h('label', null, 'Start from a template'), templateBar),
      h('div', null, h('label', null, 'Spec'), editor.wrap)),
    h('div', { class: 'card' }, editor.foot))));
}

// ---------- one project ----------

const NODE = { w: 204, h: 68, gapX: 96, gapY: 26 };

function podsOf(data, name) {
  return (data.pods || []).filter((p) => p.service === name);
}

function functionsOf(data, name) {
  return (data.functions || []).filter((f) => f.name === name);
}

// The state of a public hostname is the state of its certificate.
function ingressState(data, node) {
  const known = (data.hostnames || []).find((x) => x.hostname === node.name);
  if (!known) return { cls: '', text: 'not deployed yet' };
  if (known.certificate === 'issued') {
    return known.issuer === 'own' ? { cls: 'warn', text: 'HTTPS · own certificate' } : { cls: 'ok', text: 'HTTPS · certificate issued' };
  }
  return known.certificate === 'failed' ? { cls: 'bad', text: 'no certificate' } : { cls: 'warn', text: 'waiting for a certificate' };
}

// What a resource's pods add up to: a colour and a sentence.
function nodeState(data, node) {
  if (node.kind === 'ingress') return ingressState(data, node);
  if (node.kind === 'bucket') {
    const known = (data.buckets || []).find((b) => b.name === node.name);
    const label = node.external ? '3rd-party S3' : (node.public ? 'managed S3 · public' : 'managed S3');
    if (!known) return { cls: '', text: `${label} · not deployed yet` };
    return { cls: known.state === 'attached' ? 'ok' : 'warn', text: `${label} · ${known.bucket}` };
  }
  if (node.kind === 'function') {
    const fns = functionsOf(data, node.name);
    const now = Date.now() / 1000;
    const due = (data.schedules || []).find((x) => x.job === node.name);
    if (!fns.length) {
      return { cls: '', text: node.schedule ? `scale-to-zero · ${node.schedule}` : 'scale-to-zero · not deployed' };
    }
    const bad = fns.some((f) => f.phase === 'failed' || f.health === 'unhealthy');
    const warn = fns.some((f) => f.health === 'degraded');
    const reqs = fns.reduce((acc, f) => acc + (Number(f.requests_total) || 0), 0);
    const errs = fns.reduce((acc, f) => acc + (Number(f.errors_total) || 0), 0);
    let text = reqs > 0
      ? `${reqs} ${reqs === 1 ? 'req' : 'reqs'}${errs ? ` · ${errs} err` : ''}`
      : 'idle · €0/mo';
    if (due) text += ` · next ${dueIn(due.next_at - now)}`;
    return { cls: bad ? 'bad' : warn ? 'warn' : 'ok', text };
  }
  if (node.kind === 'job') {
    const run = (data.jobs || []).find((j) => j.job === node.name);
    const now = Date.now() / 1000;
    const due = (data.schedules || []).find((x) => x.job === node.name);
    // A scheduled job says when it is due; the outcome of its last run shows in its colour.
    if (due && (!run || !['running', 'waiting'].includes(run.state))) {
      return { cls: run ? (run.state === 'succeeded' ? 'ok' : 'bad') : '', text: `next ${dueIn(due.next_at - now)}${run && run.state === 'failed' ? ' · last one failed' : ''}` };
    }
    if (!run) return { cls: '', text: node.run === 'beforeDeploy' ? 'runs before each deploy' : node.run === 'schedule' ? 'on a schedule' : 'not run yet' };
    if (run.state === 'running' || run.state === 'waiting') return { cls: 'warn', text: run.state === 'running' ? 'running now' : 'waiting to run' };
    if (run.state === 'succeeded') return { cls: 'ok', text: `succeeded ${ago(now - run.finished_at)}` };
    return { cls: 'bad', text: `failed ${ago(now - run.finished_at)}` };
  }
  const pods = node.kind === 'database'
    ? [
        ...podsOf(data, node.name),
        ...(node.read_service ? podsOf(data, node.read_service) : []),
        ...(node.pooler && node.pooler.service ? podsOf(data, node.pooler.service) : []),
      ]
    : podsOf(data, node.name);
  if (!pods.length) {
    if (node.kind === 'service' && node.replicas === 0) return { cls: '', text: 'paused (0 replicas)' };
    return { cls: '', text: 'no pods' };
  }
  const serving = pods.filter((p) => p.state === 'active');
  const starting = pods.filter((p) => p.state === 'starting').length;
  const draining = pods.filter((p) => p.state === 'draining').length;
  const running = serving.filter((p) => p.phase === 'running').length;
  const bad = pods.some((p) => ['failed', 'lost'].includes(p.phase) || (p.state === 'active' && p.health === 'unhealthy'));
  const settling = starting > 0 || draining > 0 || serving.some((p) => p.phase !== 'running' || p.health === 'unknown');
  let text = `${running}/${serving.length} running`;
  if (starting) text += ` · ${starting} starting`;
  if (draining) text += ` · ${draining} draining`;
  if (node.kind === 'database' && node.read_replicas > 0) {
    text += ` · ${node.read_replicas} read ${node.read_replicas === 1 ? 'replica' : 'replicas'}`;
  }
  if (node.kind === 'database' && node.pooler) {
    text += ` · PgBouncer (${node.pooler.mode})`;
  }
  if (node.kind === 'database' && node.extensions && node.extensions.length) {
    text += ` · ${node.extensions.join(', ')}`;
  }
  if (node.kind === 'database' && !starting) {
    const volume = (data.volumes || []).find((v) => v.database === node.name);
    if (volume) text += ` · snapshot ${ago(volume.latest_snapshot_age_secs)}`;
  }
  return { cls: bad ? 'bad' : settling ? 'warn' : 'ok', text };
}

// Places resources that have no saved position: who is used sits to the right.
function autoLayout(graph, saved) {
  // Traffic flows left to right: where it enters, then who calls, who is called, and the data.
  const entry = graph.nodes.some((n) => n.kind === 'ingress') ? 1 : 0;
  const called = new Set(graph.edges.filter((e) => !e.public).map((e) => e.to));
  const layer = (n) => (n.kind === 'ingress' ? 0
    : entry + (n.kind === 'database' || n.kind === 'bucket' ? 2 : n.kind === 'job' ? 0 : called.has(n.name) ? 1 : 0));
  const positions = {};
  // Places that people chose come first; everything else is fitted around them.
  for (const node of graph.nodes) {
    if (saved[node.name]) positions[node.name] = saved[node.name];
  }
  const free = (at) => Object.values(positions).every((p) =>
    Math.abs(p.x - at.x) >= NODE.w + 12 || Math.abs(p.y - at.y) >= NODE.h + 12);
  const ordered = [...graph.nodes].sort((a, b) => (a.kind === 'job') - (b.kind === 'job') || a.name.localeCompare(b.name));
  for (const node of ordered) {
    if (positions[node.name]) continue;
    const at = { x: 60 + layer(node) * (NODE.w + NODE.gapX), y: 70 };
    while (!free(at)) at.y += NODE.h + NODE.gapY;
    positions[node.name] = at;
  }
  return positions;
}

async function projectView(name, tab) {
  const view = {
    name, tab, data: null, saved: {}, positions: {}, preview: null,
    selected: null, edge: null, side: 'spec', pan: { x: 0, y: 0 }, zoom: 1, logsPod: null, dirty: false,
    draftProblem: null, runs: null, toolsFor: null, metrics: null, podKey: '', wide: false,
    logLines: 200, logFilter: '', logStream: 'all', logPaused: false, logPrevious: false, lastLogs: [],
  };
  const base = `/v1/projects/${encodeURIComponent(name)}`;
  const head = h('div', { class: 'project-head' });
  const body = h('div', { class: 'grow' });
  replace(root, shell('projects', h('div', { class: 'project' }, head, body), true));
  body.style.minHeight = '0';
  body.style.display = 'grid';

  const tabButton = (key, label) => h('button', {
    class: view.tab === key ? 'active' : '',
    onclick: () => { location.hash = `#/projects/${encodeURIComponent(name)}/${key}`; },
  }, label);

  const drawHead = () => {
    const d = view.data;
    const doc = view.doctor;
    const docCls = !doc ? '' : doc.score >= 85 ? 'ok' : doc.score >= 65 ? 'warn' : 'bad';
    replace(head,
      h('div', { class: 'tabs' }, tabButton('map', 'Map'), tabButton('doctor', 'Doctor'),
        tabButton('deploys', 'Deploys'), tabButton('gitops', 'GitOps'), tabButton('volumes', 'Volumes'),
        tabButton('secrets', 'Secrets'), tabButton('settings', 'Settings')),
      d ? h('div', { class: 'facts' },
        doc ? h('button', {
          class: `doctor-pill ${docCls}`,
          title: 'Open Fyrtal Doctor diagnostics',
          onclick: () => { location.hash = `#/projects/${encodeURIComponent(name)}/doctor`; },
        }, `Doctor ${doc.score} · ${doc.grade}`) : null,
        h('span', null, 'revision ', h('b', { class: 'num' }, d.revision)),
        h('span', null, 'host ', h('b', null, d.hosts && d.hosts.length > 1 ? `${d.hosts.length} hosts` : (d.host || '—'))),
        h('span', null, h('b', { class: 'num' }, `${vcpu(d.reserved.cpu)} vCPU · ${d.reserved.memory_mb} MB`)),
        h('button', {
          class: 'fact', title: 'Show what this is made of', onclick: () => costDialog(name, view.data.cost),
        }, h('b', { class: 'num' }, money(d.cost.monthly)), ' per month')) : null);
  };

  const refresh = async () => {
    view.data = await api('GET', base);
    activeProjectContext = { name, nodes: (view.data.graph && view.data.graph.nodes) || [] };
    drawHead();
  };

  try {
    await refresh();
    view.saved = (await api('GET', `${base}/layout`)).positions || {};
    if (view.data && view.data.revision > 0) {
      api('GET', `${base}/doctor`).then((r) => { view.doctor = r; drawHead(); }).catch(() => {});
    }
  } catch (error) {
    replace(body, h('div', { class: 'page' }, failure(error)));
    return;
  }

  // `#/projects/<name>/cost` is the map with the cost opened: a link one can share.
  if (tab === 'cost') {
    view.tab = 'map';
    drawHead();
    costDialog(name, view.data.cost);
  }
  if (tab === 'doctor') return doctorTab(view, base, body, name);
  if (tab === 'deploys') return deploysTab(view, base, body, refresh);
  if (tab === 'gitops') return gitopsTab(view, base, body, refresh);
  if (tab === 'volumes') return volumesTab(view, body, refresh);
  if (tab === 'secrets') return secretsTab(view, base, body, refresh);
  if (tab === 'settings') return settingsTab(view, base, body, refresh);

  // ----- map tab -----

  const edgesLayer = s('g');
  const nodesLayer = s('g');
  const drawing = s('path', { class: 'edge drawing' });
  const canvas = s('g', null, edgesLayer, nodesLayer, drawing);
  const svg = s('svg', { role: 'img', 'aria-label': `Resources of ${name}` }, canvas);
  const banner = h('div', { class: 'map-banner' });
  const tools = h('div', { class: 'map-tools' });
  const mapEl = h('div', { class: 'map' }, svg, banner, tools,
    h('div', { class: 'map-legend' },
      h('span', null, h('i', { class: 'dot ok' }), ' running'),
      h('span', null, h('i', { class: 'dot warn' }), ' settling'),
      h('span', null, h('i', { class: 'dot bad' }), ' failing'),
      h('span', null, h('i', { class: 'dot' }), ' nothing running'),
      h('span', null, h('i', { class: 'dot ring' }), ' public hostname')));
  const sideHead = h('div', { class: 'side-head' });
  const sideBody = h('div', { class: 'side-body' });
  const workspace = h('div', { class: 'workspace' }, mapEl,
    h('aside', { class: 'side' }, sideSplitter(() => workspace), sideHead, sideBody));
  replace(body, workspace);
  // Also when the window changes: a narrower one must leave the map some room.
  const workspaceObserver = new ResizeObserver(() => applySideWidth(workspace, savedSideWidth()));
  workspaceObserver.observe(workspace);

  const graph = () => (view.preview ? view.preview.graph : view.data.graph) || { nodes: [], edges: [] };

  // What flows along a line of the map right now. All hostnames of a service share its public traffic.
  const flowOf = (edge) => (view.data.flows || []).find((f) => f.to === edge.to && f.from === (edge.public ? 'public' : edge.from));

  const flowFacts = (edge) => {
    const f = flowOf(edge);
    if (!f) return h('p', { class: 'muted' }, 'No traffic has been seen on this connection yet.');
    return h('dl', { class: 'kv' },
      h('dt', null, 'Open now'), h('dd', { class: 'num' }, count(f.open, 'connection')),
      h('dt', null, 'New'), h('dd', { class: 'num' }, `${f.opened_per_sec.toFixed(1)} per second`),
      h('dt', null, edge.public ? 'Requests in' : 'Sent'), h('dd', { class: 'num' }, rate(f.sent_bps)),
      h('dt', null, edge.public ? 'Answers out' : 'Received'), h('dd', { class: 'num' }, rate(f.received_bps)),
      f.failed ? [h('dt', null, 'Failed'), h('dd', null, badge(count(f.failed, 'connection'), 'bad'))] : null,
      f.http ? [
        h('dt', null, 'Requests'), h('dd', { class: 'num' }, `${f.http.requests_per_sec.toFixed(1)} per second`),
        h('dt', null, 'Errors (5xx)'), h('dd', null, f.http.error_ratio >= 0.05
          ? badge(`${(f.http.error_ratio * 100).toFixed(1)}%`, 'bad')
          : h('span', { class: 'num' }, `${(f.http.error_ratio * 100).toFixed(1)}%`)),
        f.http.p95_ms !== null && f.http.p95_ms !== undefined
          ? [h('dt', null, 'Slowest 5%'), h('dd', { class: 'num' }, `${f.http.p95_ms >= 30000 ? 'over 30 s' : `up to ${f.http.p95_ms} ms`}`)] : null,
      ] : null);
  };

  const edgePath = (x1, y1, x2, y2) => {
    const bend = Math.max(40, Math.abs(x2 - x1) / 2);
    return `M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`;
  };

  const drawEdges = () => {
    edgesLayer.replaceChildren();
    for (const edge of graph().edges) {
      const a = view.positions[edge.from];
      const b = view.positions[edge.to];
      if (!a || !b) continue;
      const x1 = a.x + NODE.w, y1 = a.y + NODE.h / 2, x2 = b.x, y2 = b.y + NODE.h / 2;
      const chosen = view.edge && view.edge.from === edge.from && view.edge.to === edge.to && (view.edge.path || '') === (edge.path || '');
      const d = edgePath(x1, y1, x2 - 7, y2);
      const edgeLabel = edge.backup ? 'backup' : edge.bucket ? 'S3' : edge.path ? edge.path : edge.port ? `:${edge.port}` : null;
      const group = s('g', { class: chosen ? 'link chosen' : 'link' },
        s('path', { class: edge.backup ? 'edge backup' : 'edge', d }),
        // The port on the service's own localhost (or S3 / route path) that leads to the other end.
        edgeLabel ? s('text', { class: 'port', x: x1 + 12, y: y1 + (y2 < y1 ? -7 : 15) }, edgeLabel,
          !edge.backup && !edge.bucket && flowOf(edge) && flowOf(edge).sent_bps + flowOf(edge).received_bps >= 1
            ? s('tspan', { class: 'live' }, ` · ${rate(flowOf(edge).sent_bps + flowOf(edge).received_bps)}`) : null) : null,
        s('path', { class: 'edge-head', d: `M${x2},${y2} l-8,-4.5 v9 z` }),
        // A wide invisible stroke, so the line is easy to hit.
        s('path', { class: 'edge-hit', d }));
      group.addEventListener('pointerdown', (event) => event.stopPropagation());
      group.addEventListener('click', () => {
        view.edge = edge;
        view.selected = null;
        view.side = 'node';
        drawMap();
        drawSide();
      });
      edgesLayer.append(group);
    }
  };

  const applyTransform = () => {
    canvas.setAttribute('transform', `translate(${view.pan.x},${view.pan.y}) scale(${view.zoom})`);
  };

  const drawMap = () => {
    const g = graph();
    view.positions = autoLayout(g, view.saved);
    applyTransform();
    const running = new Set(((view.data.graph || {}).nodes || []).map((n) => n.name));
    nodesLayer.replaceChildren();
    for (const node of g.nodes) {
      const state = nodeState(view.data, node);
      const draft = view.preview && !running.has(node.name);
      const at = view.positions[node.name];
      const kind = node.kind === 'ingress' ? (node.routes ? 'path router' : 'public hostname')
        : node.kind === 'bucket' ? 's3 bucket'
        : node.kind === 'function' ? (node.public ? 'function · public' : node.schedule ? 'function · cron' : 'function · wasm')
        : node.public ? `${node.kind} · public` : node.kind;
      // A hostname is longer than a name: it is set smaller and cut where the box ends.
      const label = node.kind === 'ingress' && node.name.length > 27 ? `${node.name.slice(0, 26)}…` : node.name;
      const el = s('g', {
        class: `node ${node.kind === 'ingress' ? 'ingress' : node.kind === 'bucket' ? 'bucket' : node.kind === 'function' ? 'function' : ''} ${draft ? 'draft' : state.cls} ${view.selected === node.name ? 'selected' : ''}`,
        transform: `translate(${at.x},${at.y})`, tabindex: '0', role: 'button', 'data-name': node.name,
        'aria-label': `${node.kind} ${node.name}, ${state.text}`,
      },
        s('rect', { class: 'box', width: NODE.w, height: NODE.h, rx: 4 }),
        s('rect', { class: 'bar', x: 7, y: 12, width: 3, height: NODE.h - 24, rx: 1.5 }),
        s('text', { class: 'kind', x: 18, y: 21 }, kind),
        s('text', { class: node.kind === 'ingress' ? 'name host' : 'name', x: 18, y: 42 }, label,
          label !== node.name ? s('title', null, node.name) : null),
        s('text', { class: 'state', x: 18, y: 59 }, draft ? 'new in this plan' : state.text));
      dragNode(el, node.name);
      // Services and jobs can use others: a handle on the right edge starts a connection.
      if (canWrite() && node.kind !== 'database' && node.kind !== 'bucket' && node.kind !== 'ingress') {
        const handle = s('circle', { class: 'handle', cx: NODE.w, cy: NODE.h / 2, r: 6 },
          s('title', null, 'Drag to a service, database or bucket to use it'));
        connectFrom(handle, node.name);
        el.append(handle);
      }
      el.addEventListener('keydown', (event) => { if (event.key === 'Enter') select(node.name); });
      nodesLayer.append(el);
    }
    drawEdges();
    drawBanner();
  };

  // What is going on with the project, above the map.
  const drawBanner = () => {
    const d = view.data.deploy;
    const lines = [];
    if (d && d.state === 'running') {
      const events = d.events || [];
      const last = events.length ? events[events.length - 1].text : 'starting';
      const steps = ['databases', 'jobs', 'services', 'cleanup'];
      lines.push(h('div', { class: 'deploying' },
        h('div', { class: 'row' },
          h('b', { class: 'grow' }, d.reason === 'move' ? 'Moving to another host' : `Deploying revision ${d.revision}`),
          canWrite() ? h('button', {
            class: 'small',
            onclick: async () => {
              try { await api('POST', `${base}/deploys/cancel`); await refresh(); drawMap(); } catch (error) { view.draftProblem = error.message; drawMap(); }
            },
          }, 'Cancel') : null),
        h('div', { class: 'steps' }, steps.map((step) => h('span', {
          class: step === d.phase ? 'now' : steps.indexOf(step) < steps.indexOf(d.phase) ? 'done' : '',
        }, step))),
        h('div', { class: 'muted' }, last)));
    } else if (d && (d.state === 'failed' || d.state === 'cancelled')) {
      lines.push(h('div', { class: 'notice bad' },
        h('b', null, d.state === 'failed' ? 'The last deploy failed. ' : 'The last deploy was cancelled. '),
        d.message ? `${d.message}. ` : '',
        'Services that were replaced before that stay on the new version; everything else runs as before.'));
    }
    if (view.preview) {
      lines.push(h('div', { class: 'row' }, badge('Showing the plan for your draft', 'accent'),
        h('button', { class: 'small', onclick: () => { view.preview = null; drawMap(); } }, 'Show what is running')));
    }
    if (view.data.approvals && view.data.approvals.length) {
      for (const ap of view.data.approvals) {
        const reasons = Array.isArray(ap.reasons) ? ap.reasons.join('; ') : '';
        lines.push(h('div', { class: 'notice warn' },
          h('div', { class: 'row row-wrap' },
            h('span', { class: 'grow' },
              h('b', null, 'Agent change waiting for approval: '),
              reasons,
              h('span', { class: 'muted' }, ` (requested by ${ap.requested_by})`)),
            canWrite() ? h('button', {
              class: 'small primary',
              onclick: async () => {
                try {
                  await api('POST', `${base}/approvals/${ap.id}/approve`);
                  await refresh();
                  drawMap();
                } catch (error) {
                  view.draftProblem = error.message;
                  drawBanner();
                }
              },
            }, 'Approve & deploy') : null,
            canWrite() ? h('button', {
              class: 'small',
              onclick: async () => {
                try {
                  await api('POST', `${base}/approvals/${ap.id}/reject`);
                  await refresh();
                  drawMap();
                } catch (error) {
                  view.draftProblem = error.message;
                  drawBanner();
                }
              },
            }, 'Reject') : null)));
      }
    }
    if (view.draftProblem) {
      lines.push(h('div', { class: 'notice warn row' }, h('span', { class: 'grow' }, view.draftProblem),
        h('button', { class: 'small quiet', onclick: () => { view.draftProblem = null; drawBanner(); } }, 'Dismiss')));
    }
    replace(banner, lines);
  };

  // ----- editing on the map -----
  //
  // Every edit changes the draft's text, exactly as typing would, and asks for
  // a plan. Nothing runs differently until the plan is applied.

  const editDraft = (change) => {
    view.draftProblem = null;
    let text;
    try {
      text = change(editor.area.value);
    } catch (error) {
      view.draftProblem = error.message;
      drawBanner();
      return false;
    }
    if (text === editor.area.value) return true;
    editor.setText(text);
    view.dirty = true;
    drawSide();
    editor.plan();
    return true;
  };

  // Throws instead of returning false, for use inside a form.
  const editOrThrow = (change) => {
    if (!editDraft(change)) {
      const problem = view.draftProblem;
      view.draftProblem = null;
      drawBanner();
      throw new Error(problem);
    }
  };

  const number = (text, what) => {
    const n = Number(text);
    if (text === '' || !Number.isFinite(n)) throw new Error(`${what} must be a number`);
    return n;
  };

  const addDialog = (kind) => {
    const nameField = { key: 'name', label: 'Name', placeholder: kind === 'database' ? 'main' : kind === 'job' ? 'migrate' : 'api', hint: 'Lowercase letters, digits and dashes.' };
    const forms = {
      service: {
        title: 'Add a service',
        intro: 'A service runs all the time. It is added to the draft; nothing starts until you apply the plan.',
        fields: [nameField,
          { key: 'image', label: 'Image', placeholder: 'ghcr.io/acme/api:1.0' },
          { key: 'port', label: 'Port it listens on', placeholder: '8080', hint: 'Leave empty for a worker that accepts no connections.' },
          { key: 'replicas', label: 'Replicas', value: '1' }],
        add: (text, v) => SpecEdit.addService(text, v.name, {
          image: v.image, port: v.port === '' ? undefined : number(v.port, 'The port'), replicas: number(v.replicas, 'Replicas'),
        }),
      },
      database: {
        title: 'Add a database',
        intro: 'PostgreSQL, Redis or SQLite on its own volume, with snapshots. Services that use it get DATABASE_URL for PostgreSQL, REDIS_URL for Redis, or SQLITE_URL and SQLITE_AUTH_TOKEN for SQLite.',
        fields: [nameField, { key: 'engine', label: 'Engine', options: ['postgres', 'redis', 'sqlite'], value: 'postgres' },
          { key: 'storage', label: 'Volume size', value: '10Gi' }],
        add: (text, v) => SpecEdit.addDatabase(text, v.name, { storage: v.storage, engine: v.engine }),
      },
      job: {
        title: 'Add a job',
        intro: 'A job runs once and ends. One that runs before each deploy stops the deploy when it fails. One on a schedule runs at the times its five cron fields name, in UTC.',
        fields: [nameField,
          { key: 'image', label: 'Image', placeholder: 'ghcr.io/acme/api:1.0' },
          { key: 'command', label: 'Command', placeholder: './migrate up', hint: 'Words separated by spaces.' },
          { key: 'run', label: 'Runs', options: ['beforeDeploy', 'manual', 'schedule'], value: 'beforeDeploy' },
          { key: 'schedule', label: 'Schedule', placeholder: '0 3 * * *', hint: 'Only for a job on a schedule: minute, hour, day of the month, month, day of the week. "0 3 * * *" is every night at three, UTC.' }],
        add: (text, v) => SpecEdit.addJob(text, v.name, {
          image: v.image, command: v.command ? v.command.split(/\s+/) : undefined, run: v.run, schedule: v.schedule || undefined,
        }),
      },
    };
    const form = forms[kind];
    formDialog({
      title: form.title, intro: form.intro, fields: form.fields, submit: 'Add to the draft',
      onSubmit: (v) => {
        if (!SpecEdit.validName(v.name)) throw new Error('The name must be lowercase letters, digits and dashes, starting with a letter.');
        if (form.fields.some((f) => f.key === 'image') && !v.image) throw new Error('An image is needed.');
        editOrThrow((text) => form.add(text, v));
        view.selected = v.name;
        view.edge = null;
      },
    });
  };

  const addBucketDialog = () => {
    const managed = Boolean(view.data && view.data.s3_managed);
    formDialog({
      title: 'Add an S3 bucket',
      intro: managed
        ? 'Choose a managed bucket on this installation or connect any S3-compatible provider (AWS S3, Cloudflare R2, Hetzner Object Storage, Backblaze B2, MinIO).'
        : 'Connect any S3-compatible provider (AWS S3, Cloudflare R2, Hetzner Object Storage, Backblaze B2, MinIO). Paste the keys below to store them as project secrets at the same time.',
      fields: [
        { key: 'name', label: 'Name in spec', placeholder: 'uploads', hint: 'Lowercase letters, digits and dashes.' },
        ...(managed ? [{ key: 'mode', label: 'Provider', options: ['3rd-party S3', 'Platform-managed S3'], value: '3rd-party S3' }] : []),
        { key: 'endpoint', label: 'S3 endpoint URL', placeholder: 'https://s3.eu-central-1.amazonaws.com', hint: 'For R2: https://<account>.r2.cloudflarestorage.com' },
        { key: 'bucket', label: 'Bucket name at provider', placeholder: 'my-prod-uploads' },
        { key: 'region', label: 'Region', value: 'auto', placeholder: 'eu-central-1 or auto' },
        { key: 'accessKeySecret', label: 'Access key secret name', value: 'S3_ACCESS_KEY_ID' },
        { key: 'accessKeyValue', label: 'Access key ID value (optional: store now)', placeholder: 'AKIA…' },
        { key: 'secretKeySecret', label: 'Secret key secret name', value: 'S3_SECRET_ACCESS_KEY' },
        { key: 'secretKeyValue', label: 'Secret access key value (optional: store now)', type: 'password' },
        { key: 'forcePathStyle', label: 'Use path-style URLs (MinIO, R2, custom S3)', type: 'checkbox', value: false },
      ],
      submit: 'Add to the draft',
      onSubmit: async (v) => {
        if (!SpecEdit.validName(v.name)) throw new Error('The name must be lowercase letters, digits and dashes, starting with a letter.');
        const useManaged = managed && v.mode === 'Platform-managed S3';
        if (!useManaged) {
          if (!v.endpoint || !v.bucket) throw new Error('Endpoint URL and bucket name are required for a 3rd-party S3 bucket.');
          const secretsToStore = {};
          if (v.accessKeyValue) secretsToStore[v.accessKeySecret || 'S3_ACCESS_KEY_ID'] = v.accessKeyValue;
          if (v.secretKeyValue) secretsToStore[v.secretKeySecret || 'S3_SECRET_ACCESS_KEY'] = v.secretKeyValue;
          if (Object.keys(secretsToStore).length) {
            await api('POST', `${base}/secrets`, secretsToStore);
          }
        }
        editOrThrow((text) => SpecEdit.addBucket(text, v.name, useManaged
          ? { public: false, maxSize: '20Gi' }
          : {
              endpoint: v.endpoint,
              bucket: v.bucket,
              region: v.region || 'auto',
              accessKeySecret: v.accessKeySecret || 'S3_ACCESS_KEY_ID',
              secretKeySecret: v.secretKeySecret || 'S3_SECRET_ACCESS_KEY',
              forcePathStyle: Boolean(v.forcePathStyle),
            }));
        view.selected = v.name;
        view.edge = null;
      },
    });
  };

  const addRouteDialog = (presetHost) => {
    const services = graph().nodes.filter((n) => n.kind === 'service' && n.port).map((n) => n.name);
    if (!services.length) {
      view.draftProblem = 'Add a service with a port first before adding a path route.';
      drawBanner();
      return;
    }
    formDialog({
      title: 'Add a public path route',
      intro: 'Routes requests on one hostname to different services by longest path prefix over the project\'s mTLS mesh.',
      fields: [
        { key: 'hostname', label: 'Public hostname', value: presetHost || '', placeholder: 'app.example.com' },
        { key: 'prefix', label: 'Path prefix', value: presetHost ? '/api' : '/', placeholder: '/api' },
        { key: 'service', label: 'Target service', options: services, value: services[0] },
      ],
      submit: 'Add to the draft',
      onSubmit: (v) => {
        if (!v.hostname) throw new Error('A hostname is needed.');
        editOrThrow((text) => SpecEdit.setRoute(text, v.hostname, v.prefix, v.service));
        view.selected = v.hostname;
        view.edge = null;
      },
    });
  };

  const setZoom = (next, anchorX, anchorY) => {
    const clamped = Math.min(2, Math.max(0.4, Math.round(next * 100) / 100));
    if (anchorX !== undefined && anchorY !== undefined) {
      const worldX = (anchorX - view.pan.x) / view.zoom;
      const worldY = (anchorY - view.pan.y) / view.zoom;
      view.zoom = clamped;
      view.pan = { x: Math.round(anchorX - worldX * view.zoom), y: Math.round(anchorY - worldY * view.zoom) };
    } else {
      view.zoom = clamped;
    }
    applyTransform();
  };

  const fitMap = () => {
    const pts = Object.values(view.positions);
    if (!pts.length) { view.pan = { x: 0, y: 0 }; view.zoom = 1; applyTransform(); return; }
    const box = svg.getBoundingClientRect();
    const minX = Math.min(...pts.map((p) => p.x));
    const minY = Math.min(...pts.map((p) => p.y));
    const maxX = Math.max(...pts.map((p) => p.x + NODE.w));
    const maxY = Math.max(...pts.map((p) => p.y + NODE.h));
    const pad = 48;
    const w = Math.max(1, maxX - minX);
    const hgt = Math.max(1, maxY - minY);
    const z = Math.min(1.2, Math.max(0.4, Math.min((box.width - pad * 2) / w, (box.height - pad * 2) / hgt)));
    view.zoom = Math.round(z * 100) / 100;
    view.pan = {
      x: Math.round((box.width - w * view.zoom) / 2 - minX * view.zoom),
      y: Math.round((box.height - hgt * view.zoom) / 2 - minY * view.zoom),
    };
    applyTransform();
  };

  const zoomControls = h('span', { class: 'map-zoom' },
    h('button', { class: 'small quiet', title: 'Zoom out', 'aria-label': 'Zoom out', onclick: () => setZoom(view.zoom - 0.15) }, '−'),
    h('button', { class: 'small quiet', title: 'Fit map to view', onclick: fitMap }, 'Fit'),
    h('button', { class: 'small quiet', title: 'Zoom in', 'aria-label': 'Zoom in', onclick: () => setZoom(view.zoom + 0.15) }, '+'));

  replace(tools, [
    ...(canWrite() ? [
      h('button', { class: 'small', onclick: () => addDialog('service') }, '+ Service'),
      h('button', { class: 'small', onclick: () => addDialog('database') }, '+ Database'),
      h('button', { class: 'small', onclick: addBucketDialog }, '+ Bucket'),
      h('button', { class: 'small', onclick: () => addDialog('job') }, '+ Job'),
      h('button', { class: 'small', onclick: () => addRouteDialog() }, '+ Route'),
    ] : []),
    zoomControls,
  ]);

  // Dragging from a node's handle to another node makes the first use the second.
  function connectFrom(handle, from) {
    handle.addEventListener('pointerdown', (down) => {
      down.stopPropagation();
      down.preventDefault();
      handle.setPointerCapture(down.pointerId);
      const start = view.positions[from];
      const x1 = start.x + NODE.w, y1 = start.y + NODE.h / 2;
      const local = (event) => {
        const box = svg.getBoundingClientRect();
        return { x: (event.clientX - box.left - view.pan.x) / view.zoom, y: (event.clientY - box.top - view.pan.y) / view.zoom };
      };
      const target = (event) => {
        const at = local(event);
        return graph().nodes.find((n) => {
          const p = view.positions[n.name];
          return n.name !== from && n.kind !== 'job' && n.kind !== 'ingress' && p
            && at.x >= p.x && at.x <= p.x + NODE.w && at.y >= p.y && at.y <= p.y + NODE.h;
        });
      };
      svg.classList.add('connecting');
      const move = (event) => {
        const at = local(event);
        drawing.setAttribute('d', edgePath(x1, y1, at.x, at.y));
        const over = target(event);
        for (const el of nodesLayer.children) el.classList.toggle('target', Boolean(over) && el.getAttribute('data-name') === over.name);
      };
      const up = (event) => {
        handle.removeEventListener('pointermove', move);
        handle.removeEventListener('pointerup', up);
        handle.removeEventListener('pointercancel', up);
        drawing.removeAttribute('d');
        svg.classList.remove('connecting');
        const to = target(event);
        for (const el of nodesLayer.children) el.classList.remove('target');
        // Buckets use HTTPS endpoints and injected S3 credentials rather than a local TCP port.
        if (to) {
          editDraft((text) => {
            if (to.kind === 'bucket') return SpecEdit.addUse(text, from, to.name);
            const taken = new Set(SpecEdit.usesOf(text, from).map((u) => u.port).filter(Boolean));
            const own = (graph().nodes.find((n) => n.name === from) || {}).port;
            let port = 10000;
            while (taken.has(port) || port === own) port += 1;
            return SpecEdit.addUse(text, from, to.name, port);
          });
        }
      };
      handle.addEventListener('pointermove', move);
      handle.addEventListener('pointerup', up);
      handle.addEventListener('pointercancel', up);
    });
  }

  const select = (nodeName) => {
    view.selected = nodeName;
    view.edge = null;
    view.runs = null;
    view.side = 'node';
    view.logsPod = null;
    drawMap();
    drawSide();
  };

  // Dragging moves a resource; a press without movement selects it.
  function dragNode(el, nodeName) {
    el.addEventListener('pointerdown', (down) => {
      down.stopPropagation();
      el.setPointerCapture(down.pointerId);
      const start = { ...view.positions[nodeName] };
      let moved = false;
      const move = (event) => {
        const dx = event.clientX - down.clientX, dy = event.clientY - down.clientY;
        if (Math.abs(dx) + Math.abs(dy) > 4) moved = true;
        view.positions[nodeName] = { x: Math.round(start.x + dx / view.zoom), y: Math.round(start.y + dy / view.zoom) };
        el.setAttribute('transform', `translate(${view.positions[nodeName].x},${view.positions[nodeName].y})`);
        drawEdges();
      };
      const up = () => {
        el.removeEventListener('pointermove', move);
        el.removeEventListener('pointerup', up);
        if (!moved) return select(nodeName);
        view.saved[nodeName] = view.positions[nodeName];
        // The layout is shared by everyone on the project; viewers simply cannot save it.
        if (canWrite()) api('PUT', `${base}/layout`, { positions: view.saved }).catch(() => {});
      };
      el.addEventListener('pointermove', move);
      el.addEventListener('pointerup', up);
    });
  }

  // Dragging the background moves the whole map; wheel zooms around the pointer.
  svg.addEventListener('pointerdown', (down) => {
    svg.setPointerCapture(down.pointerId);
    const start = { ...view.pan };
    const move = (event) => {
      view.pan = { x: start.x + event.clientX - down.clientX, y: start.y + event.clientY - down.clientY };
      applyTransform();
    };
    const up = () => { svg.removeEventListener('pointermove', move); svg.removeEventListener('pointerup', up); };
    svg.addEventListener('pointermove', move);
    svg.addEventListener('pointerup', up);
  });
  svg.addEventListener('wheel', (event) => {
    event.preventDefault();
    const box = svg.getBoundingClientRect();
    const factor = event.deltaY < 0 ? 1.1 : 1 / 1.1;
    setZoom(view.zoom * factor, event.clientX - box.left, event.clientY - box.top);
  }, { passive: false });

  const editor = specEditor({
    name: () => name,
    text: view.data.spec || '',
    baseText: () => view.data.spec || '',
    onEdit: () => { view.dirty = true; },
    onPlan: (result) => { view.preview = result && result.changed ? { graph: result.graph } : null; drawMap(); },
    onApplied: async () => { view.preview = null; view.dirty = false; await refresh(); drawMap(); },
  });
  // A draft handed over from the deploy history.
  const handed = sessionStorage.getItem(`fyrtal-draft:${name}`);
  if (handed !== null) {
    sessionStorage.removeItem(`fyrtal-draft:${name}`);
    editor.setText(handed);
    view.dirty = true;
  }

  const logsBox = h('div', { class: 'logs mono', 'aria-live': 'off' });
  const filteredLogs = () => {
    const q = view.logFilter.trim().toLowerCase();
    return view.lastLogs.filter((l) => {
      if (view.logStream === 'stderr' && l.stream !== 'stderr') return false;
      if (view.logStream === 'app' && l.stream !== 'stdout' && l.stream !== 'stderr') return false;
      if (q && !String(l.line || '').toLowerCase().includes(q) && !String(l.pod || '').toLowerCase().includes(q)) return false;
      return true;
    });
  };
  const renderLogs = () => {
    const stick = logsBox.scrollTop + logsBox.clientHeight >= logsBox.scrollHeight - 12;
    const shown = filteredLogs();
    const multi = view.logsPod === '__all__';
    replace(logsBox, shown.length ? shown.map((l) => h('div', { class: l.stream },
      h('span', { class: 't' }, `${new Date(l.ts).toLocaleTimeString()} `),
      multi && l.pod ? h('span', { class: 'pod-tag' }, l.pod) : null,
      renderAnsi(l.line)))
      : h('span', { class: 'muted' }, view.lastLogs.length ? 'No lines match the current filter.' : (view.logPrevious ? 'No previous crash log recorded for this pod.' : 'No output yet.')));
    if (stick && !view.logPaused) logsBox.scrollTop = logsBox.scrollHeight;
  };
  const downloadLogs = () => {
    const lines = filteredLogs().map((l) => `${new Date(l.ts).toISOString()} [${l.pod || view.logsPod}] [${l.stream}] ${String(l.line || '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')}`).join('\n');
    const blob = new Blob([lines + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: `${name}-${view.logsPod === '__all__' ? view.selected || 'all' : view.logsPod}.log` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const loadLogs = async (force) => {
    if (!view.logsPod || (view.logPaused && !force)) return;
    const node = view.selected ? graph().nodes.find((n) => n.name === view.selected) : null;
    const targets = node && node.kind !== 'ingress' && node.kind !== 'bucket' ? podChoice(node).targets : [];
    const wantedPods = view.logsPod === '__all__' ? targets : [view.logsPod];
    if (!wantedPods.length) return;
    try {
      const perPod = view.logsPod === '__all__' ? Math.max(50, Math.ceil(view.logLines / wantedPods.length)) : view.logLines;
      const prevParam = view.logPrevious && view.logsPod !== '__all__' ? '&previous=true' : '';
      const results = await Promise.all(wantedPods.map(async (pid) => {
        const data = await api('GET', `${base}/pods/${encodeURIComponent(pid)}/logs?lines=${perPod}${prevParam}`);
        return (data.lines || []).map((l) => ({ ...l, pod: pid }));
      }));
      const merged = results.flat().sort((a, b) => a.ts - b.ts);
      view.lastLogs = merged.slice(-view.logLines);
      renderLogs();
    } catch (error) {
      replace(logsBox, h('span', { class: 'muted' }, error.message));
    }
  };

  const loadMetrics = async () => {
    const pod = view.logsPod === '__all__' ? null : view.logsPod;
    if (!pod) return;
    try {
      const data = await api('GET', `${base}/pods/${encodeURIComponent(pod)}/metrics`);
      if (view.logsPod !== pod) return;
      view.metrics = data;
      const box = document.getElementById('usage');
      if (box) box.replaceWith(usagePanel((view.data.pods || []).find((p) => p.id === pod)));
    } catch { /* the numbers in the table are still there */ }
  };

  // What the selected pod uses now, and over the last hour.
  const usagePanel = (pod) => {
    const box = h('div', { id: 'usage', class: 'stack tight' });
    if (!pod) return box;
    const history = view.metrics && view.metrics.pod === pod.id ? view.metrics.samples : [];
    const limits = pod.resources || {};
    const u = pod.usage;
    const series = (key) => history.map((x) => x[key]);
    const span = history.length > 1 ? `last ${duration(history[history.length - 1].at - history[0].at)}` : 'collecting';
    const row = (label, value, values, ceiling) => h('div', { class: 'usage-row' },
      h('div', null, h('div', { class: 'muted' }, label), h('div', { class: 'num' }, value)),
      values.length > 1 ? sparkline(values, ceiling) : h('div', { class: 'muted spark-empty' }, 'no history yet'));
    append(box, [
      h('div', { class: 'row' }, h('h3', { class: 'grow' }, `Usage of ${pod.id}`), h('span', { class: 'muted' }, span)),
      u ? [
        row('CPU', `${vcpu(u.cpu)} of ${vcpu(limits.cpu_limit || limits.cpu)} vCPU`, series('cpu'), limits.cpu_limit || limits.cpu),
        u.cpu_throttled > 0.05 ? h('div', { class: 'notice warn' },
          `Held back at its CPU ceiling ${Math.round(u.cpu_throttled * 100)}% of the time: it would use more if it could.`) : null,
        row('Memory', `${Math.round(u.memory_mb)} of ${limits.memory_mb} MB${u.memory_peak_mb ? ` · peak ${Math.round(u.memory_peak_mb)}` : ''}`, series('memory_mb'), limits.memory_mb),
        row('Traffic', `${rate(history.length ? history[history.length - 1].in_bps : 0)} in · ${rate(history.length ? history[history.length - 1].out_bps : 0)} out`,
          history.map((x) => x.in_bps + x.out_bps)),
      ] : h('p', { class: 'muted' }, 'Not measured yet.'),
    ]);
    return box;
  };

  // A terminal in one pod. It outlives a look at another tab of the side panel
  // and ends with the view, with the shell, or when asked to.
  const term = {
    pod: null, xterm: null, fit: null, socket: null, state: 'idle', note: null, attempt: 0, targets: [],
    box: h('div', { class: 'term' }), head: h('div', { class: 'row wrap' }), foot: h('div'),
  };
  const termLive = () => term.state === 'connecting' || term.state === 'open';
  const fitTerminal = () => {
    if (!term.xterm || !term.box.isConnected || !term.box.clientWidth) return;
    try { term.fit.fit(); } catch { /* not laid out yet */ }
  };
  const drawTerminalHead = () => {
    replace(term.head,
      term.targets.map((id) => h('button', {
        class: `small mono ${view.logsPod === id ? 'primary' : ''}`,
        onclick: () => { view.logsPod = id; openTerminal(id); },
      }, id)),
      h('span', { class: 'grow' }),
      term.state === 'open' ? badge(`connected to ${term.pod}`, 'ok') : term.state === 'connecting' ? badge('connecting', 'warn') : null,
      termLive()
        ? h('button', { class: 'small', onclick: () => closeTerminal('Disconnected.') }, 'Disconnect')
        : h('button', { class: 'small primary', onclick: () => openTerminal(view.logsPod) }, term.pod ? 'Reconnect' : 'Connect'));
    replace(term.foot, term.note
      ? h('div', { class: 'notice' }, term.note)
      : h('p', { class: 'muted' }, 'A shell inside the pod\'s container. It can read the pod\'s secrets, so only owners may open one, and each opening is written to the audit log. What is typed is not recorded.'));
  };
  const closeTerminal = (note) => {
    term.attempt += 1;
    const socket = term.socket;
    term.socket = null;
    if (socket) socket.close();
    if (term.pod) term.state = 'closed';
    if (note) term.note = note;
    drawTerminalHead();
  };
  const openTerminal = async (pod) => {
    if (!pod) return;
    closeTerminal();
    const attempt = term.attempt;
    Object.assign(term, { pod, state: 'connecting', note: null });
    drawTerminalHead();
    const encoder = new TextEncoder();
    const send = (data) => { if (term.socket && term.socket.readyState === WebSocket.OPEN) term.socket.send(data); };
    const sendBytes = (bytes) => {
      const CHUNK = 60 * 1024;
      for (let off = 0; off < bytes.length; off += CHUNK) {
        send(bytes.subarray(off, off + CHUNK));
      }
    };
    try {
      await loadTerminalLibrary();
      if (term.attempt !== attempt) return;
      if (!term.xterm) {
        term.xterm = new window.Terminal({
          fontFamily: getComputedStyle(document.documentElement).getPropertyValue('--mono').trim(),
          fontSize: 13, lineHeight: 1.2, cursorBlink: true, scrollback: 5000, theme: terminalTheme(),
        });
        term.fit = new window.FitAddon.FitAddon();
        term.xterm.loadAddon(term.fit);
        term.xterm.open(term.box);
        term.xterm.onData((text) => sendBytes(encoder.encode(text)));
        term.xterm.onBinary((text) => sendBytes(Uint8Array.from(text, (c) => c.charCodeAt(0))));
        term.xterm.onResize(({ cols, rows }) => send(JSON.stringify({ resize: [cols, rows] })));
        term.observer = new ResizeObserver(fitTerminal);
        term.observer.observe(term.box);
        term.onScheme = () => { term.xterm.options.theme = terminalTheme(); };
        document.addEventListener(THEME_EVENT, term.onScheme);
      } else {
        term.xterm.reset();
      }
      fitTerminal();
      const ticket = await api('POST', `${base}/pods/${encodeURIComponent(pod)}/terminal`);
      if (term.attempt !== attempt) return;
      const socket = new WebSocket(`${location.origin.replace(/^http/, 'ws')}/v1/terminals/${ticket.terminal}?cols=${term.xterm.cols}&rows=${term.xterm.rows}`);
      socket.binaryType = 'arraybuffer';
      term.socket = socket;
      socket.onopen = () => {
        if (term.socket !== socket) return;
        if (term.state !== 'open') { term.state = 'open'; drawTerminalHead(); term.xterm.focus(); }
      };
      socket.onmessage = (event) => {
        if (term.socket !== socket) return;
        if (typeof event.data !== 'string') {
          term.xterm.write(new Uint8Array(event.data));
          if (term.state !== 'open') { term.state = 'open'; drawTerminalHead(); term.xterm.focus(); }
          return;
        }
        let said = {};
        try { said = JSON.parse(event.data); } catch { /* not for us */ }
        if (said.error) { term.note = said.error; drawTerminalHead(); }
        else if (said.exit) { term.note = shellEnding(said.exit); drawTerminalHead(); }
      };
      socket.onclose = () => {
        if (term.socket !== socket) return;
        term.socket = null;
        term.state = 'closed';
        if (!term.note) term.note = 'The connection was lost.';
        drawTerminalHead();
      };
    } catch (error) {
      if (term.attempt !== attempt) return;
      term.state = 'closed';
      term.note = error.message;
      drawTerminalHead();
    }
  };
  const disposeTerminal = () => {
    closeTerminal();
    if (term.observer) term.observer.disconnect();
    if (term.onScheme) document.removeEventListener(THEME_EVENT, term.onScheme);
    if (term.xterm) term.xterm.dispose();
  };

  // The fields of a resource that can be changed here, by kind.
  const editable = (node) => {
    const text = (key, label, path, value, hint) => ({ key, label, path, value: value ?? '', hint });
    if (node.kind === 'service') {
      const vol = node.volume || {};
      return [
        text('image', 'Image', 'image', node.image),
        { ...text('replicas', 'Replicas', 'replicas', node.replicas), numeric: true },
        { ...text('port', 'Port', 'port', node.port), numeric: true, optional: true },
        { key: 'protocol', label: 'Protocol', path: 'protocol', options: ['http', 'h2c', 'grpc'], value: node.protocol || 'http', defaultVal: 'http' },
        { ...text('cpu', 'vCPU reserved', 'resources.cpu', node.cpu), numeric: true },
        text('memory', 'Memory reserved', 'resources.memory', node.memory),
        { key: 'placement', label: 'Multi-host placement', path: 'placement', options: ['spread', 'strict-spread', 'near-db'], value: node.placement || 'spread', defaultVal: 'spread' },
        { ...text('class', 'Host hardware class', 'class', node.class, 'Optional operator label, e.g. nvme or gpu-l4.'), optional: true },
        { ...text('volMount', 'Persistent volume mount path', 'volume.mount', vol.mount, 'Optional absolute path (e.g. /data); requires replicas: 0 or 1.'), optional: true },
        { ...text('volSize', 'Persistent volume size', 'volume.size', vol.size, 'e.g. 10Gi when a mount path is set.'), optional: true },
        { ...text('host', 'Public hostname of your own', 'host', node.host, 'Leave empty for none.'), optional: true },
        { key: 'public', label: 'Give it a public hostname of the platform', path: 'public', type: 'checkbox', value: node.public_default },
      ];
    }
    if (node.kind === 'database') {
      return [
        text('storage', 'Volume size', 'storage', node.storage),
        text('version', `${ENGINE_NAMES[node.engine] || 'PostgreSQL'} version`, 'version', node.version, node.engine === 'sqlite' ? 'A version of libSQL\'s server, which is what serves the file.' : undefined),
        ...(node.engine === 'sqlite' ? [] : [{ ...text('readReplicas', 'Read replicas', 'readReplicas', node.read_replicas || 0, 'Streaming read-only replicas spread across hosts (0–10).'), numeric: true }]),
        { ...text('cpu', 'vCPU reserved', 'resources.cpu', node.cpu), numeric: true },
        text('memory', 'Memory reserved', 'resources.memory', node.memory),
      ];
    }
    if (node.kind === 'bucket') {
      return node.external ? [
        text('endpoint', 'S3 endpoint URL', 'endpoint', node.endpoint),
        text('bucket', 'Bucket name at provider', 'bucket', node.bucket),
        { ...text('region', 'Region', 'region', node.region), optional: true },
      ] : [
        { ...text('maxSize', 'Quota (maxSize)', 'maxSize', node.max_size, 'e.g. 50Gi'), optional: true },
        { key: 'public', label: 'Publicly readable objects', path: 'public', type: 'checkbox', value: Boolean(node.public) },
      ];
    }
    return [
      text('image', 'Image', 'image', node.image),
      { key: 'run', label: 'Runs', path: 'run', options: ['beforeDeploy', 'manual', 'schedule'], value: node.run },
      { ...text('schedule', 'Schedule (cron, UTC)', 'schedule', node.schedule, 'Used when Runs is schedule, e.g. 0 3 * * *.'), optional: true },
    ];
  };

  const editDialog = (node) => {
    const fields = editable(node);
    formDialog({
      title: `Change ${node.name}`,
      intro: 'The change goes into the draft. Nothing runs differently until you apply the plan.',
      fields, submit: 'Change the draft',
      onSubmit: (values) => {
        if (node.kind === 'service' && Boolean(values.volMount) !== Boolean(values.volSize)) {
          throw new Error('Set both a persistent volume mount path and a volume size, or leave both empty.');
        }
        editOrThrow((text) => {
          let out = text;
          for (const f of fields) {
            const now = values[f.key];
            if (String(now) === String(f.value ?? '')) continue;
            let value;
            if (f.type === 'checkbox') value = now ? true : null;
            else if (f.defaultVal && now === f.defaultVal) value = null;
            else if (now === '') {
              if (!f.optional) throw new Error(`${f.label} cannot be empty.`);
              value = null;
            } else value = f.numeric ? number(now, f.label) : now;
            out = SpecEdit.setField(out, node.name, f.path, value);
          }
          return out;
        });
      },
    });
  };

  const removeDialog = (node) => formDialog({
    title: `Remove ${node.name} from the draft?`,
    intro: node.kind === 'database'
      ? 'The database leaves the spec, and nothing will use it. Its volume and its data are kept, detached, until someone removes them on purpose.'
      : node.kind === 'bucket'
        ? 'The bucket leaves the spec, and any connection or backup pointing to it is removed from the draft. Stored objects in the bucket are untouched.'
        : `The ${node.kind} leaves the spec, and so does every connection to it. Its pods stop when the plan is applied.`,
    fields: [], submit: 'Remove from the draft', danger: true,
    onSubmit: () => {
      editOrThrow((text) => SpecEdit.removeResource(text, node.name));
      view.selected = null;
    },
  });

  // Guided modal showing how to forward a database or service port to localhost with `fyrtal proxy`.
  const connectDialog = (node) => {
    const dialog = h('dialog', { class: 'dialog form wide', 'aria-label': `Connect locally to ${node.name}` });
    const close = () => { dialog.close(); dialog.remove(); };
    const isSqlite = node.kind === 'database' && node.engine === 'sqlite';
    const isPg = node.kind === 'database' && node.engine !== 'redis' && !isSqlite;
    const isRedis = node.kind === 'database' && node.engine === 'redis';
    const localPort = isPg ? 5432 : isRedis ? 6379 : (node.port || 8080);
    const proxyCmd = `fyrtal proxy ${name} ${node.name} --local ${localPort}`;
    const clientCmd = isPg
      ? `# Connect with psql (or TablePlus / DBeaver: Host 127.0.0.1, Port ${localPort}, User app, DB app)\npsql "postgres://app:<PASSWORD>@127.0.0.1:${localPort}/app"`
      : isRedis
        ? `redis-cli -h 127.0.0.1 -p ${localPort} -a "<PASSWORD>"`
        : (node.protocol === 'grpc' || node.protocol === 'h2c')
          ? `grpcurl -plaintext 127.0.0.1:${localPort} list`
          : `curl -i http://127.0.0.1:${localPort}/`;
    replace(dialog, h('div', { class: 'stack' },
      h('div', { class: 'row' }, h('h2', { class: 'grow' }, `Connect locally to ${node.name}`),
        h('button', { type: 'button', class: 'quiet small', onclick: close }, 'Close')),
      isSqlite ? [
        h('p', { class: 'muted' }, 'A SQLite database is served over HTTP by libSQL\'s server. Use the built-in CLI shell/dump/load commands or any libSQL client through a tunnel:'),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Interactive shell'),
          copySnippet(`fyrtal db shell ${name} ${node.name}`)),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Local tunnel + address with its token'),
          copySnippet(`fyrtal db url ${name} ${node.name}`)),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Stream logical dump / restore'),
          copySnippet(`fyrtal db dump ${name} ${node.name} > ${node.name}.sql\nfyrtal db load ${name} ${node.name} ${node.name}.sql`)),
        h('div', { class: 'stack tight' },
          h('h3', null, 'LibSQL client example'),
          copySnippet('import { createClient } from "@libsql/client";\nconst db = createClient({ url: "<the address it printed>" });\nawait db.execute("SELECT 1");')),
      ] : node.kind === 'database' ? [
        h('p', { class: 'muted' }, 'One-command authenticated CLI access (tunnel + credentials handled automatically):'),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Interactive shell'),
          copySnippet(`fyrtal db shell ${name} ${node.name}`)),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Local tunnel + copy-paste URL (TablePlus, DBeaver, DataGrip)'),
          copySnippet(`fyrtal db url ${name} ${node.name}`)),
        h('div', { class: 'stack tight' },
          h('h3', null, 'Stream logical dump / restore'),
          copySnippet(isPg
            ? `fyrtal db dump ${name} ${node.name} > ${node.name}.sql\nfyrtal db load ${name} ${node.name} ${node.name}.sql`
            : `fyrtal db dump ${name} ${node.name} -o ${node.name}.rdb`)),
      ] : [
        h('p', { class: 'muted' }, 'Open an encrypted tunnel from your machine through the control plane directly to this resource\'s private port. Every connection requires developer access in this environment and is recorded in the audit log.'),
        h('div', { class: 'stack tight' },
          h('h3', null, '1. Start the local tunnel'),
          copySnippet(proxyCmd)),
        h('div', { class: 'stack tight' },
          h('h3', null, '2. Connect your local client'),
          copySnippet(clientCmd)),
      ]));
    dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
  };

  const explorerDialog = (node) => {
    // Both speak SQL and answer in rows; what differs is said where it does.
    const isSqlite = node.engine === 'sqlite';
    const isPg = node.engine !== 'redis';
    const dialog = h('dialog', { class: 'dialog form wide', 'aria-label': `Explore ${node.name}` });
    dialog.style.maxWidth = '960px';
    const close = () => { dialog.close(); dialog.remove(); };
    const statsBox = h('div', { class: 'stack tight' }, h('span', { class: 'muted' }, 'Loading database overview…'));
    const resultBox = h('div', { class: 'stack tight' });
    const queryInput = h('textarea', {
      rows: 5,
      class: 'mono',
      placeholder: isSqlite ? "SELECT datetime('now');" : isPg ? 'SELECT now();' : 'SCAN 0 COUNT 50',
      value: isSqlite ? 'SELECT name, type FROM sqlite_schema ORDER BY name LIMIT 50;'
        : isPg ? 'SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema = \'public\' ORDER BY 2 LIMIT 50;' : 'SCAN 0 COUNT 50',
    });
    const readOnlyBox = h('input', { type: 'checkbox', checked: true });
    const replicaBox = h('input', { type: 'checkbox', checked: false });
    const runBtn = h('button', { type: 'button', class: 'primary small' }, 'Run');

    const fmtBytes = (b) => {
      if (b === null || b === undefined) return '—';
      if (b < 1024) return `${b} B`;
      if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KiB`;
      if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MiB`;
      return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
    };

    const downloadCsv = (cols, rows) => {
      const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const csv = [cols.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))].join('\n');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const a = h('a', { href: URL.createObjectURL(blob), download: `${name}-${node.name}-query.csv` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    };

    const runQuery = async () => {
      const q = queryInput.value.trim();
      if (!q) return;
      runBtn.disabled = true;
      replace(resultBox, h('span', { class: 'muted' }, 'Running…'));
      try {
        const res = await api('POST', `${base}/databases/${encodeURIComponent(node.name)}/query`, {
          query: q,
          read_only: readOnlyBox.checked,
          replica: Boolean(node.read_replicas > 0 && readOnlyBox.checked && replicaBox.checked),
        });
        if (!res.ok) {
          replace(resultBox, h('div', { class: 'notice bad mono' }, res.error || 'Query failed'));
        } else if (isPg) {
          const cols = res.columns || [];
          const rows = res.rows || [];
          replace(resultBox,
            h('div', { class: 'row wrap' },
              badge(`${res.duration_ms} ms`, 'ok'),
              h('span', { class: 'muted grow' },
                cols.length
                  ? `${res.row_count} ${res.row_count === 1 ? 'row' : 'rows'}${res.truncated ? ' (showing first 500)' : ''}`
                  : (res.message || 'Done')),
              cols.length ? h('button', { type: 'button', class: 'small', onclick: () => downloadCsv(cols, rows) }, 'Export CSV') : null),
            cols.length ? h('div', { class: 'scroll-box tall' },
              h('table', null,
                h('thead', null, h('tr', null, cols.map((c) => h('th', { class: 'mono' }, c)))),
                h('tbody', null, rows.map((r) => h('tr', null, r.map((cell) => h('td', { class: 'mono' }, cell))))))) : null);
        } else {
          replace(resultBox,
            h('div', { class: 'row' }, badge(`${res.duration_ms} ms`, 'ok'), res.truncated ? badge('truncated', 'warn') : null),
            h('pre', { class: 'logs logs-short' }, res.output || '(empty)'));
        }
      } catch (error) {
        replace(resultBox, failure(error));
      }
      runBtn.disabled = false;
    };
    runBtn.onclick = runQuery;
    queryInput.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); runQuery(); }
    });

    const loadOverview = async () => {
      try {
        const ov = await api('GET', `${base}/databases/${encodeURIComponent(node.name)}/overview`);
        const st = ov.stats || {};
        if (isPg) {
          const tables = st.tables || [];
          const exts = st.extensions || [];
          replace(statsBox,
            h('div', { class: 'row wrap' },
              badge(`${isSqlite ? 'SQLite' : 'PostgreSQL'} ${st.version || ''}`, 'ok'),
              badge(`Size ${fmtBytes(st.size_bytes)}`, ''),
              isSqlite ? null : badge(`Connections ${st.connections_total ?? 0} / ${st.max_connections ?? '?'} (${st.connections_active ?? 0} active)`, ''),
              st.cache_hit_ratio_pct !== null && st.cache_hit_ratio_pct !== undefined
                ? badge(`Cache hit ${st.cache_hit_ratio_pct}%`, st.cache_hit_ratio_pct >= 95 ? 'ok' : 'warn') : null),
            exts.length ? h('div', { class: 'row wrap chips' },
              h('span', { class: 'muted' }, 'Extensions:'),
              exts.map((e) => badge(`${e.name} ${e.version}`, ''))) : null,
            tables.length ? [
              h('h3', null, `Tables (${tables.length}) — click to preview`),
              h('div', { class: 'scroll-box short' },
                h('table', null,
                  h('thead', null, h('tr', null, h('th', null, 'Table'), h('th', { class: 'right' }, isSqlite ? 'Rows' : '~Rows'), isSqlite ? null : h('th', { class: 'right' }, 'Size'))),
                  h('tbody', null, tables.map((t) => h('tr', {
                    class: 'link',
                    onclick: () => {
                      const qid = (s) => `"${String(s).replace(/"/g, '""')}"`;
                      queryInput.value = `SELECT * FROM ${qid(t.schema)}.${qid(t.name)} LIMIT 50;`;
                      if (isOwner()) runQuery();
                    },
                  },
                    h('td', { class: 'mono' }, isSqlite ? t.name : `${t.schema}.${t.name}`),
                    h('td', { class: 'num right' }, isSqlite && t.rows_est === null ? '—' : String(t.rows_est ?? 0)),
                    isSqlite ? null : h('td', { class: 'num right' }, fmtBytes(t.total_bytes)))))))
            ] : h('p', { class: 'muted' }, 'No user tables yet.'));
        } else {
          const ks = st.keyspace || [];
          replace(statsBox,
            h('div', { class: 'row wrap' },
              badge(`Redis ${st.version || ''}`, 'ok'),
              badge(`Memory ${st.used_memory_human || fmtBytes(st.used_memory_bytes)}`, ''),
              badge(`Keys ${st.total_keys ?? 0}`, ''),
              badge(`Clients ${st.connected_clients ?? 0}`, ''),
              st.hit_ratio_pct !== null && st.hit_ratio_pct !== undefined ? badge(`Hit ratio ${st.hit_ratio_pct}%`, '') : null),
            ks.length ? h('p', { class: 'muted' }, ks.map((k) => `${k.db}: ${k.keys} keys (${k.expires} expiring)`).join(' · ')) : h('p', { class: 'muted' }, 'Keyspace is empty.'));
        }
      } catch (error) {
        replace(statsBox, failure(error));
      }
    };

    replace(dialog, h('div', { class: 'stack' },
      h('div', { class: 'row' },
        h('h2', { class: 'grow' }, `${isPg ? 'SQL Explorer' : 'Redis Explorer'} · ${node.name}`),
        h('button', { type: 'button', class: 'small', onclick: loadOverview }, 'Refresh stats'),
        h('button', { type: 'button', class: 'quiet small', onclick: close }, 'Close')),
      statsBox,
      isOwner() ? h('div', { class: 'stack tight' },
        h('h3', null, isPg ? 'Query (Ctrl/Cmd + Enter)' : 'Redis command (Ctrl/Cmd + Enter)'),
        queryInput,
        h('div', { class: 'row wrap' },
          runBtn,
          h('label', { class: 'row' }, readOnlyBox, h('span', null, 'Read-only mode')),
          node.read_replicas > 0 ? h('label', { class: 'row' }, replicaBox, h('span', null, 'Run on read replica')) : null),
        resultBox)
        : h('p', { class: 'muted' }, 'Interactive queries require organization owner access.')));
    dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    loadOverview();
  };

  const cloneDatabaseDialog = (node) => formDialog({
    title: `Clone ${node.name} (instant btrfs CoW)`,
    intro: `Creates a writable copy-on-write snapshot of ${node.name} in milliseconds (~0 bytes until data diverges). Leave Target project as ${name} to add a sibling database, or name another/new project to branch into staging. Production backups and read replicas are not copied.`,
    fields: [
      { key: 'target_project', label: 'Target project', value: name, placeholder: `${name}-staging` },
      { key: 'target_database', label: 'Target database name', value: `${node.name}-clone`, placeholder: node.name },
      { key: 'environment', label: 'Environment (if creating a new project)', value: 'staging', placeholder: 'staging' },
      { key: 'storage', label: 'Storage override (optional, >= source)', placeholder: node.storage || '' },
    ],
    submit: 'Clone database',
    onSubmit: async (values) => {
      const payload = {
        target_project: (values.target_project || '').trim() || name,
        target_database: (values.target_database || '').trim() || undefined,
        environment: (values.environment || '').trim() || 'staging',
      };
      if ((values.storage || '').trim()) payload.storage = values.storage.trim();
      const res = await api('POST', `${base}/databases/${encodeURIComponent(node.name)}/clone`, payload);
      await refresh();
      location.hash = `#/projects/${encodeURIComponent(res.target_project)}/deploys`;
    },
  });

  const healthDialog = (node) => {
    const isPg = node.engine !== 'redis';
    const dialog = h('dialog', { class: 'dialog form large', 'aria-label': `Health & Slow Queries · ${node.name}` });
    dialog.style.maxWidth = '960px';
    const close = () => { dialog.close(); dialog.remove(); };
    const content = h('div', { class: 'stack' }, h('span', { class: 'muted' }, 'Collecting live database diagnostics…'));
    const problem = h('div');

    const loadHealth = async () => {
      replace(problem);
      try {
        const res = await api('GET', `${base}/databases/${encodeURIComponent(node.name)}/health`);
        const hd = res.health || {};
        const warnings = hd.warnings || [];
        if (isPg) {
          const c = hd.connections || {};
          const connLevel = (c.pct || 0) >= 85 ? 'bad' : (c.pct || 0) >= 70 ? 'warn' : 'ok';
          const active = hd.active_queries || [];
          const slow = hd.slow_queries || [];
          const bloat = hd.bloat || [];
          const missing = hd.missing_indexes || [];
          replace(content,
            warnings.length ? h('div', { class: 'stack tight' }, warnings.map((w) => h('div', { class: 'notice warn' }, w))) : null,
            h('div', { class: 'row wrap' },
              badge(`Connections ${c.total ?? 0}/${c.max_connections ?? '?'} (${c.pct ?? 0}%)`, connLevel),
              badge(`Active ${c.active ?? 0} · Idle ${c.idle ?? 0}${c.idle_in_transaction ? ` · Idle-in-tx ${c.idle_in_transaction}` : ''}`, ''),
              hd.cache_hit_ratio_pct !== null && hd.cache_hit_ratio_pct !== undefined
                ? badge(`Cache hit ${hd.cache_hit_ratio_pct}%`, hd.cache_hit_ratio_pct >= 95 ? 'ok' : 'warn') : null,
              hd.deadlocks ? badge(`Deadlocks ${hd.deadlocks}`, 'bad') : null),
            h('h3', null, `Active queries (${active.length})`),
            active.length ? h('div', { class: 'scroll-box' },
              h('table', null,
                h('thead', null, h('tr', null, h('th', null, 'PID'), h('th', null, 'State'), h('th', { class: 'right' }, 'Duration'), h('th', null, 'Query'), h('th', null, ''))),
                h('tbody', null, active.map((q) => h('tr', null,
                  h('td', { class: 'num mono' }, String(q.pid)),
                  h('td', null, q.wait_event ? `${q.state} (${q.wait_event})` : q.state),
                  h('td', { class: 'num right' }, q.duration_secs !== null && q.duration_secs !== undefined ? `${q.duration_secs}s` : '—'),
                  h('td', { class: 'mono' }, q.query),
                  h('td', { class: 'right' }, isOwner() ? h('button', {
                    type: 'button', class: 'small danger',
                    onclick: async (ev) => {
                      ev.target.disabled = true;
                      try {
                        await api('POST', `${base}/databases/${encodeURIComponent(node.name)}/cancel-query`, { pid: q.pid });
                        await loadHealth();
                      } catch (err) { replace(problem, failure(err)); ev.target.disabled = false; }
                    },
                  }, 'Cancel') : null))))))
              : h('p', { class: 'muted' }, 'No active queries running right now.'),
            h('h3', null, `Top slow queries (pg_stat_statements)`),
            !hd.pg_stat_statements_enabled
              ? h('div', { class: 'notice' }, 'pg_stat_statements is not loaded on this pod yet. Redeploy or update the database to pick up Fyrtal\'s auto-tuned configuration.')
              : slow.length ? h('div', { class: 'scroll-box' },
                h('table', null,
                  h('thead', null, h('tr', null, h('th', { class: 'right' }, 'Calls'), h('th', { class: 'right' }, 'Mean'), h('th', { class: 'right' }, 'Max'), h('th', { class: 'right' }, 'Total'), h('th', null, 'Query'))),
                  h('tbody', null, slow.map((s) => h('tr', null,
                    h('td', { class: 'num right' }, String(s.calls)),
                    h('td', { class: 'num right' }, `${s.mean_ms} ms`),
                    h('td', { class: 'num right' }, `${s.max_ms} ms`),
                    h('td', { class: 'num right' }, `${s.total_ms} ms`),
                    h('td', { class: 'mono' }, s.query))))))
                : h('p', { class: 'muted' }, 'No statement statistics recorded yet.'),
            bloat.length ? [
              h('h3', null, 'Dead tuples & vacuum health'),
              h('table', null,
                h('thead', null, h('tr', null, h('th', null, 'Table'), h('th', { class: 'right' }, 'Live'), h('th', { class: 'right' }, 'Dead'), h('th', { class: 'right' }, 'Dead %'))),
                h('tbody', null, bloat.map((b) => h('tr', null,
                  h('td', { class: 'mono' }, `${b.schema}.${b.name}`),
                  h('td', { class: 'num right' }, String(b.n_live_tup)),
                  h('td', { class: 'num right' }, String(b.n_dead_tup)),
                  h('td', { class: 'num right' }, `${b.dead_pct}%`))))),
            ] : null,
            missing.length ? [
              h('h3', null, 'Sequential-scan index hints'),
              h('table', null,
                h('thead', null, h('tr', null, h('th', null, 'Table'), h('th', { class: 'right' }, 'Seq scans'), h('th', { class: 'right' }, 'Index scans'), h('th', { class: 'right' }, '~Rows'))),
                h('tbody', null, missing.map((m) => h('tr', null,
                  h('td', { class: 'mono' }, `${m.schema}.${m.name}`),
                  h('td', { class: 'num right' }, String(m.seq_scan)),
                  h('td', { class: 'num right' }, String(m.idx_scan ?? 0)),
                  h('td', { class: 'num right' }, String(m.n_live_tup)))))),
            ] : null);
        } else {
          const m = hd.memory || {};
          const st = hd.stats || {};
          const slow = hd.slowlog || [];
          const memLevel = (m.pct || 0) >= 85 ? 'bad' : (m.pct || 0) >= 70 ? 'warn' : 'ok';
          replace(content,
            warnings.length ? h('div', { class: 'stack tight' }, warnings.map((w) => h('div', { class: 'notice warn' }, w))) : null,
            h('div', { class: 'row wrap' },
              badge(`Memory ${m.used_human || '—'}${m.pct !== null && m.pct !== undefined ? ` (${m.pct}%)` : ''}`, memLevel),
              badge(`Clients ${st.connected_clients ?? 0}`, ''),
              badge(`${st.ops_per_sec ?? 0} ops/s`, ''),
              st.hit_ratio_pct !== null && st.hit_ratio_pct !== undefined ? badge(`Hit ratio ${st.hit_ratio_pct}%`, st.hit_ratio_pct >= 80 ? 'ok' : 'warn') : null,
              m.fragmentation_ratio ? badge(`Frag ${m.fragmentation_ratio}x`, m.fragmentation_ratio > 1.8 ? 'warn' : '') : null,
              m.evicted_keys ? badge(`Evicted ${m.evicted_keys}`, 'bad') : null),
            h('h3', null, `Redis slowlog (${slow.length})`),
            slow.length ? h('table', null,
              h('thead', null, h('tr', null, h('th', null, 'ID'), h('th', { class: 'right' }, 'Duration'), h('th', null, 'Command'))),
              h('tbody', null, slow.map((s) => h('tr', null,
                h('td', { class: 'num' }, String(s.id)),
                h('td', { class: 'num right' }, `${s.duration_ms} ms`),
                h('td', { class: 'mono' }, s.command)))))
              : h('p', { class: 'muted' }, 'No slow commands recorded.'));
        }
      } catch (error) {
        replace(content, failure(error));
      }
    };

    replace(dialog, h('div', { class: 'stack' },
      h('div', { class: 'row' },
        h('h2', { class: 'grow' }, `Health & slow queries · ${node.name}`),
        h('button', { type: 'button', class: 'small', onclick: loadHealth }, 'Refresh'),
        h('button', { type: 'button', class: 'quiet small', onclick: close }, 'Close')),
      problem,
      content));
    dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    loadHealth();
  };

  // Wizard to configure automated encrypted S3 backups on a database that has none yet.
  const setupBackupDialog = (node) => {
    const existingBuckets = graph().nodes.filter((n) => n.kind === 'bucket').map((n) => n.name);
    const isPg = node.engine !== 'redis';
    formDialog({
      title: `Set up S3 backups for ${node.name}`,
      intro: existingBuckets.length
        ? 'Encrypted nightly backups will be uploaded automatically to your chosen S3 bucket.'
        : 'Creates an S3 bucket entry in the draft and configures encrypted nightly backups for this database.',
      fields: [
        ...(existingBuckets.length
          ? [{ key: 'bucket', label: 'Bucket', options: [...existingBuckets, '+ New 3rd-party S3 bucket'], value: existingBuckets[0] }]
          : []),
        { key: 'newBucketName', label: existingBuckets.length ? 'New bucket name in spec (if adding new)' : 'Bucket name in spec', value: 'backups' },
        { key: 'endpoint', label: '3rd-party S3 endpoint URL', placeholder: 'https://s3.eu-central-1.amazonaws.com' },
        { key: 'providerBucket', label: 'Bucket name at S3 provider', placeholder: 'my-db-backups' },
        { key: 'region', label: 'Region', value: 'auto' },
        { key: 'accessKeyValue', label: 'S3 access key ID (stored as secret S3_ACCESS_KEY_ID)', placeholder: 'AKIA…' },
        { key: 'secretKeyValue', label: 'S3 secret access key (stored as secret S3_SECRET_ACCESS_KEY)', type: 'password' },
        { key: 'schedule', label: 'Backup schedule (UTC cron)', value: '0 2 * * *' },
        { key: 'retentionDays', label: 'Retention (days)', value: '30' },
        ...(isPg ? [{ key: 'pointInTime', label: 'Enable continuous WAL archiving (point-in-time recovery to any second)', type: 'checkbox', value: true }] : []),
      ],
      submit: 'Add to the draft',
      onSubmit: async (v) => {
        const creatingNew = !existingBuckets.length || v.bucket === '+ New 3rd-party S3 bucket';
        const targetBucket = creatingNew ? v.newBucketName : v.bucket;
        if (creatingNew) {
          if (!SpecEdit.validName(targetBucket)) throw new Error('Bucket name in spec must be lowercase letters, digits and dashes.');
          if (!v.endpoint || !v.providerBucket) throw new Error('S3 endpoint URL and provider bucket name are required.');
          const toStore = {};
          if (v.accessKeyValue) toStore.S3_ACCESS_KEY_ID = v.accessKeyValue;
          if (v.secretKeyValue) toStore.S3_SECRET_ACCESS_KEY = v.secretKeyValue;
          if (Object.keys(toStore).length) await api('POST', `${base}/secrets`, toStore);
        }
        const retention = v.retentionDays ? number(v.retentionDays, 'Retention days') : undefined;
        editOrThrow((text) => {
          let out = text;
          if (creatingNew) {
            out = SpecEdit.addBucket(out, targetBucket, {
              endpoint: v.endpoint,
              bucket: v.providerBucket,
              region: v.region || 'auto',
              accessKeySecret: 'S3_ACCESS_KEY_ID',
              secretKeySecret: 'S3_SECRET_ACCESS_KEY',
            });
          }
          return SpecEdit.setDatabaseBackup(out, node.name, {
            bucket: targetBucket,
            schedule: v.schedule || '0 2 * * *',
            retentionDays: retention,
            pointInTime: Boolean(v.pointInTime),
          });
        });
      },
    });
  };

  const showInSpec = (nodeName) => {
    const range = SpecEdit.resourceRange(editor.area.value, nodeName);
    view.side = 'spec';
    drawSide();
    if (range) editor.reveal(range.start, range.end);
  };

  const loadRuns = async () => {
    try {
      view.runs = (await api('GET', `${base}/jobs`)).runs;
    } catch { view.runs = []; }
    if (view.side === 'node') replace(sideBody, nodePanel());
  };

  // Copying another database into this one, and how earlier copies went.
  const importPanel = (node) => {
    if (view.runs === null) loadRuns();
    const copies = (view.runs || []).filter((r) => r.job === `import-${node.name}`);
    const now = Date.now() / 1000;
    const start = () => formDialog({
      title: `Copy data into ${node.name}`,
      intro: 'Everything in another PostgreSQL database is copied into this one, as it is at one moment. Tables that exist here under the same name are replaced. The other database must be reachable from the internet and not newer than this one. Its address is used for the copy and then forgotten.',
      fields: [{ key: 'source', label: 'Address of the other database', type: 'password', placeholder: 'postgres://user:password@host:5432/database' }],
      submit: 'Start the copy',
      onSubmit: async (values) => {
        const started = await api('POST', `${base}/databases/${encodeURIComponent(node.name)}/import`, { source: values.source });
        view.logsPod = started.pod;
        await loadRuns();
      },
    });
    return [
      h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Data from elsewhere'),
        canWrite() ? h('button', { class: 'small', onclick: start }, 'Copy data in') : null),
      copies.length ? h('table', null, h('tbody', null, copies.slice(0, 4).map((r) => h('tr', {
        class: r.log_kept ? 'link' : '', title: r.log_kept ? 'Show its log' : '',
        onclick: () => { if (r.log_kept) logDialog(`Copy into ${node.name}`, r.pod); },
      },
        h('td', null, runState(r)),
        h('td', { class: 'muted' }, r.message || (r.state === 'succeeded' ? 'the copy is complete' : 'copying')),
        h('td', { class: 'num right muted' }, r.finished_at ? ago(now - r.finished_at) : 'now')))))
        : h('p', { class: 'muted' }, 'Moving in? Copy an existing PostgreSQL database into this one.'),
    ];
  };

  // Backups in the database's bucket: the latest runs, a backup now, a restore, the key.
  const backupPanel = (node) => {
    if (view.runs === null) loadRuns();
    const name = encodeURIComponent(node.name);
    const runs = (view.runs || []).filter((r) => r.job === `backup-${node.name}` || r.job === `restore-${node.name}`);
    const now = Date.now() / 1000;
    const pointInTime = Boolean(node.backup && node.backup.pointInTime);
    const backUp = async (event) => {
      event.target.disabled = true;
      try {
        const started = await api('POST', `${base}/databases/${name}/backup`);
        view.logsPod = started.pod;
        toast(`Backup of ${node.name} started.`, 'ok');
      } catch (error) {
        toast(error.message, 'bad');
      } finally {
        event.target.disabled = false;
      }
      await loadRuns();
    };
    const restore = () => formDialog({
      title: `Restore ${node.name}`,
      intro: `The database becomes exactly what the backup holds. A dump of it as it is now is kept in the bucket first, and its connections are closed once when the restored copy takes its place. Leave both fields empty for the latest dump.${pointInTime ? ' Or give a moment: the database comes back as it was at that second.' : ''}`,
      fields: [{ key: 'dump', label: 'Dump', placeholder: '20261128T020000Z.pgdump.enc', hint: 'As a backup\'s log names it.' },
        ...(pointInTime ? [{ key: 'time', label: 'Or a moment, in UTC', placeholder: '2026-11-28T15:13:07Z' }] : []),
        { key: 'confirm', label: `Type ${node.name} to confirm`, placeholder: node.name }],
      submit: 'Restore',
      danger: true,
      onSubmit: async (values) => {
        if (values.confirm !== node.name) throw new Error(`type ${node.name} to confirm`);
        const started = await api('POST', `${base}/databases/${name}/restore`, { dump: values.dump || null, time: values.time || null });
        view.logsPod = started.pod;
        await loadRuns();
      },
    });
    const showKey = async () => {
      try {
        const made = await api('GET', `${base}/databases/${name}/backup-key`);
        showOnce('Backup key', `Backups of ${node.name} are encrypted with this key. Without it they cannot be read: keep it somewhere other than the bucket and Fyrtal. Looking at it is recorded in the audit log.`, made.key);
      } catch (error) { toast(error.message, 'bad'); }
    };
    return [
      h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Backups'),
        canWrite() ? h('button', { class: 'small', onclick: backUp }, 'Back up now') : null,
        isOwner() ? h('button', { class: 'small', onclick: restore }, 'Restore…') : null,
        isOwner() ? h('button', { class: 'small quiet', onclick: showKey }, 'Key') : null),
      h('p', { class: 'muted' }, `To ${node.backup.bucket}, ${pointInTime ? 'with its log, to any second' : 'as nightly dumps'}${node.backup.retentionDays ? `, kept ${node.backup.retentionDays} days` : ''}.`),
      runs.length ? h('table', null, h('tbody', null, runs.slice(0, 5).map((r) => h('tr', {
        class: r.log_kept ? 'link' : '', title: r.log_kept ? 'Show its log' : '',
        onclick: () => { if (r.log_kept) logDialog(r.job.startsWith('restore-') ? `Restore of ${node.name}` : `Backup of ${node.name}`, r.pod); },
      },
        h('td', null, runState(r)),
        h('td', { class: 'muted' }, r.job.startsWith('restore-') ? 'restore' : 'backup', r.message ? ` · ${r.message}` : ''),
        h('td', { class: 'num right muted' }, r.finished_at ? ago(now - r.finished_at) : 'now')))))
        : h('p', { class: 'muted' }, 'No backup has run yet.'),
    ];
  };

  // The log of a pod that is not on the map, such as a copy's.
  const logDialog = async (title, pod) => {
    const dialog = h('dialog', { class: 'dialog form wide', 'aria-label': title });
    const box = h('div', { class: 'logs mono' }, 'Loading…');
    const close = () => { dialog.close(); dialog.remove(); };
    replace(dialog, h('div', { class: 'stack' }, h('h2', null, title), box,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Close'))));
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    try {
      const data = await api('GET', `${base}/pods/${encodeURIComponent(pod)}/logs?lines=500`);
      replace(box, (data.lines || []).length ? data.lines.map((l) => h('div', { class: l.stream },
        h('span', { class: 't' }, `${new Date(l.ts).toLocaleTimeString()} `), renderAnsi(l.line))) : h('span', { class: 'muted' }, 'No output.'));
    } catch (error) { replace(box, h('span', { class: 'muted' }, error.message)); }
  };

  const runState = (run) => badge(run.state, run.state === 'succeeded' ? 'ok' : run.state === 'failed' ? 'bad' : 'warn');

  // What a resource is given for one of its connections: the address and the variables that hold it.
  const connection = (edge) => {
    const g = graph();
    const prefix = edge.to.toUpperCase().replace(/-/g, '_');
    const targetBucket = g.nodes.find((n) => n.name === edge.to && n.kind === 'bucket');
    if (edge.backup) {
      return {
        address: 'HTTPS (S3)',
        variables: [['Automated backup', `${edge.from} → ${edge.to}`]],
        isDatabase: false,
        isBucket: true,
        isBackup: true,
      };
    }
    if (targetBucket || edge.bucket) {
      const bucketCount = g.edges.filter((e) => e.from === edge.from && !e.backup && g.nodes.some((n) => n.name === e.to && n.kind === 'bucket')).length;
      const endpoint = (targetBucket && targetBucket.endpoint) || 'https://s3…';
      const bName = (targetBucket && targetBucket.bucket) || `fy-…-${edge.to}`;
      const region = (targetBucket && targetBucket.region) || 'auto';
      const variables = [
        [`${prefix}_ENDPOINT`, endpoint],
        [`${prefix}_BUCKET`, bName],
        [`${prefix}_REGION`, region],
        [`${prefix}_ACCESS_KEY_ID`, '… (secret)'],
        [`${prefix}_SECRET_ACCESS_KEY`, '… (secret)'],
      ];
      if (bucketCount === 1) {
        variables.unshift(
          ['AWS_ENDPOINT_URL_S3', endpoint],
          ['S3_BUCKET', bName],
          ['AWS_REGION', region],
          ['AWS_ACCESS_KEY_ID', '… (secret)'],
          ['AWS_SECRET_ACCESS_KEY', '… (secret)'],
        );
      }
      return { address: endpoint, variables, isDatabase: false, isBucket: true, isBackup: false };
    }
    const targetDb = g.nodes.find((n) => n.name === edge.to && n.kind === 'database');
    if (edge.wit) {
      const engine = (targetDb && targetDb.engine) || 'postgres';
      const iface = `fyrtal:data/${engine}@0.1.0`;
      return {
        address: iface,
        variables: [[`WIT binding`, `"${edge.to}" (over project mTLS)`]],
        isDatabase: true,
        isBucket: false,
        isBackup: false,
        isWit: true,
      };
    }
    const isDatabase = Boolean(targetDb);
    const address = `localhost:${edge.port}`;
    const variables = [[`${prefix}_ADDR`, address]];
    if (targetDb) {
      const engine = targetDb.engine || 'postgres';
      const sameEngine = g.edges.filter((e) => e.from === edge.from && g.nodes.some((n) => n.name === e.to && n.kind === 'database' && (n.engine || 'postgres') === engine)).length;
      const url = engine === 'sqlite' ? `http://${address}` : engine === 'redis' ? `redis://default:…@${address}/0` : `postgres://app:…@${address}/app`;
      // A SQLite database's token comes beside its address, for a libSQL client takes them apart.
      if (engine === 'sqlite') variables.unshift([`${prefix}_AUTH_TOKEN`, '…']);
      variables.unshift([`${prefix}_URL`, url]);
      if (sameEngine === 1 && engine === 'sqlite') variables.unshift(['SQLITE_URL', url], ['SQLITE_AUTH_TOKEN', '…']);
      else if (sameEngine === 1) variables.unshift([engine === 'redis' ? 'REDIS_URL' : 'DATABASE_URL', url]);
    } else {
      variables.unshift([`${prefix}_URL`, `http://${address}`]);
    }
    return { address, variables, isDatabase, isBucket: false, isBackup: false };
  };

  const portDialog = (edge) => formDialog({
    title: `Port for ${edge.from} → ${edge.to}`,
    intro: `${edge.from} reaches ${edge.to} on this port of its own localhost. Any port works that ${edge.from} does not use itself, for example 5432 for an application that expects its database there.`,
    fields: [{ key: 'port', label: 'Port', value: edge.port }],
    submit: 'Change the draft',
    onSubmit: (v) => {
      const port = number(v.port, 'The port');
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('A port is a whole number from 1 to 65535.');
      editOrThrow((text) => SpecEdit.setUsePort(text, edge.from, edge.to, port));
      view.edge = { ...edge, port };
    },
  });

  // Takes a hostname away from its service, in the draft.
  const removeHostname = (node) => editDraft((text) => SpecEdit.setField(text, node.service, node.own ? 'host' : 'public', null));

  // A public hostname: where traffic from the internet enters the project.
  // What is left to do before a hostname of one's own carries traffic, with DNS asked as it is now.
  const dnsOf = {};
  const switchOver = (node) => {
    const box = h('div', { class: 'stack tight' });
    const edge = view.data.edge_hostname;
    const known = (view.data.hostnames || []).find((x) => x.hostname === node.name);
    const other = graph().nodes.find((n) => n.kind === 'ingress' && n.service === node.service && !n.own);
    const draw = () => {
      const dns = dnsOf[node.name];
      const cname = (dns && dns.acme_cname) || (known && known.acme_cname) || null;
      const step = (done, title, ...detail) => h('li', { class: done === true ? 'done' : done === false ? 'todo' : '' }, h('b', null, title), ' ', detail);
      replace(box,
        h('h3', null, 'Switching over'),
        h('ol', { class: 'path steps' },
          step(other ? true : null, 'Try the service first.', other
            ? ['It answers on ', h('a', { href: `https://${other.name}`, target: '_blank', rel: 'noreferrer' }, other.name), ' before anything is switched.']
            : `Set public: true on ${node.service} to get a hostname of the platform to test on.`),
          cname ? step(dns && dns.acme_cname ? dns.acme_cname.ready : null, 'Pre-issue the certificate with DNS-01 (zero downtime).',
            ['Create a CNAME from ', h('code', null, cname.name), ' to ', h('code', null, cname.target),
              ' before moving live traffic. The certificate will be issued in advance.'],
            dns && dns.acme_cname ? h('div', { class: 'muted' }, dns.acme_cname.ready
              ? 'Delegation CNAME is in place; DNS-01 validation is active.'
              : dns.acme_cname.found ? `CNAME currently points to ${dns.acme_cname.found}.`
                : 'No delegation CNAME found yet (optional: HTTP-01 will be used once DNS points here).') : null) : null,
          step(dns ? dns.points_here : null, 'Point the DNS record here.', edge
            ? ['Create a CNAME record from ', h('code', null, node.name), ' to ', h('code', null, edge), '.',
              dns && dns.expected.length ? [' For a bare domain, which cannot have one, use its addresses: ', h('code', null, dns.expected.join(', ')), '.'] : null]
            : 'Ask the operators of this installation for the address of its edge.',
            dns ? h('div', { class: 'muted' }, dns.points_here === true ? 'DNS points here.'
              : dns.found.length ? `DNS now answers ${dns.found.join(', ')}${dns.points_here === false ? ', which is somewhere else' : ''}.`
              : 'DNS has no address for this name yet.') : null),
          step(known && known.certificate === 'issued' && known.issuer !== 'own' ? true : (known && known.issuer === 'own' ? null : false), 'The certificate follows by itself.',
            known && known.certificate === 'issued' ? (known.issuer === 'own' ? 'This installation issues its own certificates; browsers will warn.' : 'It is issued.')
              : cname ? 'Once the DNS-01 CNAME is set (or DNS points here for HTTP-01), the certificate is issued automatically.'
                : 'It can be issued only once DNS points here, and takes about a minute. Until then browsers show a certificate warning for this name.')),
        h('div', null, h('button', { class: 'small', onclick: check }, 'Ask DNS again')));
    };
    const check = async () => {
      try { dnsOf[node.name] = await api('GET', `${base}/hostnames/${encodeURIComponent(node.name)}/dns`); } catch { dnsOf[node.name] = null; }
      draw();
    };
    draw();
    if (dnsOf[node.name] === undefined) { dnsOf[node.name] = null; check(); }
    return box;
  };

  const ingressPanel = (node) => {
    const known = (view.data.hostnames || []).find((x) => x.hostname === node.name);
    const service = graph().nodes.find((n) => n.name === node.service) || {};
    const state = ingressState(view.data, node);
    const fact = (label, value) => (value === null || value === undefined ? null : [h('dt', null, label), h('dd', null, value)]);
    return [
      h('dl', { class: 'kv' },
        fact('Address', h('a', { href: `https://${node.name}`, target: '_blank', rel: 'noreferrer' }, `https://${node.name}`)),
        fact('Leads to', node.routes
          ? h('span', null, Object.entries(node.routes).map(([p, s], i) => [i ? ', ' : null, h('code', null, p), ' → ', h('b', null, s)]))
          : h('span', null, h('b', null, node.service), service.port ? ` on its port ${service.port}` : '')),
        fact('Kind', node.own ? 'a hostname of your own' : 'a hostname of the platform'),
        fact('Certificate', badge(state.text.replace('HTTPS · ', ''), state.cls || 'warn')),
        fact('Valid until', known && known.not_after ? new Date(known.not_after * 1000).toLocaleDateString() : null)),
      known && known.error ? h('div', { class: 'notice warn' }, known.error) : null,
      known && known.issuer === 'own' ? h('p', { class: 'muted' },
        'This installation has no public certificate authority configured, so it issued the certificate itself. Browsers will not trust it.') : null,
      h('h3', null, 'Right now'),
      flowFacts({ to: node.service, public: true }),
      (graph().nodes.filter((n) => n.kind === 'ingress' && n.service === node.service).length > 1)
        ? h('p', { class: 'muted' }, `Counted for all hostnames of ${node.service} together.`) : null,
      h('h3', null, 'The way in'),
      h('ol', { class: 'path' },
        h('li', null, h('b', null, 'Browser'), ` connects to ${node.name} on port 443. Port 80 only redirects there.`),
        h('li', null, h('b', null, 'Edge'), ' reads the hostname and passes the connection on without decrypting it.'),
        h('li', null, h('b', null, `Supervisor of ${node.service}`), ' holds the certificate and ends the encryption.'),
        h('li', null, h('b', null, node.service), service.port ? ` receives plain HTTP on its port ${service.port}.` : ' receives plain HTTP.')),
      node.own ? switchOver(node) : null,
      node.routes && canWrite() ? [
        h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Path routes'),
          h('button', { class: 'small', onclick: () => addRouteDialog(node.name) }, '+ Add path')),
        h('table', null, h('tbody', null, Object.entries(node.routes).map(([prefix, svc]) => h('tr', null,
          h('td', null, h('code', null, prefix)),
          h('td', null, '→ ', h('b', null, svc)),
          h('td', { class: 'right' }, h('button', {
            class: 'small danger',
            onclick: () => {
              if (editDraft((text) => SpecEdit.setRoute(text, node.name, prefix, null))) {
                if (Object.keys(node.routes).length <= 1) view.selected = null;
                drawSide();
              }
            },
          }, 'Remove')))))),
      ] : null,
      canWrite() && !node.routes ? h('div', null, h('button', {
        class: 'small danger',
        onclick: () => { if (removeHostname(node)) { view.selected = null; drawSide(); } },
      }, 'Remove this hostname')) : null,
    ];
  };

  const edgePanel = () => {
    if (view.edge.public) {
      const node = graph().nodes.find((n) => n.name === view.edge.from);
      return node ? ingressPanel(node) : [h('p', { class: 'muted' }, 'This hostname is no longer in the draft.')];
    }
    // The draft may have changed the port since the line was selected.
    const edge = graph().edges.find((e) => e.from === view.edge.from && e.to === view.edge.to) || view.edge;
    const { from, to } = edge;
    const c = connection(edge);
    if (c.isBackup) {
      return [
        h('dl', { class: 'kv' },
          h('dt', null, 'Database'), h('dd', null, h('b', null, from)),
          h('dt', null, 'Backup bucket'), h('dd', null, h('b', null, to))),
        h('p', { class: 'muted' }, `Scheduled and on-demand encrypted backups of ${from} are uploaded directly to ${to} using AES-256-GCM.`),
        canWrite() ? h('div', null, h('button', {
          class: 'small danger',
          onclick: () => { if (editDraft((text) => SpecEdit.setField(text, from, 'backup', null))) { view.edge = null; drawSide(); } },
        }, 'Remove backup configuration')) : null,
      ];
    }
    if (c.isBucket) {
      return [
        h('dl', { class: 'kv' },
          h('dt', null, 'From'), h('dd', null, h('b', null, from)),
          h('dt', null, 'Bucket'), h('dd', null, h('b', null, to)),
          h('dt', null, 'Endpoint'), h('dd', null, h('code', null, c.address))),
        h('p', { class: 'muted' }, `${from} talks to ${to} over HTTPS using standard S3 SDKs. Fyrtal injects the endpoint and scoped credentials below automatically.`),
        h('h3', null, `Variables ${from} is given`),
        h('table', null, h('tbody', null, c.variables.map(([vName, value]) => h('tr', null,
          h('td', null, h('code', null, vName)), h('td', { class: 'mono muted' }, value))))),
        canWrite() ? h('div', null, h('button', {
          class: 'small danger',
          onclick: () => { if (editDraft((text) => SpecEdit.removeUse(text, from, to))) { view.edge = null; drawSide(); } },
        }, 'Remove this connection')) : null,
      ];
    }
    if (c.isWit) {
      return [
        h('dl', { class: 'kv' },
          h('dt', null, 'From'), h('dd', null, h('b', null, from)),
          h('dt', null, 'Database'), h('dd', null, h('b', null, to)),
          h('dt', null, 'Interface'), h('dd', null, h('code', null, c.address))),
        h('p', { class: 'muted' }, `${from} queries ${to} directly through the host WIT binding over project mTLS (:7443). Database credentials stay inside fyrtal-wasm and are never exposed to guest memory.`),
        canWrite() ? h('div', null, h('button', {
          class: 'small danger',
          onclick: () => { if (editDraft((text) => SpecEdit.removeUse(text, from, to))) { view.edge = null; drawSide(); } },
        }, 'Remove this connection')) : null,
      ];
    }
    return [
      h('dl', { class: 'kv' },
        h('dt', null, 'From'), h('dd', null, h('b', null, from)),
        h('dt', null, 'To'), h('dd', null, h('b', null, to)),
        h('dt', null, 'Address'), h('dd', null, h('code', null, c.address), h('span', { class: 'muted' }, ` inside ${from}`))),
      h('p', { class: 'muted' },
        `${from} connects to this port of its own localhost, in plain text. Its supervisor carries the connection, encrypted, to ${to}. Nothing outside ${from} can use the port.`),
      h('h3', null, 'Right now'),
      flowFacts(edge),
      h('h3', null, `Variables ${from} is given`),
      h('table', null, h('tbody', null, c.variables.map(([vName, value]) => h('tr', null,
        h('td', null, h('code', null, vName)), h('td', { class: 'mono muted' }, value))))),
      c.isDatabase ? h('p', { class: 'muted' }, 'The address with the password is delivered as a secret, not as a plain variable.') : null,
      canWrite() ? h('div', { class: 'row wrap' },
        h('button', { class: 'small', onclick: () => portDialog(edge) }, 'Change the port'),
        h('button', {
          class: 'small danger',
          onclick: () => { if (editDraft((text) => SpecEdit.removeUse(text, from, to))) { view.edge = null; drawSide(); } },
        }, 'Remove this connection')) : null,
    ];
  };

  // The pods of a resource that can be looked into, and the one chosen among them.
  const podChoice = (node) => {
    if (node.kind === 'function') {
      const fns = functionsOf(view.data, node.name);
      const targets = fns.map((f) => f.id);
      if (view.logsPod === '__all__' && targets.length > 1) return { pods: [], runs: [], targets };
      if (!view.logsPod || !targets.includes(view.logsPod)) view.logsPod = targets.length ? targets[0] : null;
      return { pods: [], runs: [], targets };
    }
    const pods = node.kind === 'database'
      ? [
          ...podsOf(view.data, node.name),
          ...(node.read_service ? podsOf(view.data, node.read_service) : []),
          ...(node.pooler && node.pooler.service ? podsOf(view.data, node.pooler.service) : []),
        ]
      : podsOf(view.data, node.name);
    const runs = node.kind === 'job' ? (view.runs || []).filter((r) => r.job === node.name) : [];
    if (node.kind === 'job' && view.runs === null) loadRuns();
    const targets = node.kind === 'job' ? runs.filter((r) => r.log_kept && r.state !== 'waiting').map((r) => r.pod) : pods.map((p) => p.id);
    if (view.logsPod === '__all__' && targets.length > 1) return { pods, runs, targets };
    if (!view.logsPod || !targets.includes(view.logsPod)) view.logsPod = targets.length ? targets[0] : null;
    return { pods, runs, targets };
  };

  const bucketPanel = (node) => {
    const known = (view.data.buckets || []).find((b) => b.name === node.name);
    const inDraft = Boolean(SpecEdit.resourceRange(editor.area.value, node.name));
    const users = graph().edges.filter((e) => e.to === node.name);
    const fact = (label, value) => (value === null || value === undefined ? null : [h('dt', null, label), h('dd', null, value)]);
    return [
      h('dl', { class: 'kv' },
        fact('Kind', node.external ? '3rd-party S3 bucket' : 'platform-managed S3 bucket'),
        fact('Endpoint', (known && known.endpoint) || node.endpoint ? h('code', null, (known && known.endpoint) || node.endpoint) : null),
        fact('Bucket', (known && known.bucket) || node.bucket ? h('code', null, (known && known.bucket) || node.bucket) : null),
        fact('Region', (known && known.region) || node.region),
        fact('Access', node.public ? 'public read' : 'private (SigV4)'),
        fact('Quota', node.max_size || (known && known.max_size_mb ? size(known.max_size_mb) : null)),
        fact('State', known ? badge(known.state, known.state === 'attached' ? 'ok' : 'warn') : 'not deployed yet')),
      h('div', { class: 'row wrap' },
        inDraft ? h('button', { class: 'small', onclick: () => showInSpec(node.name) }, 'Show in the spec') : null,
        canWrite() && inDraft ? h('button', { class: 'small', onclick: () => editDialog(node) }, 'Change') : null,
        canWrite() && inDraft ? h('button', { class: 'small danger', onclick: () => removeDialog(node) }, 'Remove') : null),
      users.length
        ? h('p', { class: 'muted' }, `Used by ${users.map((e) => e.backup ? `${e.from} (backups)` : e.from).join(', ')}.`)
        : h('p', { class: 'muted' }, 'Drag a connection from a service or job to grant it S3 credentials for this bucket.'),
    ];
  };

  const functionPanel = (node) => {
    const fns = functionsOf(view.data, node.name);
    const hostnames = (view.data.hostnames || []).filter((x) => x.service === node.name);
    const inDraft = Boolean(SpecEdit.resourceRange(editor.area.value, node.name));
    const isRunningResource = Boolean(view.data.graph && view.data.graph.nodes.some((n) => n.name === node.name));
    const outgoing = graph().edges.filter((e) => e.from === node.name);
    const incoming = graph().edges.filter((e) => e.to === node.name && !e.public);
    const due = (view.data.schedules || []).find((x) => x.job === node.name);
    const fact = (label, value) => (value === null || value === undefined ? null : [h('dt', null, label), h('dd', null, value)]);
    const invokeBox = h('div', { class: 'stack tight' });
    return [
      h('dl', { class: 'kv' },
        fact('Kind', 'serverless function (WASI 0.2 / Wasmtime)'),
        fact('Image', node.image ? h('code', null, node.image) : null),
        fact('Idle cost', '€0.00 / month (scale-to-zero)'),
        fact('Limits', `${node.max_memory || '32Mi'} RAM · ${node.timeout_ms || 5000} ms timeout · ${node.max_concurrency || 64} concurrency`),
        fact('Egress', (node.egress && node.egress.length) ? h('span', { class: 'mono' }, node.egress.join(', ')) : 'none (deny-by-default)'),
        fact('Schedule', node.schedule ? h('span', null, h('code', null, node.schedule), ' (UTC)') : null),
        fact('Next', due ? `${when(due.next_at)} · ${dueIn(due.next_at - Date.now() / 1000)}` : null)),
      h('div', { class: 'row wrap' },
        inDraft ? h('button', { class: 'small', onclick: () => showInSpec(node.name) }, 'Show in the spec') : null,
        canWrite() && isRunningResource && fns.length ? h('button', {
          class: 'small primary',
          onclick: async (event) => {
            event.target.disabled = true;
            replace(invokeBox, h('div', { class: 'notice' }, 'Invoking function…'));
            try {
              const res = await api('POST', `${base}/functions/${encodeURIComponent(node.name)}/invoke`, {
                method: 'POST', path: node.schedule ? '/.fyrtal/cron' : '/',
              });
              const cls = res.ok ? 'notice' : 'notice warn';
              const summary = res.error
                ? `Failed (${res.duration_ms ?? 0} ms): ${res.error}`
                : `HTTP ${res.status} in ${res.duration_ms ?? 0} ms`;
              replace(invokeBox, h('div', { class: cls },
                h('div', null, h('b', null, summary)),
                res.body ? h('pre', { class: 'mono invoke-body' }, res.body) : null));
              await refresh();
              drawMap();
            } catch (error) {
              replace(invokeBox, h('div', { class: 'notice warn' }, error.message));
            }
            event.target.disabled = false;
          },
        }, 'Invoke now') : null,
        canWrite() && inDraft ? h('button', { class: 'small danger', onclick: () => removeDialog(node) }, 'Remove') : null),
      invokeBox,
      fns.length ? [
        h('h3', null, 'Instances'),
        h('table', null,
          h('thead', null, h('tr', null, h('th', null, 'Host'), h('th', null, 'State'), h('th', { class: 'right' }, 'Reqs'), h('th', { class: 'right' }, 'Err'))),
          h('tbody', null, fns.map((f) => h('tr', null,
            h('td', null, h('b', null, f.host), h('div', { class: 'mono muted' }, f.digest ? f.digest.slice(0, 12) : f.id)),
            h('td', null, badge(f.health || f.phase || 'ready', f.health === 'unhealthy' || f.phase === 'failed' ? 'bad' : f.health === 'degraded' ? 'warn' : 'ok')),
            h('td', { class: 'num right' }, String(f.requests_total ?? 0)),
            h('td', { class: 'num right muted' }, String((Number(f.errors_total) || 0) + (Number(f.timeouts_total) || 0) + (Number(f.oom_total) || 0))))))),
        ...fns.filter((f) => f.error).map((f) => h('div', { class: 'notice warn' }, `${f.host}: ${f.error}`)),
      ] : h('p', { class: 'muted' }, 'Not deployed yet. Apply the plan to load this function into fyrtal-wasm.'),
      hostnames.length ? [h('h3', null, 'Public hostnames'),
        h('table', null, h('tbody', null, hostnames.map((x) => h('tr', null,
          h('td', null, h('a', { href: `https://${x.hostname}`, target: '_blank', rel: 'noreferrer' }, x.hostname)),
          h('td', null, x.certificate === 'issued'
            ? badge(x.issuer === 'own' ? 'own certificate' : 'certificate issued', x.issuer === 'own' ? 'warn' : 'ok')
            : badge(x.certificate === 'failed' ? 'no certificate' : 'waiting for a certificate', x.certificate === 'failed' ? 'bad' : 'warn')),
          h('td', { class: 'num right muted' }, x.not_after ? `until ${new Date(x.not_after * 1000).toLocaleDateString()}` : '')))))] : null,
      outgoing.length ? [h('h3', null, 'Connections'),
        h('table', null,
          h('thead', null, h('tr', null, h('th', null, 'To'), h('th', null, 'Via'), h('th', null, 'Binding'))),
          h('tbody', null, outgoing.map((edge) => {
            const c = connection(edge);
            return h('tr', { class: 'link', onclick: () => { view.edge = edge; view.selected = null; drawMap(); drawSide(); } },
              h('td', null, h('b', null, edge.to)),
              h('td', null, h('code', null, c.address)),
              h('td', null, h('code', null, c.variables[0][0])));
          })))] : null,
      incoming.length ? h('p', { class: 'muted' }, `Called over project mTLS by ${incoming.map((e) => e.from).join(', ')}.`) : null,
    ];
  };

  const nodePanel = () => {
    if (view.edge) return edgePanel();
    const node = graph().nodes.find((n) => n.name === view.selected);
    if (!node) return [h('p', { class: 'muted' }, 'Select a resource or a connection on the map.')];
    if (node.kind === 'ingress') return ingressPanel(node);
    if (node.kind === 'bucket') return bucketPanel(node);
    if (node.kind === 'function') return functionPanel(node);
    const { pods, runs } = podChoice(node);
    const volume = (view.data.volumes || []).find((v) => v.database === node.name);
    const hostnames = (view.data.hostnames || []).filter((x) => x.service === node.name);
    const fact = (label, value) => (value === null || value === undefined ? null : [h('dt', null, label), h('dd', null, value)]);
    const phase = (p) => badge(p.phase, p.phase === 'running' ? (p.health === 'unhealthy' ? 'bad' : p.health === 'unknown' ? 'warn' : 'ok')
      : ['failed', 'lost'].includes(p.phase) ? 'bad' : 'warn');
    const use = (p) => (p.state === 'active' ? null : badge(p.state, 'warn'));
    const inDraft = Boolean(SpecEdit.resourceRange(editor.area.value, node.name));
    const isRunningResource = Boolean(view.data.graph && view.data.graph.nodes.some((n) => n.name === node.name));
    const outgoing = graph().edges.filter((e) => e.from === node.name);
    const incoming = graph().edges.filter((e) => e.to === node.name && !e.public);
    const secretFileEntries = Object.entries(node.secret_files || {});
    const mountedSummary = [...(node.files || []).map((p) => p), ...secretFileEntries.map(([p, sName]) => `${p} ← ${sName}`)];
    const now = Date.now() / 1000;
    return [
      h('dl', { class: 'kv' },
        fact('Kind', node.kind),
        fact('Image', node.image ? h('code', null, node.image) : null),
        fact('Engine', node.engine ? `${node.engine} ${node.version}` : null),
        fact('Pooler', node.pooler ? `PgBouncer (${node.pooler.mode} · max ${node.pooler.max_client_conn} clients · ${node.pooler.replicas} ${node.pooler.replicas === 1 ? 'pod' : 'pods'})` : null),
        fact('Extensions', node.extensions && node.extensions.length ? h('span', { class: 'mono' }, node.extensions.join(', ')) : null),
        fact('Replicas', node.replicas),
        fact('Port', node.port ? `${node.port}${node.protocol && node.protocol !== 'http' ? ` (${node.protocol})` : ''}` : null),
        fact('Placement', node.placement && node.placement !== 'spread' ? `${node.placement}${node.class ? ` · class ${node.class}` : ''}` : (node.class ? `class ${node.class}` : null)),
        fact('Reserved', node.cpu ? `${node.cpu} vCPU · ${node.memory}` : null),
        fact('Storage', node.storage || (node.volume ? `${node.volume.size} at ${node.volume.mount}` : null)),
        fact('Mounted files', mountedSummary.length ? h('span', { class: 'mono' }, mountedSummary.join(', ')) : null),
        fact('Runs', node.run === 'beforeDeploy' ? 'before each deploy' : node.run === 'manual' ? 'when started by hand'
          : node.run === 'schedule' ? h('span', null, 'on the schedule ', h('code', null, node.schedule), ' (UTC)') : null),
        fact('Next', (() => {
          const due = (view.data.schedules || []).find((x) => x.job === node.name);
          return due ? `${when(due.next_at)} · ${dueIn(due.next_at - Date.now() / 1000)}` : null;
        })())),
      h('div', { class: 'row wrap' },
        inDraft ? h('button', { class: 'small', onclick: () => showInSpec(node.name) }, 'Show in the spec') : null,
        canWrite() && inDraft ? h('button', { class: 'small', onclick: () => editDialog(node) }, 'Change') : null,
        canWrite() && isRunningResource && (node.kind === 'database' || (node.kind === 'service' && node.port)) && pods.length
          ? h('button', { class: 'small', onclick: () => connectDialog(node) }, 'Connect locally') : null,
        node.kind === 'database' && isRunningResource && pods.length
          ? h('button', { class: 'small primary', onclick: () => explorerDialog(node) }, node.engine === 'redis' ? 'Explore Redis' : 'Query SQL') : null,
        node.kind === 'database' && node.engine !== 'sqlite' && isRunningResource && pods.length
          ? h('button', { class: 'small', onclick: () => healthDialog(node) }, 'Health & slow queries') : null,
        isOwner() && node.kind === 'database' && isRunningResource && pods.length
          ? h('button', { class: 'small', onclick: () => cloneDatabaseDialog(node) }, 'Clone (CoW)') : null,
        canWrite() && node.kind === 'service' && isRunningResource && pods.length ? h('button', {
          class: 'small',
          title: 'Rolling-replace this service\'s pods and pull fresh images without touching databases',
          onclick: async (event) => {
            event.target.disabled = true;
            try {
              await api('POST', `${base}/restart`, { service: node.name });
              await refresh();
              drawMap();
              drawSide();
            } catch (error) { view.draftProblem = error.message; drawBanner(); }
            event.target.disabled = false;
          },
        }, 'Restart') : null,
        canWrite() && inDraft ? h('button', { class: 'small danger', onclick: () => removeDialog(node) }, 'Remove') : null,
        canWrite() && node.kind === 'job' && isRunningResource ? h('button', {
          class: 'small primary',
          onclick: async (event) => {
            event.target.disabled = true;
            try {
              const started = await api('POST', `${base}/jobs/${encodeURIComponent(node.name)}/run`);
              view.logsPod = started.pod;
              await refresh();
              await loadRuns();
              drawMap();
            } catch (error) { view.draftProblem = error.message; drawBanner(); }
            event.target.disabled = false;
          },
        }, 'Run now') : null),
      hostnames.length ? [h('h3', null, 'Public hostnames'),
        h('table', null, h('tbody', null, hostnames.map((x) => h('tr', null,
          h('td', null, h('a', { href: `https://${x.hostname}`, target: '_blank', rel: 'noreferrer' }, x.hostname)),
          h('td', null, x.certificate === 'issued'
            ? badge(x.issuer === 'own' ? 'own certificate' : 'certificate issued', x.issuer === 'own' ? 'warn' : 'ok')
            : badge(x.certificate === 'failed' ? 'no certificate' : 'waiting for a certificate', x.certificate === 'failed' ? 'bad' : 'warn')),
          h('td', { class: 'num right muted' }, x.not_after ? `until ${new Date(x.not_after * 1000).toLocaleDateString()}` : ''))))),
        hostnames.some((x) => x.issuer === 'own') ? h('p', { class: 'muted' },
          'This installation has no public certificate authority configured, so it issued the certificate itself. Browsers will not trust it.') : null,
        hostnames.filter((x) => x.error).map((x) => h('div', { class: 'notice warn' }, `${x.hostname}: ${x.error}`))] : null,
      outgoing.length ? [h('h3', null, 'Connections'),
        h('table', null,
          h('thead', null, h('tr', null, h('th', null, 'To'), h('th', null, `Address inside ${node.name}`), h('th', null, 'Variable'))),
          h('tbody', null, outgoing.map((edge) => {
            const c = connection(edge);
            return h('tr', { class: 'link', onclick: () => { view.edge = edge; view.selected = null; drawMap(); drawSide(); } },
              h('td', null, h('b', null, edge.to)),
              h('td', null, h('code', null, c.address)),
              h('td', null, h('code', null, c.variables[0][0])));
          })))] : null,
      incoming.length ? h('p', { class: 'muted' },
        `Used by ${incoming.map((e) => e.from).join(', ')}${node.port ? `, which reach it on its port ${node.port}` : ''}.`) : null,
      volume ? h('div', { class: 'notice' },
        `Volume ${volume.state} · ${volume.snapshots ?? 0} snapshots · latest ${ago(volume.latest_snapshot_age_secs)}`) : null,
      node.kind === 'database' && node.read_replicas > 0 && isRunningResource ? (() => {
        const box = h('div', { class: 'stack tight' });
        const fmtBytes = (b) => {
          if (b === null || b === undefined) return '—';
          if (b < 1024) return `${b} B`;
          if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KiB`;
          return `${(b / (1024 * 1024)).toFixed(1)} MiB`;
        };
        const promote = (replica) => formDialog({
          title: `Promote replica #${replica.index} of ${node.name}`,
          intro: `Promotes replica pod ${replica.pod_id} on host ${replica.host} to become the new writable primary for ${node.name}. The old primary volume is safely detached (not deleted), and a fresh read replica is created automatically. Type the database's name to confirm.`,
          fields: [{ key: 'name', label: 'Database name', placeholder: node.name }],
          submit: 'Promote to primary',
          danger: true,
          onSubmit: async (values) => {
            if (values.name !== node.name) throw new Error(`Type ${node.name} to confirm.`);
            await api('POST', `${base}/databases/${encodeURIComponent(node.name)}/promote`, { replica_index: replica.index });
            await refresh();
            location.hash = `#/projects/${encodeURIComponent(view.name)}/deploys`;
          },
        });
        const loadRepl = async () => {
          replace(box,
            h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Replication & failover'), h('span', { class: 'muted' }, 'Checking…')));
          try {
            const r = await api('GET', `${base}/databases/${encodeURIComponent(node.name)}/replication`);
            const primary = r.primary;
            const replicas = r.replicas || [];
            replace(box,
              h('div', { class: 'row' },
                h('h3', { class: 'grow' }, 'Replication & failover'),
                h('button', { class: 'small', onclick: loadRepl }, 'Refresh')),
              primary ? h('div', { class: 'muted' },
                `Primary: ${primary.host || '—'} · role ${primary.role || '—'}${primary.connected_replicas !== null && primary.connected_replicas !== undefined ? ` · ${primary.connected_replicas} connected` : ''}`) : null,
              replicas.length ? h('table', null,
                h('thead', null, h('tr', null, h('th', null, 'Replica'), h('th', null, 'Host'), h('th', null, 'State'), h('th', { class: 'right' }, 'Lag'), h('th', null, ''))),
                h('tbody', null, replicas.map((rep) => h('tr', null,
                  h('td', { class: 'num' }, `#${rep.index}`),
                  h('td', null, rep.host || '—'),
                  h('td', null, badge(rep.state || 'unknown', rep.state === 'streaming' ? 'ok' : rep.state === 'promoted' ? 'warn' : 'bad')),
                  h('td', { class: 'num right' }, `${fmtBytes(rep.lag_bytes)}${rep.lag_secs !== null && rep.lag_secs !== undefined ? ` (${rep.lag_secs.toFixed(1)}s)` : ''}`),
                  h('td', { class: 'right' }, isOwner() ? h('button', { class: 'small danger', onclick: () => promote(rep) }, 'Promote') : null)))))
                : h('p', { class: 'muted' }, 'No active read replica pods yet.'));
          } catch (error) {
            replace(box,
              h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Replication & failover'), h('button', { class: 'small', onclick: loadRepl }, 'Retry')),
              failure(error));
          }
        };
        loadRepl();
        return box;
      })() : null,
      node.kind === 'database' && node.backup && pods.length ? backupPanel(node)
        : node.kind === 'database' && node.engine === 'sqlite' ? [
          h('h3', null, 'Off-host S3 backups'),
          h('p', { class: 'muted' }, 'Not built for SQLite yet. The volume\'s snapshots, listed under Volumes, still cover it on this host.'),
        ] : node.kind === 'database' && !node.backup && canWrite() && inDraft ? [
          h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Off-host S3 backups'),
            h('button', { class: 'small', onclick: () => setupBackupDialog(node) }, 'Set up S3 backups…')),
          h('p', { class: 'muted' }, 'Snapshots live on the same host. Add an S3 bucket backup for encrypted off-host dumps and point-in-time recovery.'),
        ] : null,
      node.kind === 'database' && node.engine === 'postgres' && pods.length ? importPanel(node) : null,
      node.kind === 'job' ? [
        h('h3', null, 'Runs'),
        runs.length ? h('table', null, h('tbody', null, runs.slice(0, 8).map((r) => h('tr', {
          class: r.log_kept ? 'link' : '', onclick: () => { if (r.log_kept) { view.logsPod = r.pod; view.side = 'logs'; drawSide(); } },
        },
          h('td', null, runState(r), view.logsPod === r.pod ? ' ◂' : ''),
          h('td', { class: 'muted' }, r.trigger === 'deploy' ? `deploy of revision ${r.revision}` : r.trigger === 'schedule' ? 'on schedule' : 'by hand'),
          h('td', { class: 'num right muted' }, r.finished_at ? `${ago(now - r.finished_at)} · ${duration(r.finished_at - (r.started_at || r.finished_at))}` : 'now')))))
          : h('p', { class: 'muted' }, view.runs === null ? 'Loading…' : 'It has not run yet.'),
        runs.length && runs[0].state === 'failed' && runs[0].message ? h('div', { class: 'notice bad' }, runs[0].message) : null,
      ] : [
        h('h3', null, 'Pods'),
        pods.length ? h('table', null, h('tbody', null, pods.map((p) => h('tr', {
          class: 'link', onclick: () => { view.logsPod = p.id; drawSide(); },
        },
          h('td', null, h('code', null, p.id), view.logsPod === p.id ? ' ◂' : ''),
          h('td', null, phase(p), ' ', use(p)),
          h('td', { class: 'num right muted' }, p.usage ? `${vcpu(p.usage.cpu)} vCPU · ${Math.round(p.usage.memory_mb)} MB` : ''),
          h('td', { class: 'num right muted' }, p.restarts ? count(p.restarts, 'restart') : p.host))))) : h('p', { class: 'muted' }, 'No pods.'),
        pods.filter((p) => p.last_exit_reason).map((p) => h('div', { class: 'notice warn' },
          h('code', null, p.id), ` ended last time because ${p.last_exit_reason}.`)),
      ],
      node.kind !== 'job' && view.logsPod ? usagePanel(pods.find((p) => p.id === view.logsPod)) : null,
    ];
  };

  const drawSide = () => {
    const node = view.selected ? graph().nodes.find((n) => n.name === view.selected) : null;
    const choice = node && node.kind !== 'ingress' && node.kind !== 'bucket' ? podChoice(node) : { pods: [], targets: [] };
    const targets = choice.targets;
    const canType = targets.length > 0 && isOwner() && node.kind !== 'job';
    if ((view.side === 'logs' && !targets.length) || (view.side === 'terminal' && !canType)) view.side = 'node';
    view.podKey = targets.join();
    const roomy = view.side === 'logs' || view.side === 'terminal';
    workspace.classList.toggle('wide', roomy && view.wide);
    const toggle = (key, label) => h('button', {
      class: `small ${view.side === key ? 'primary' : ''}`,
      onclick: () => {
        view.side = key;
        if (key === 'terminal' && view.logsPod === '__all__') view.logsPod = targets[0] || null;
        drawSide();
        // Asking for the terminal opens one, unless one is open in this pod already.
        if (key === 'terminal' && !(termLive() && term.pod === view.logsPod)) openTerminal(view.logsPod);
      },
    }, label);
    replace(sideHead, toggle('spec', 'Spec'), toggle('node', 'Details'),
      targets.length ? toggle('logs', 'Logs') : null, canType ? toggle('terminal', 'Terminal') : null,
      h('span', { class: 'grow' }),
      view.side !== 'spec' && view.selected ? h('b', null, view.selected) : null,
      // Logs and a terminal want more room than a side panel has: they can take the map's place.
      roomy ? h('button', {
        class: 'small', title: view.wide ? 'Show the map again' : 'Use the whole width',
        onclick: () => { view.wide = !view.wide; drawSide(); },
      }, view.wide ? 'Show map' : 'Expand') : null,
      view.side === 'node' && view.edge ? h('b', null, `${view.edge.from} → ${view.edge.to}`) : null,
      view.side === 'spec' && view.dirty ? badge('edited', 'warn') : null);
    if (view.side === 'spec') {
      sideBody.className = 'side-body editor';
      replace(sideBody, editor.wrap, editor.foot);
    } else if (view.side === 'logs') {
      sideBody.className = 'side-body fill';
      const activePodObj = choice.pods.find((p) => p.id === view.logsPod);
      const hasCrash = Boolean(activePodObj && activePodObj.restarts > 0);
      if (!hasCrash && view.logPrevious) view.logPrevious = false;
      const searchInput = h('input', {
        type: 'search', placeholder: 'Filter lines…', value: view.logFilter, 'aria-label': 'Filter log lines',
        oninput: (e) => { view.logFilter = e.target.value; renderLogs(); },
      });
      const streamSelect = h('select', {
        'aria-label': 'Log stream',
        onchange: (e) => { view.logStream = e.target.value; renderLogs(); },
      }, [
        ['all', 'All streams'],
        ['app', 'App only'],
        ['stderr', 'Errors (stderr)'],
      ].map(([val, lbl]) => h('option', { value: val, selected: view.logStream === val }, lbl)));
      const linesSelect = h('select', {
        'aria-label': 'Line limit',
        onchange: (e) => { view.logLines = Number(e.target.value); loadLogs(true); },
      }, [200, 1000, 5000].map((n) => h('option', { value: String(n), selected: view.logLines === n }, `${n} lines`)));
      const pauseBtn = h('button', {
        class: `small ${view.logPaused ? 'primary' : ''}`,
        onclick: () => {
          view.logPaused = !view.logPaused;
          pauseBtn.textContent = view.logPaused ? 'Resume' : 'Pause';
          pauseBtn.className = `small ${view.logPaused ? 'primary' : ''}`;
          if (!view.logPaused) loadLogs(true);
        },
      }, view.logPaused ? 'Resume' : 'Pause');
      replace(sideBody,
        h('div', { class: 'row wrap' },
          targets.length > 1 ? h('button', {
            class: `small ${view.logsPod === '__all__' ? 'primary' : ''}`,
            onclick: () => { view.logsPod = '__all__'; view.logPrevious = false; view.lastLogs = []; replace(logsBox); drawSide(); },
          }, `All (${targets.length})`) : null,
          targets.map((id) => h('button', {
            class: `small mono ${view.logsPod === id ? 'primary' : ''}`,
            onclick: () => { view.logsPod = id; view.lastLogs = []; replace(logsBox); drawSide(); },
          }, id)),
          hasCrash ? h('button', {
            class: `small ${view.logPrevious ? 'primary' : ''}`,
            title: 'Show output from the container run that exited before the latest restart',
            onclick: () => { view.logPrevious = !view.logPrevious; drawSide(); },
          }, 'Last crash') : null),
        h('div', { class: 'log-bar' },
          searchInput, streamSelect, linesSelect, pauseBtn,
          h('button', { class: 'small', onclick: downloadLogs }, 'Download')),
        logsBox);
      loadLogs(true);
    } else if (view.side === 'terminal') {
      sideBody.className = 'side-body fill';
      term.targets = targets;
      drawTerminalHead();
      replace(sideBody, term.head, term.box, term.foot);
      fitTerminal();
      if (term.xterm) { term.xterm.refresh(0, term.xterm.rows - 1); term.xterm.focus(); }
    } else {
      sideBody.className = 'side-body';
      replace(sideBody, nodePanel());
      loadMetrics();
    }
  };

  if (pendingMapAction && pendingMapAction.project === name) {
    const act = pendingMapAction;
    pendingMapAction = null;
    if (act.edits && act.edits.length) {
      view.side = 'spec';
      editDraft((text) => act.edits.reduce((t, e) => SpecEdit.setField(t, e.resource, e.field, e.value), text));
    }
    if (act.select && !act.edits) {
      view.selected = act.select;
      view.side = 'node';
    }
  }

  drawMap();
  drawSide();

  const onBeforeUnload = (event) => {
    if (!view.dirty) return;
    event.preventDefault();
    event.returnValue = '';
  };
  window.addEventListener('beforeunload', onBeforeUnload);

  const stopPoll = poll(async () => {
    try { await refresh(); } catch { return; }
    drawMap();
    if (view.side === 'node') {
      const node = graph().nodes.find((n) => n.name === view.selected);
      if (node && (node.kind === 'job' || node.kind === 'database')) loadRuns();
      // A command being typed must not be wiped by the redraw.
      else if (!document.querySelector('dialog[open]') && !sideBody.contains(document.activeElement)) replace(sideBody, nodePanel());
      loadMetrics();
    } else if (view.side === 'logs' || view.side === 'terminal') {
      // These two are redrawn only when the pods themselves changed: a redraw would steal the terminal's focus.
      const node = graph().nodes.find((n) => n.name === view.selected);
      const now = node ? podChoice(node).targets.join() : '';
      if (now !== view.podKey) drawSide();
      else if (view.side === 'logs') loadLogs();
    }
    // The editor is left alone while it holds unsaved edits.
    if (!view.dirty && view.data.spec !== null && editor.area.value !== view.data.spec && document.activeElement !== editor.area) {
      editor.setText(view.data.spec);
    }
  }, 3000);
  stopView = () => {
    stopPoll();
    window.removeEventListener('beforeunload', onBeforeUnload);
    disposeTerminal();
    workspaceObserver.disconnect();
  };
}

// ---------- cost ----------

// What the monthly figure is made of, resource by resource.
function costDialog(name, cost) {
  const dialog = h('dialog', { class: 'dialog', 'aria-label': `Cost of ${name}` });
  const close = () => { dialog.close(); dialog.remove(); };
  const p = cost.prices || {};
  const amount = (value) => (value ? money(value) : h('span', { class: 'muted' }, '—'));
  const reserved = (item) => {
    const each = `${item.each.cpu} vCPU · ${size(item.each.memory_mb)}`;
    const volume = item.reserved.volume_mb ? ` · ${size(item.reserved.volume_mb)} volume` : '';
    return item.count > 1 ? `${item.count} × ${each}${volume}` : `${each}${volume}`;
  };
  const sum = (key) => (cost.items || []).reduce((total, item) => total + item.cost[key], 0);

  replace(dialog,
    h('div', { class: 'row' },
      h('h2', { class: 'grow' }, `Cost of ${name}`),
      h('button', { class: 'quiet small', onclick: close }, 'Close')),
    h('div', { class: 'plan-cost' },
      h('span', { class: 'now num' }, money(cost.monthly)), h('span', { class: 'muted' }, 'per month'),
      cost.hourly ? h('span', { class: 'muted num' }, `· €${cost.hourly.toFixed(4)} per hour`) : null),
    (cost.items || []).length ? h('table', null,
      h('thead', null, h('tr', null,
        h('th', null, 'Resource'), h('th', null, 'Reserved'),
        h('th', { class: 'right' }, 'vCPU'), h('th', { class: 'right' }, 'Memory'),
        h('th', { class: 'right' }, 'Volume'), h('th', { class: 'right' }, 'Per month'))),
      h('tbody', null, cost.items.map((item) => h('tr', null,
        h('td', null, h('b', null, item.name), h('div', { class: 'muted' }, item.kind)),
        h('td', { class: 'num muted' }, reserved(item)),
        h('td', { class: 'num right' }, amount(item.cost.cpu)),
        h('td', { class: 'num right' }, amount(item.cost.memory)),
        h('td', { class: 'num right' }, amount(item.cost.volume)),
        h('td', { class: 'num right' }, h('b', null, money(item.monthly)))))),
      h('tfoot', null, h('tr', null,
        h('td', null, 'Total'), h('td', null),
        h('td', { class: 'num right' }, money(sum('cpu'))),
        h('td', { class: 'num right' }, money(sum('memory'))),
        h('td', { class: 'num right' }, amount(sum('volume'))),
        h('td', { class: 'num right' }, h('b', null, money(cost.monthly))))))
      : h('p', { class: 'muted' }, 'Nothing is reserved yet.'),
    (cost.jobs || []).length ? h('p', { class: 'muted' },
      `Jobs (${cost.jobs.join(', ')}) reserve nothing while they are not running.`) : null,
    (cost.functions || []).length ? h('p', { class: 'muted' },
      `Functions (${cost.functions.join(', ')}) scale to zero and reserve nothing (€0.00/mo idle).`) : null,
    cost.prices ? h('p', { class: 'muted' },
      `You pay for what the spec reserves, not for what is used: €${p.cpu} per vCPU, €${p.memory_gb} per GB of memory and €${p.volume_gb} per GB of volume, per month. Snapshots are included.`) : null,
    cost.proposed ? h('div', { class: 'notice warn' }, 'These prices are a proposal and not final. Nothing is charged yet.') : null);

  // A click on the dimmed area around the dialog closes it, like Escape does.
  dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

// ---------- volumes ----------

function volumeState(v) {
  return v.state === 'attached' ? badge('attached', 'ok') : badge('detached', 'warn');
}

function usage(v) {
  const bar = h('i');
  const share = v.used_mb !== null && v.size_mb > 0 ? Math.min(1, v.used_mb / v.size_mb) : 0;
  bar.style.width = `${Math.max(share > 0 ? 1 : 0, Math.round(share * 100))}%`;
  return h('div', { class: 'stack tight' },
    h('div', { class: 'row' },
      h('span', { class: 'grow num' }, v.used_mb === null ? 'Usage not measured yet' : `${size(v.used_mb)} of ${size(v.size_mb)} used`),
      v.limited === false ? badge('size not enforced on this host', 'warn') : null),
    h('div', { class: 'meter' }, bar));
}

function confirmDeleteVolume(v, after) {
  formDialog({
    title: `Delete detached volume ${v.database}?`,
    intro: `Permanently deletes ${v.id} on ${v.host} and all ${v.snapshots ?? 0} of its snapshots. This frees ${size(v.size_mb)} of reserved storage and cannot be undone. Type ${v.database} to confirm.`,
    fields: [{ key: 'confirm', label: `Type ${v.database} to confirm`, placeholder: v.database }],
    submit: 'Delete volume permanently',
    danger: true,
    onSubmit: async (values) => {
      if (values.confirm !== v.database) throw new Error(`Type ${v.database} to confirm.`);
      await api('DELETE', `/v1/volumes/${encodeURIComponent(v.id)}`);
      if (after) await after();
    },
  });
}

// One disk: how full it is, where it lives, and how recent its copies are.
// `restore`, when given, is called with a snapshot's time; it is given to owners inside a project.
function volumeCard(v, restore, onDeleted) {
  const ages = v.snapshot_ages_secs || [];
  const times = v.snapshot_times_ms || [];
  const last = v.restore;
  return h('div', { class: 'card pad stack' },
    h('div', { class: 'row' },
      h('h2', { class: 'grow' }, v.database),
      volumeState(v),
      v.state === 'detached' && isOwner()
        ? h('button', { class: 'small danger', onclick: () => confirmDeleteVolume(v, onDeleted) }, 'Delete volume…')
        : null),
    usage(v),
    h('dl', { class: 'kv' },
      h('dt', null, 'Volume'), h('dd', null, h('code', null, v.id)),
      h('dt', null, 'Host'), h('dd', null, `${v.host} · ${v.zone}`),
      h('dt', null, 'Created'), h('dd', null, when(v.created_at)),
      h('dt', null, 'Snapshots'), h('dd', null, v.snapshots
        ? `${v.snapshots} kept · latest ${ago(v.latest_snapshot_age_secs)} · oldest ${ago(v.oldest_snapshot_age_secs)}`
        : 'none yet')),
    last ? h('div', { class: `notice ${last.state === 'failed' ? 'bad' : last.state === 'done' ? 'ok' : 'warn'}` },
      last.state === 'waiting' ? `Being put back to its snapshot of ${when(last.snapshot_ms / 1000)}: the database is stopped for a moment.`
        : last.state === 'done' ? `Put back to its snapshot of ${when(last.snapshot_ms / 1000)}. What it held just before is kept as a snapshot too.`
        : `It could not be put back to its snapshot of ${when(last.snapshot_ms / 1000)}: ${last.error || 'the host gave no reason'}.`) : null,
    ages.length ? h('div', { class: 'stack tight' },
      h('h3', null, 'Latest snapshots'),
      restore && times.length === ages.length
        ? h('table', { class: 'snapshots' }, h('tbody', null, ages.map((a, i) => h('tr', null,
            h('td', { class: 'num' }, when(times[i] / 1000)), h('td', { class: 'muted' }, ago(a)),
            h('td', { class: 'right' }, h('button', { class: 'small', onclick: () => restore(v, times[i]) }, 'Put back to this'))))))
        : h('div', { class: 'row wrap chips' }, ages.map((a) => badge(ago(a))))) : null,
    v.state === 'detached' ? h('div', { class: 'notice warn' },
      'No resource in the spec uses this volume. Its data is kept until the volume is deleted.') : null,
    v.snapshots ? null : h('div', { class: 'notice warn' },
      'This volume has no snapshot yet: nothing could be restored if it were lost now.'));
}

async function volumesTab(view, body, refresh) {
  const page = h('div', { class: 'page' });
  replace(body, page);
  // Asked for by name: it replaces what the database holds now.
  const restore = (v, time) => formDialog({
    title: `Put ${v.database} back`,
    intro: `The database is stopped, its data replaced by the snapshot of ${when(time / 1000)}, and started again. Everything written since is gone from it; what it holds right now is kept as a snapshot, so this can be undone. Type the database's name to go on.`,
    fields: [{ key: 'name', label: 'Name of the database', placeholder: v.database }],
    submit: 'Put it back', danger: true,
    onSubmit: async (values) => {
      if (values.name !== v.database) throw new Error(`Type ${v.database} to confirm.`);
      await api('POST', `/v1/projects/${encodeURIComponent(view.name)}/volumes/${encodeURIComponent(v.database)}/restore`, { snapshot_ms: time });
      await refresh();
      draw();
    },
  });
  const onDeleted = async () => { await refresh(); draw(); };
  const draw = () => {
    // A dialog being filled in must not be redrawn from under the person.
    if (document.querySelector('dialog[open]')) return;
    const volumes = view.data.volumes || [];
    replace(page, h('div', { class: 'narrow stack' },
      h('p', { class: 'muted' }, 'A volume holds persistent data for a database or service. It belongs to the project, not to a pod: pods are replaced with every change, the volume stays.'),
      volumes.length ? volumes.map((v) => volumeCard(v, isOwner() && v.state === 'attached' ? restore : null, onDeleted))
        : h('div', { class: 'card empty' }, 'This project has no volumes. A database or stateful service in the spec gets one.')));
  };
  draw();
  stopView = poll(async () => {
    try { await refresh(); } catch { return; }
    draw();
  }, 3000);
}

// `body` and `path` are given for an organization's own volumes; without them
// this is the operators' list of every volume on every host.
async function volumesView(body, path) {
  const all = !body;
  if (all) {
    body = h('div', { class: 'narrow' });
    replace(root, shell('volumes', body));
  }
  const load = async () => {
    let data;
    try { data = await api('GET', path || '/v1/volumes'); } catch (error) { return replace(body, failure(error)); }
    replace(body,
      all ? h('div', { class: 'page-head' }, h('h1', null, 'All volumes')) : null,
      data.volumes.length ? h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Name'), h('th', null, 'Project'), h('th', null, 'Host'),
          h('th', { class: 'right' }, 'Used'), h('th', { class: 'right' }, 'Size'),
          h('th', null, 'State'), h('th', { class: 'right' }, 'Snapshots'), h('th', { class: 'right' }, 'Latest'), h('th', null, ''))),
        h('tbody', null, data.volumes.map((v) => h('tr', {
          class: v.project ? 'link' : '',
          onclick: () => { if (v.project) location.hash = `#/projects/${encodeURIComponent(v.project)}/volumes`; },
        },
          h('td', null, h('b', null, v.database), h('div', { class: 'muted mono' }, v.id)),
          h('td', null, v.project || h('span', { class: 'muted' }, 'project deleted')),
          h('td', null, v.host),
          h('td', { class: 'num right' }, size(v.used_mb)),
          h('td', { class: 'num right' }, size(v.size_mb)),
          h('td', null, volumeState(v)),
          h('td', { class: 'num right' }, v.snapshots ?? 0),
          h('td', { class: 'num right' }, ago(v.latest_snapshot_age_secs)),
          h('td', { class: 'right' }, v.state === 'detached' && isOwner() ? h('button', {
            class: 'small danger',
            onclick: (event) => { event.stopPropagation(); confirmDeleteVolume(v, load); },
          }, 'Delete') : null))))))
        : h('div', { class: 'card empty' }, all ? 'No volumes exist yet.' : 'No volumes yet. A database in a project\'s spec gets one.'));
  };
  await load();
  stopView = poll(load, 5000);
}

function deployState(d) {
  return badge(d.state === 'running' ? `running · ${d.phase}` : d.state,
    d.state === 'done' ? 'ok' : d.state === 'running' ? 'accent' : 'bad');
}

const DEPLOY_REASONS = {
  spec: 'new spec', secret: 'secret changed', retry: 'same spec again', move: 'moved to another host',
  restart: 'restarted', rollback: 'rolled back', scale: 'scaled', gitops: 'synced from Git', promote: 'replica promoted', clone: 'cloned via btrfs CoW',
};

async function deploysTab(view, base, body, refreshProject) {
  const page = h('div', { class: 'page' });
  replace(body, page);
  const list = h('div');
  const detail = h('div', { class: 'stack' });
  const specBox = h('div', { class: 'stack' });
  const topProblem = h('div');
  let chosen = null;
  let shownRevision = null;
  let specMode = 'diff';

  const confirmRollback = async (number, specText) => {
    const dialog = h('dialog', { class: 'dialog form wide', 'aria-label': `Roll back to revision ${number}` });
    const close = () => { dialog.close(); dialog.remove(); };
    const planOut = h('div', null, h('span', { class: 'muted' }, 'Checking rollback plan…'));
    const applyBtn = h('button', { class: 'primary', type: 'button', disabled: true }, `Roll back to revision ${number}`);
    replace(dialog, h('div', { class: 'stack' },
      h('h2', null, `Roll back ${view.name} to revision ${number}?`),
      h('p', { class: 'muted' }, 'Applies the exact spec of revision ' + number + ' with a zero-downtime rolling deploy.'),
      diffView(view.data.spec || '', specText),
      planOut,
      h('div', { class: 'row' }, applyBtn, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel'))));
    dialog.addEventListener('click', (event) => { if (event.target === dialog) close(); });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();

    try {
      const plan = await api('PUT', `${base}/spec?dry_run=true`, specText);
      replace(planOut,
        !plan.changed ? h('div', { class: 'notice' }, 'This revision has the exact spec already running.') : null,
        plan.cost ? h('div', { class: 'muted num' }, `Monthly reservation: ${money(plan.cost.monthly)}`) : null,
        plan.plan && plan.plan.notes && plan.plan.notes.length
          ? h('ul', { class: 'notice' }, plan.plan.notes.map((n) => h('li', null, n))) : null);
      applyBtn.disabled = !plan.changed;
    } catch (error) {
      replace(planOut, failure(error));
    }

    applyBtn.onclick = async () => {
      applyBtn.disabled = true;
      try {
        await api('POST', `${base}/rollback`, { revision: number });
        close();
        if (refreshProject) await refreshProject();
        shownRevision = null;
        await load();
      } catch (error) {
        replace(planOut, failure(error));
        applyBtn.disabled = false;
      }
    };
  };

  const showSpec = async (number, force) => {
    if (!force && shownRevision === number) return;
    shownRevision = number;
    try {
      const [revision, prev] = await Promise.all([
        api('GET', `${base}/revisions/${number}`),
        number > 1 ? api('GET', `${base}/revisions/${number - 1}`).catch(() => null) : Promise.resolve(null),
      ]);
      const isCurrent = view.data && view.data.revision === number;
      const hasPrev = Boolean(prev && prev.spec !== undefined);
      const showDiffView = hasPrev && specMode === 'diff';
      replace(specBox,
        h('div', { class: 'row wrap' },
          h('h2', { class: 'grow' }, `Spec of revision ${number}`),
          hasPrev ? h('div', { class: 'row' },
            h('button', { class: `small ${specMode === 'diff' ? 'primary' : ''}`, onclick: () => { specMode = 'diff'; showSpec(number, true); } }, `Changes vs rev ${number - 1}`),
            h('button', { class: `small ${specMode === 'full' ? 'primary' : ''}`, onclick: () => { specMode = 'full'; showSpec(number, true); } }, 'Full spec')) : null,
          canWrite() && !isCurrent ? h('button', {
            class: 'small primary',
            onclick: () => confirmRollback(number, revision.spec),
          }, `Roll back to rev ${number}`) : null,
          canWrite() ? h('button', {
            class: 'small',
            onclick: () => {
              sessionStorage.setItem(`fyrtal-draft:${view.name}`, revision.spec);
              location.hash = `#/projects/${encodeURIComponent(view.name)}/map`;
            },
          }, 'Open in the editor') : null),
        showDiffView ? diffView(prev.spec, revision.spec) : h('pre', { class: 'logs' }, revision.spec));
    } catch (error) {
      replace(specBox, failure(error));
    }
  };

  const draw = (deploys) => {
    if (!deploys.length) return replace(list, h('div', { class: 'card empty' }, 'Nothing has been applied yet.'));
    if (chosen === null || !deploys.some((d) => d.id === chosen)) chosen = deploys[0].id;
    const now = Date.now() / 1000;
    replace(list, h('div', { class: 'card' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Deploy'), h('th', null, 'Revision'), h('th', null, 'Why'),
        h('th', null, 'Started'), h('th', { class: 'right' }, 'Took'), h('th', null, 'By'), h('th', null, ''))),
      h('tbody', null, deploys.map((d) => h('tr', {
        class: `link ${d.id === chosen ? 'chosen' : ''}`, onclick: () => { chosen = d.id; draw(deploys); },
      },
        h('td', { class: 'num' }, h('b', null, d.id)),
        h('td', { class: 'num' }, d.revision),
        h('td', null, DEPLOY_REASONS[d.reason] || d.reason),
        h('td', null, when(d.started_at)),
        h('td', { class: 'num right' }, duration((d.finished_at || now) - d.started_at)),
        h('td', null, d.by || '—'),
        h('td', { class: 'right' }, deployState(d))))))));
    const d = deploys.find((x) => x.id === chosen);
    replace(detail,
      h('div', { class: 'row' }, h('h2', { class: 'grow' }, `Deploy ${d.id}`), deployState(d),
        d.state === 'running' && canWrite() ? h('button', {
          class: 'small',
          onclick: async () => { try { await api('POST', `${base}/deploys/cancel`); load(); } catch (error) { replace(detail, failure(error)); } },
        }, 'Cancel') : null),
      d.message ? h('div', { class: 'notice bad' }, `${d.message}. `,
        'Services that were replaced before that stay on the new version; everything else kept running as before.') : null,
      h('ol', { class: 'timeline' }, (d.events || []).map((e) => h('li', null,
        h('span', { class: 't num' }, `+${duration(e.at - d.started_at)}`), h('span', null, e.text)))),
      (d.events || []).length ? null : h('p', { class: 'muted' }, 'Nothing has happened yet.'));
    showSpec(d.revision, false);
  };

  const load = async () => {
    try {
      draw((await api('GET', `${base}/deploys`)).deploys);
    } catch (error) {
      replace(list, failure(error));
    }
  };
  const hasServices = Boolean(view.data && view.data.graph && (view.data.graph.nodes || []).some((n) => n.kind === 'service'));
  replace(page, h('div', { class: 'narrow stack' },
    h('div', { class: 'row wrap' },
      h('p', { class: 'muted grow' }, 'A deploy replaces what changed, in order: databases, then jobs that run before a deploy, then each service after the services it uses.'),
      canWrite() && hasServices ? h('button', {
        class: 'small',
        onclick: async (event) => {
          event.target.disabled = true;
          try {
            await api('POST', `${base}/restart`, {});
            replace(topProblem);
            if (refreshProject) await refreshProject();
            await load();
          } catch (error) { replace(topProblem, failure(error)); }
          event.target.disabled = false;
        },
      }, 'Redeploy services') : null),
    topProblem,
    list, h('div', { class: 'card pad' }, detail), specBox));
  await load();
  stopView = poll(load, 2000);
}

async function gitopsTab(view, base, body, refreshProject) {
  const page = h('div', { class: 'page' });
  replace(body, page);
  const problem = h('div');
  const secretReveal = h('div');
  const statusCard = h('div');
  const diffBox = h('div', { class: 'stack' });
  const formCard = h('div');

  const syncBadge = (st) => {
    if (st === 'synced') return badge('In Sync', 'ok');
    if (st === 'out_of_sync') return badge('Out of Sync', 'warn');
    if (st === 'error') return badge('Error', 'bad');
    return badge('Not checked', '');
  };

  const fullWebhookUrl = (url) => (url && url.startsWith('http') ? url : `${location.origin}${url || ''}`);

  const load = async () => {
    let data;
    try {
      data = await api('GET', `${base}/gitops`);
    } catch (error) {
      replace(statusCard, failure(error));
      return;
    }

    const runSync = async (apply, btn) => {
      btn.disabled = true;
      replace(problem);
      try {
        const res = await api('POST', `${base}/gitops/sync`, { apply });
        if (res.deployed && refreshProject) await refreshProject();
        await load();
      } catch (error) {
        replace(problem, failure(error));
      }
      btn.disabled = false;
    };

    if (data.configured) {
      const checkBtn = h('button', { class: 'small', type: 'button' }, 'Check for drift');
      const syncBtn = h('button', { class: 'small primary', type: 'button' }, 'Sync now');
      checkBtn.onclick = () => runSync(false, checkBtn);
      syncBtn.onclick = () => runSync(true, syncBtn);

      replace(statusCard, h('div', { class: 'card pad stack' },
        h('div', { class: 'row wrap' },
          h('h2', { class: 'grow' }, 'GitOps source'),
          syncBadge(data.sync_status),
          canWrite() ? checkBtn : null,
          canWrite() ? syncBtn : null),
        h('dl', { class: 'kv' },
          h('dt', null, 'Repository'), h('dd', null, h('code', null, data.repo_url)),
          h('dt', null, 'Branch & path'), h('dd', null, h('code', null, `${data.branch} · ${data.path}`)),
          h('dt', null, 'Mode'), h('dd', null, data.auto_sync ? `Auto-sync (poll every ${data.poll_interval_secs}s)` : `Manual sync (poll every ${data.poll_interval_secs}s)`),
          h('dt', null, 'Last commit'), h('dd', { class: 'mono' }, data.last_commit || '—'),
          h('dt', null, 'Last checked'), h('dd', null, data.last_checked_at ? when(data.last_checked_at) : 'never'),
          h('dt', null, 'Last synced'), h('dd', null, data.last_synced_at ? when(data.last_synced_at) : 'never'),
          h('dt', null, 'Webhook URL'), h('dd', null, h('code', null, fullWebhookUrl(data.webhook_url)))),
        data.last_error ? h('div', { class: 'notice bad' }, data.last_error) : null));

      if (data.last_spec && !data.in_sync) {
        replace(diffBox,
          h('h3', null, 'Pending diff (Live vs Git)'),
          diffView(data.live_spec || '', data.last_spec));
      } else if (data.last_spec && data.in_sync) {
        replace(diffBox, h('div', { class: 'notice ok' }, 'Live spec matches Git. No pending changes.'));
      } else {
        replace(diffBox);
      }
    } else {
      replace(statusCard, h('div', { class: 'card empty' },
        'Connect a GitHub, GitLab, Gitea, or raw HTTPS spec URL to track drift and sync deployments automatically.'));
      replace(diffBox);
    }

    if (canWrite()) {
      const repo = field('gitops-repo', 'Repository URL', {
        placeholder: 'https://github.com/acme/shop', value: data.repo_url || '',
      }, 'Supports GitHub, GitLab, Gitea/Forgejo, or a direct raw YAML HTTPS URL.');
      const branch = field('gitops-branch', 'Branch', { value: data.branch || 'main', placeholder: 'main' });
      const path = field('gitops-path', 'Spec file path', { value: data.path || 'fyrtal.yaml', placeholder: 'fyrtal.yaml' });
      const token = field('gitops-token', data.has_token ? 'Access token (leave blank to keep existing)' : 'Access token (optional, for private repos)', {
        type: 'password', placeholder: data.has_token ? '••••••••' : 'ghp_... or glpat-...',
      });
      const interval = field('gitops-interval', 'Poll interval (seconds)', {
        type: 'number', min: '15', max: '86400', value: String(data.poll_interval_secs || 60),
      });
      const autoCheck = h('input', { type: 'checkbox', checked: Boolean(data.auto_sync) });
      const saveBtn = h('button', { class: 'primary', type: 'submit' }, data.configured ? 'Save GitOps settings' : 'Connect repository');

      const form = h('form', {
        class: 'card pad stack',
        onsubmit: async (event) => {
          event.preventDefault();
          saveBtn.disabled = true;
          replace(problem);
          try {
            const payload = {
              repo_url: repo.input.value.trim(),
              branch: branch.input.value.trim() || 'main',
              path: path.input.value.trim() || 'fyrtal.yaml',
              auto_sync: autoCheck.checked,
              poll_interval_secs: Number(interval.input.value) || 60,
            };
            if (token.input.value.trim()) payload.token = token.input.value.trim();
            const saved = await api('PUT', `${base}/gitops`, payload);
            if (saved.webhook_secret) {
              replace(secretReveal, h('div', { class: 'notice warn stack tight' },
                h('b', null, 'Webhook secret (shown once)'),
                h('p', null, 'Configure a push webhook pointing to ', h('code', null, fullWebhookUrl(saved.webhook_url)),
                  ' with secret:'),
                h('pre', { class: 'logs' }, saved.webhook_secret)));
            }
            await load();
          } catch (error) {
            replace(problem, failure(error));
          }
          saveBtn.disabled = false;
        },
      },
      h('h3', null, data.configured ? 'Update GitOps source' : 'Connect a Git repository'),
      repo.row,
      h('div', { class: 'row wrap' }, h('div', { class: 'grow' }, branch.row), h('div', { class: 'grow' }, path.row)),
      token.row,
      interval.row,
      h('label', { class: 'row' }, autoCheck, h('span', null, 'Auto-sync: deploy automatically whenever Git drifts from live')),
      h('div', { class: 'row wrap' },
        saveBtn,
        data.configured ? h('button', {
          type: 'button', class: 'small',
          onclick: async () => {
            try {
              const saved = await api('PUT', `${base}/gitops`, {
                repo_url: data.repo_url, branch: data.branch, path: data.path,
                auto_sync: data.auto_sync, poll_interval_secs: data.poll_interval_secs, rotate_webhook_secret: true,
              });
              if (saved.webhook_secret) {
                replace(secretReveal, h('div', { class: 'notice warn stack tight' },
                  h('b', null, 'New webhook secret (shown once)'),
                  h('pre', { class: 'logs' }, saved.webhook_secret)));
              }
            } catch (error) { replace(problem, failure(error)); }
          },
        }, 'Rotate webhook secret') : null,
        data.configured ? h('button', {
          type: 'button', class: 'small danger',
          onclick: async () => {
            try {
              await api('DELETE', `${base}/gitops`);
              replace(secretReveal);
              await load();
            } catch (error) { replace(problem, failure(error)); }
          },
        }, 'Disconnect') : null));
      replace(formCard, form);
    } else {
      replace(formCard);
    }
  };

  replace(page, h('div', { class: 'narrow stack' },
    h('p', { class: 'muted' }, 'Declarative GitOps: Fyrtal polls your Git repository or reacts to push webhooks, highlights spec drift, and deploys updates automatically or on demand.'),
    problem, secretReveal, statusCard, diffBox, formCard));
  await load();
}

async function settingsTab(view, base, body, refreshProject) {
  const page = h('div', { class: 'page' });
  replace(body, page);
  const problem = h('div');
  let target = 'github';
  let registry = 'ghcr.io';
  const snippetBox = h('div', { class: 'stack' });
  const origin = location.origin;
  const firstSvc = ((view.data.graph && view.data.graph.nodes) || []).find((n) => n.kind === 'service');
  const sampleImage = firstSvc && firstSvc.image ? firstSvc.image.replace(/:[^:/]+$/, '') : `${registry}/${session.me.organization}/${view.name}`;

  const buildSnippet = () => {
    if (target === 'github') {
      return `# .github/workflows/deploy.yml
name: Deploy to Fyrtal
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@v3
        with:
          registry: ${registry}
          username: \${{ github.actor }}
          password: \${{ secrets.GITHUB_TOKEN }}
      - name: Build and push image
        run: |
          IMAGE="${sampleImage}:\${{ github.sha }}"
          docker build -t "$IMAGE" .
          docker push "$IMAGE"
          sed -i "s|image: .*|image: $IMAGE|" fyrtal.yaml
      - name: Apply spec to Fyrtal
        env:
          FYRTAL_URL: ${origin}
          FYRTAL_TOKEN: \${{ secrets.FYRTAL_TOKEN }}
        run: |
          curl -fsSL "$FYRTAL_URL/cli/fyrtal-linux-amd64" -o fyrtal && chmod +x fyrtal
          ./fyrtal apply fyrtal.yaml`;
    }
    if (target === 'gitlab') {
      return `# .gitlab-ci.yml
deploy:
  stage: deploy
  image: docker:27
  services: [docker:27-dind]
  only: [main]
  script:
    - docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"
    - IMAGE="$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"
    - docker build -t "$IMAGE" . && docker push "$IMAGE"
    - sed -i "s|image: .*|image: $IMAGE|" fyrtal.yaml
    - wget -qO fyrtal "${origin}/cli/fyrtal-linux-amd64" && chmod +x fyrtal
    - FYRTAL_URL="${origin}" ./fyrtal apply fyrtal.yaml`;
    }
    return `# Install the matching CLI from this installation (macOS arm64 / Linux amd64)
curl -fsSL "${origin}/cli/fyrtal-darwin-arm64" -o /usr/local/bin/fyrtal && chmod +x /usr/local/bin/fyrtal

export FYRTAL_URL="${origin}"
export FYRTAL_TOKEN="<paste-project-token>"

# Plan and apply your spec
fyrtal plan fyrtal.yaml
fyrtal apply fyrtal.yaml

# Forward a private database or service port to localhost
fyrtal proxy ${view.name} ${firstSvc ? firstSvc.name : 'main'} --local 8080`;
  };

  const mintDeployToken = async (event) => {
    event.target.disabled = true;
    try {
      const tokenName = `${target}-${view.name}`;
      const made = await api('POST', '/v1/tokens', { name: tokenName, role: 'developer', project: view.name });
      showOnce('Project deploy token',
        `Limited strictly to project "${view.name}" (developer role). Store it as FYRTAL_TOKEN in your CI secrets; it is shown only now.`,
        made.token);
    } catch (error) {
      replace(problem, failure(error));
    }
    event.target.disabled = false;
  };

  const drawSnippet = () => {
    replace(snippetBox,
      h('div', { class: 'row wrap' },
        [['github', 'GitHub Actions'], ['gitlab', 'GitLab CI'], ['cli', 'Local CLI']].map(([key, label]) => h('button', {
          type: 'button', class: `pill ${target === key ? 'active' : ''}`,
          onclick: () => { target = key; drawSnippet(); },
        }, label)),
        target === 'github' ? h('select', {
          class: 'select-auto', 'aria-label': 'Container registry',
          onchange: (e) => { registry = e.target.value; drawSnippet(); },
        }, ['ghcr.io', 'docker.io', 'quay.io'].map((r) => h('option', { value: r, selected: registry === r }, r))) : null,
        h('span', { class: 'grow' }),
        canWrite() && (!session.me.project || session.me.project === view.name)
          ? h('button', { type: 'button', class: 'small primary', onclick: mintDeployToken }, 'Create deploy token')
          : null),
      copySnippet(buildSnippet()));
  };
  drawSnippet();

  const hasServices = Boolean(view.data && view.data.graph && (view.data.graph.nodes || []).some((n) => n.kind === 'service'));
  const volumes = view.data.volumes || [];
  const deleteProjectDialog = () => formDialog({
    title: `Delete project ${view.name}?`,
    intro: `Stops all pods, cancels scheduled jobs, removes public hostnames and deletes secrets and deploy history of ${view.name}.`
      + (volumes.length
        ? ` Its ${count(volumes.length, 'volume')} (${volumes.map((v) => v.database).join(', ')}) will be kept as detached under Organization → Volumes until explicitly deleted.`
        : '')
      + ` Type ${view.name} to confirm.`,
    fields: [{ key: 'confirm', label: `Type ${view.name} to confirm`, placeholder: view.name }],
    submit: 'Delete project',
    danger: true,
    onSubmit: async (values) => {
      if (values.confirm !== view.name) throw new Error(`Type ${view.name} to confirm.`);
      await api('DELETE', base);
      location.hash = '#/projects';
    },
  });

  replace(page, h('div', { class: 'narrow stack' },
    problem,
    h('div', { class: 'card pad stack' },
      h('h2', null, 'Deploy from CI/CD or CLI'),
      h('p', { class: 'muted' }, 'Fyrtal runs container images built by your pipeline. Mint a project-scoped token and drop this workflow into your repository.'),
      snippetBox),
    canWrite() && hasServices ? h('div', { class: 'card pad row wrap' },
      h('div', { class: 'grow stack tight' },
        h('h2', null, 'Rolling restart'),
        h('p', { class: 'muted' }, 'Re-pulls service images and replaces every service pod without restarting databases.')),
      h('button', {
        onclick: async (event) => {
          event.target.disabled = true;
          try {
            await api('POST', `${base}/restart`, {});
            if (refreshProject) await refreshProject();
            location.hash = `#/projects/${encodeURIComponent(view.name)}/deploys`;
          } catch (error) { replace(problem, failure(error)); event.target.disabled = false; }
        },
      }, 'Restart all services')) : null,
    isOwner() ? h('div', { class: 'card pad danger-zone row wrap' },
      h('div', { class: 'grow stack tight' },
        h('h2', null, 'Delete project'),
        h('p', { class: 'muted' }, volumes.length
          ? `Stops everything in ${view.name}. Existing database volumes stay detached so their data is not lost by accident.`
          : `Stops every pod of ${view.name} and removes its configuration, secrets and hostnames.`)),
      h('button', { class: 'danger', onclick: deleteProjectDialog }, 'Delete project…')) : null));
}

async function secretsTab(view, base, body, refresh) {
  const page = h('div', { class: 'page' });
  replace(body, page);
  const list = h('div');
  const result = h('div');
  const nameInput = h('input', { id: 'secret-name', placeholder: 'API_KEY', autocomplete: 'off' });
  const valueInput = h('input', { id: 'secret-value', type: 'password', autocomplete: 'off' });
  // A key or a certificate has several lines; those are pasted into a box that keeps them.
  const valueLines = h('textarea', { id: 'secret-lines', class: 'code', rows: 6, spellcheck: 'false', hidden: true, placeholder: '-----BEGIN PRIVATE KEY-----' });
  let several = false;
  const severalToggle = h('a', { href: '#', onclick: (event) => {
    event.preventDefault();
    several = !several;
    valueInput.hidden = several;
    valueLines.hidden = !several;
    severalToggle.textContent = several ? 'One line' : 'Several lines, such as a key';
    (several ? valueLines : valueInput).focus();
  } }, 'Several lines, such as a key');

  const load = async () => {
    let data;
    try { data = await api('GET', `${base}/secrets`); } catch (error) { return replace(list, failure(error)); }
    const inSpec = new Set(((view.data.graph || {}).secrets) || []);
    replace(list, data.secrets.length ? h('div', { class: 'card' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Name'), h('th', { class: 'right' }, 'Version'), h('th', null, 'Changed'), h('th', null, ''), h('th', null, ''))),
      h('tbody', null, data.secrets.map((secret) => h('tr', null,
        h('td', null, h('code', null, secret.name)),
        h('td', { class: 'num right' }, secret.version),
        h('td', null, when(secret.updated_at)),
        h('td', null, inSpec.has(secret.name) ? badge('used by the spec', 'accent') : badge('not in the spec')),
        h('td', { class: 'right' }, isOwner() && !inSpec.has(secret.name) ? h('button', {
          class: 'small danger',
          onclick: async () => {
            try { await api('DELETE', `${base}/secrets/${encodeURIComponent(secret.name)}`); replace(result); load(); }
            catch (error) { replace(result, failure(error)); }
          },
        }, 'Delete') : null))))))
      : h('div', { class: 'card empty' }, 'This project has no secrets.'));
  };

  const save = async (event) => {
    event.preventDefault();
    try {
      const saved = await api('PUT', `${base}/secrets/${encodeURIComponent(nameInput.value.trim())}`, several ? valueLines.value : valueInput.value);
      valueInput.value = '';
      valueLines.value = '';
      replace(result, h('div', { class: 'notice ok' },
        `${saved.secret} is at version ${saved.version}.`,
        saved.deferred ? ' The pods that use it are replaced as soon as the deploy that is going on has ended.'
          : saved.pods_replaced ? ` ${saved.pods_replaced} pods are being replaced to receive it.` : ' No running pod uses it.'));
      await refresh();
      load();
    } catch (error) {
      replace(result, failure(error));
    }
  };

  // Many at once, from a file of another platform.
  const importMany = () => {
    const dialog = h('dialog', { class: 'dialog form', 'aria-label': 'Import secrets' });
    const close = () => { dialog.close(); dialog.remove(); };
    const text = h('textarea', { class: 'code', rows: 10, spellcheck: 'false', placeholder: 'DATABASE_PASSWORD=...\nSTRIPE_KEY=...' });
    const problem = h('div');
    const button = h('button', { class: 'primary', type: 'submit' }, 'Store them');
    replace(dialog, h('form', { class: 'stack', onsubmit: async (event) => {
      event.preventDefault();
      button.disabled = true;
      try {
        const saved = await api('POST', `${base}/secrets`, text.value);
        close();
        replace(result, h('div', { class: 'notice ok' },
          `${count(saved.secrets.length, 'secret')} stored.`,
          saved.deferred ? ' The pods that use them are replaced as soon as the deploy that is going on has ended.'
            : saved.pods_replaced ? ` ${saved.pods_replaced} pods are being replaced to receive them.` : ' No running pod uses them.'));
        await refresh();
        load();
      } catch (error) { replace(problem, failure(error)); button.disabled = false; }
    } },
      h('h2', null, 'Import secrets'),
      h('p', { class: 'muted' }, 'Paste a .env file, the output of "heroku config", or a JSON object. All of them are stored or none, and the pods are replaced once.'),
      text, problem,
      h('div', { class: 'row' }, button, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel'))));
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    text.focus();
  };

  const registries = h('div');
  const loadRegistries = async () => {
    let data;
    try { data = await api('GET', `${base}/registries`); } catch (error) { return replace(registries, failure(error)); }
    replace(registries, data.registries.length ? h('div', { class: 'card' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Registry'), h('th', null, 'User'), h('th', null, 'Changed'), h('th', null, ''))),
      h('tbody', null, data.registries.map((r) => h('tr', null,
        h('td', null, h('code', null, r.server)),
        h('td', null, r.username),
        h('td', null, when(r.updated_at)),
        h('td', { class: 'right' }, isOwner() ? h('button', {
          class: 'small danger',
          onclick: async () => {
            try { await api('DELETE', `${base}/registries/${encodeURIComponent(r.server)}`); loadRegistries(); }
            catch (error) { replace(registries, failure(error)); }
          },
        }, 'Delete') : null))))))
      : h('div', { class: 'card empty' }, 'No registry credentials. Public images need none.'));
  };
  const addRegistry = () => formDialog({
    title: 'Credentials for a registry',
    intro: 'Used only to download this project\'s images from that registry. For ghcr.io, the user is your GitHub name and the password a token that may read packages.',
    fields: [
      { key: 'server', label: 'Registry', value: 'ghcr.io' },
      { key: 'username', label: 'User' },
      { key: 'password', label: 'Password or token', type: 'password' },
    ],
    onSubmit: async (v) => {
      await api('PUT', `${base}/registries/${encodeURIComponent(v.server)}`, { username: v.username, password: v.password });
      loadRegistries();
    },
  });

  replace(page, h('div', { class: 'narrow stack' },
    h('p', { class: 'muted' }, 'A value can be written and replaced, never read back. Writing a secret the spec uses replaces the project\'s pods, without interruption.'),
    list,
    canWrite() ? h('form', { class: 'card pad stack', onsubmit: save },
      h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Set a secret'),
        h('button', { type: 'button', class: 'small', onclick: importMany }, 'Import many')),
      h('div', { class: 'row wrap top' },
        h('div', { class: 'grow' }, h('label', { for: 'secret-name' }, 'Name'), nameInput),
        h('div', { class: 'grow' }, h('label', { for: 'secret-value' }, 'Value'), valueInput, valueLines,
          h('p', { class: 'muted' }, severalToggle))),
      h('div', null, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      result) : null,
    h('div', { class: 'row section-head' }, h('h2', { class: 'grow' }, 'Image registries'),
      canWrite() ? h('button', { onclick: addRegistry }, 'Add credentials') : null),
    h('p', { class: 'muted' }, 'Images are only ever pulled. A private image needs a login for its registry; the password is kept like a secret and can never be read back.'),
    registries));
  load();
  loadRegistries();
}

// ---------- operators ----------

async function zonesView() {
  const body = h('div');
  replace(root, shell('zones', body));
  const meter = (label, part) => {
    const share = part.sellable > 0 ? Math.min(1, part.reserved / part.sellable) : 0;
    const bar = h('i');
    bar.style.width = `${Math.round(share * 100)}%`;
    return h('div', { class: 'stack tight' },
      h('div', { class: 'row' }, h('span', { class: 'grow' }, label),
        h('span', { class: 'num muted' }, `${Math.round(part.reserved)} of ${Math.round(part.sellable)} reserved`)),
      h('div', { class: 'meter' }, bar));
  };
  const load = async () => {
    let data;
    try { data = await api('GET', '/v1/zones'); } catch (error) { return replace(body, failure(error)); }
    replace(body,
      h('div', { class: 'page-head' }, h('h1', null, 'Zones')),
      data.zones.length ? h('div', { class: 'zones' }, data.zones.map((zone) => h('div', { class: 'card pad stack' },
        h('div', { class: 'row' }, h('h2', { class: 'grow' }, `${zone.zone} · ${zone.arch}`),
          badge(zone.state, zone.state === 'open' ? 'ok' : zone.state === 'limited' ? 'warn' : 'bad')),
        meter('vCPU', zone.capacity.cpu),
        meter('Memory, MB', zone.capacity.memory_mb),
        meter('Volumes, MB', zone.capacity.volume_mb),
        h('p', { class: 'muted' }, zone.largest_project_that_fits
          ? `Largest project that still fits: ${zone.largest_project_that_fits.cpu.toFixed(1)} vCPU and ${zone.largest_project_that_fits.memory_mb} MB.`
          : 'No host accepts new projects.'),
        h('table', null, h('tbody', null, zone.hosts.map((host) => h('tr', null,
          h('td', null, h('b', null, host.name)),
          h('td', null, badge(host.seen ? host.state : 'not reporting', host.seen && host.state === 'active' ? 'ok' : 'bad')),
          h('td', { class: 'num right muted' }, `${host.free.cpu.toFixed(1)} vCPU · ${host.free.memory_mb} MB free`))))))))
        : h('div', { class: 'card empty' }, 'No host has registered yet.'));
  };
  await load();
  stopView = poll(load, 5000);
}

async function hostsView() {
  const body = h('div');
  const result = h('div');
  replace(root, shell('hosts', body));
  const meter = (label, part, unit) => {
    const share = part.sellable > 0 ? Math.min(1, part.reserved / part.sellable) : 0;
    const bar = h('i');
    bar.style.width = `${Math.round(share * 100)}%`;
    const show = (n) => (unit === 'mb' ? size(n) : `${Number(n).toFixed(1)}`);
    return h('div', { class: 'stack tight' },
      h('div', { class: 'row' }, h('span', { class: 'grow' }, label),
        h('span', { class: 'num muted' }, `${show(part.reserved)} of ${show(part.sellable)} reserved`)),
      h('div', { class: 'meter' }, bar));
  };
  const act = async (host, action) => {
    try {
      const done = await api('POST', `/v1/hosts/${encodeURIComponent(host)}/${action}`);
      const moved = (done.moved || []).map((m) => `${m.project} is moving to ${m.to}`);
      const stayed = (done.stayed || []).map((x) => `${x.project} stays: ${x.why}`);
      replace(result, h('div', { class: stayed.length ? 'notice warn' : 'notice ok' },
        `${host} is now ${done.state}.`,
        moved.length || stayed.length ? h('ul', null, [...moved, ...stayed].map((line) => h('li', null, line))) : null));
    } catch (error) {
      replace(result, failure(error));
    }
    load();
  };
  const confirmDrain = (host) => {
    const movable = host.projects.filter((p) => !p.has_volumes).map((p) => p.name);
    const stuck = host.projects.filter((p) => p.has_volumes).map((p) => p.name);
    formDialog({
      title: `Drain ${host.name}?`,
      intro: [
        'The host takes no new projects. ',
        movable.length ? `These projects are moved to another host without interruption: ${movable.join(', ')}. ` : 'It has no projects that can be moved. ',
        stuck.length ? `These stay, because their data is on this host and moving data between hosts is not built yet: ${stuck.join(', ')}.` : '',
      ].join(''),
      fields: [], submit: 'Drain',
      onSubmit: () => act(host.name, 'drain'),
    });
  };
  // Bytes a second, in the unit that keeps the number short.
  const rate = (bytes) => {
    const n = Number(bytes) || 0;
    if (n >= 1e9) return `${(n / 1e9).toFixed(1)} GB/s`;
    if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB/s`;
    if (n >= 1e3) return `${(n / 1e3).toFixed(1)} kB/s`;
    return `${Math.round(n)} B/s`;
  };
  const figure = (label, value, note) => h('div', { class: 'stack tight' },
    h('span', { class: 'muted' }, label), h('b', { class: 'num figure' }, value), note ? h('span', { class: 'muted small-note' }, note) : null);
  // Every edge taken together: how full, how busy, and what was turned away.
  const edgeBlock = (edge) => {
    if (!edge || !edge.edges) {
      return h('div', { class: 'card pad stack' },
        h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Edge'), badge('not reporting', 'warn')),
        h('p', { class: 'muted' }, 'No edge has reported its load. An edge reports every few seconds once it and its host\'s agent are of a version that does.'));
    }
    const share = edge.max_connections > 0 ? Math.min(1, edge.tls_open / edge.max_connections) : 0;
    const bar = h('i');
    bar.style.width = `${Math.max(share > 0 ? 1 : 0, Math.round(share * 100))}%`;
    const away = edge.turned_away || {};
    const reasons = [
      ['at_limit', 'times every slot was taken', 'bad'], ['per_address', 'over the limit for one address', 'warn'],
      ['no_pod_answered', 'no pod answered', 'bad'], ['unknown_host', 'for a name nothing serves', ''],
      ['quic_rate_limited', 'QUIC first packets over the rate', 'warn'],
    ].filter(([key]) => away[key] > 0);
    const history = edge.history || [];
    return h('div', { class: 'card pad stack edge-block' },
      h('div', { class: 'row' },
        h('h2', { class: 'grow' }, 'Edge'),
        badge(count(edge.edges, 'edge'), 'ok'),
        share >= 0.8 ? badge('nearly full', 'bad') : null),
      h('div', { class: 'facts-row' },
        figure('Open connections', String(edge.open), `${edge.tls_open} of ${edge.max_connections} TLS slots`),
        figure('New connections', `${edge.per_second.connections}/s`, `${edge.accepted} since the edges started`),
        figure('To pods', rate(edge.per_second.bytes_in)),
        figure('To clients', rate(edge.per_second.bytes_out)),
        figure('HTTP/3 datagrams', `${edge.per_second.datagrams}/s`)),
      h('div', { class: 'stack tight' },
        h('div', { class: 'row' }, h('span', { class: 'grow' }, 'How full'),
          h('span', { class: 'num muted' }, `${share > 0 && share < 0.001 ? 'under 0.1' : (share * 100).toFixed(share < 0.1 ? 1 : 0)}% of the connections the edges may hold`)),
        h('div', { class: 'meter' }, bar)),
      history.length > 1 ? h('div', { class: 'edge-sparks' },
        h('div', { class: 'stack tight' }, h('span', { class: 'muted' }, 'Open connections, last ten minutes'), sparkline(history.map((p) => p[1]))),
        h('div', { class: 'stack tight' }, h('span', { class: 'muted' }, 'New connections a second'), sparkline(history.map((p) => p[2])))) : null,
      h('div', { class: 'row wrap chips' },
        h('span', { class: 'muted' }, 'Turned away since the edges started:'),
        reasons.length ? reasons.map(([key, label, kind]) => badge(`${away[key]} ${label}`, kind)) : badge('nothing', 'ok')));
  };
  // One host's edge, in that host's card.
  const edgeLine = (edge) => {
    if (!edge) return null;
    const open = (edge.tls?.open || 0) + (edge.http?.open || 0);
    return [h('dt', null, 'Edge'), h('dd', { class: 'num' },
      `${open} open of ${edge.max_connections} · ${edge.per_second?.connections ?? 0}/s · ${rate(edge.per_second?.bytes_out)} out`,
      (edge.tls?.limit_waits || 0) + (edge.http?.limit_waits || 0) > 0 ? [' ', badge('was full', 'bad')] : null,
      edge.tls?.backend_failed ? [' ', badge(`${edge.tls.backend_failed} unanswered`, 'warn')] : null)];
  };
  // Down is what was observed; the state beside it is what a person decided.
  const stateBadge = (host) => {
    if (host.down_secs != null) return [badge(`down for ${ago(host.down_secs).replace(/ ago$/, '')}`, 'bad'), host.state === 'active' ? null : [' ', badge(host.state, 'warn')]];
    if (!host.seen) return badge('not reporting', 'warn');
    return badge(host.state, host.state === 'active' ? 'ok' : 'warn');
  };
  const diskLine = (disks) => {
    if (!disks || !disks.length) return null;
    return [h('dt', null, 'Disks'), h('dd', { class: 'num' }, disks.map((disk, i) => {
      const pct = disk.size_mb ? Math.round((disk.used_mb / disk.size_mb) * 100) : 0;
      const text = `${disk.what} ${pct}% of ${size(disk.size_mb)}`;
      return [i ? ' · ' : null, pct >= 95 ? badge(text, 'bad') : pct >= 85 ? badge(text, 'warn') : text];
    }))];
  };
  const downNote = (host) => (host.down_secs == null ? null : h('p', { class: 'notice bad' },
    host.seen_secs_ago == null
      ? 'Never heard from since registration. Its pods are out of every address list; nothing is moved or restored by itself.'
      : `Not heard from for ${ago(host.seen_secs_ago).replace(/ ago$/, '')}. Its pods are out of every address list; nothing is moved or restored by itself.`));
  const load = async () => {
    let data;
    try { data = await api('GET', '/v1/hosts'); } catch (error) { return replace(body, failure(error)); }
    replace(body,
      h('div', { class: 'page-head' }, h('h1', { class: 'grow' }, 'Hosts')),
      h('p', { class: 'muted lead' }, 'A cordoned host keeps what it runs and takes nothing new. Draining also moves its projects to other hosts of the same zone and architecture.'),
      result,
      data.hosts.length ? edgeBlock(data.edge) : null,
      data.hosts.length ? h('div', { class: 'zones' }, data.hosts.map((host) => h('div', { class: 'card pad stack' },
        h('div', { class: 'row' },
          h('h2', { class: 'grow' }, host.name),
          host.role === 'edge' ? badge('edge', 'accent') : null,
          stateBadge(host)),
        downNote(host),
        h('dl', { class: 'kv' },
          h('dt', null, 'Zone'), h('dd', null, `${host.zone} · ${host.arch}${host.role && host.role !== 'compute' ? ` · ${host.role}` : ''}`),
          host.labels && Object.keys(host.labels).length
            ? [h('dt', null, 'Labels'), h('dd', null, Object.entries(host.labels).map(([k, v]) => `${k}=${v}`).join(', '))]
            : null,
          h('dt', null, 'Hardware'), h('dd', { class: 'num' }, `${host.hardware.cpu_threads} threads · ${size(host.hardware.memory_mb)} memory${host.hardware.volume_mb ? ` · ${size(host.hardware.volume_mb)} volume pool` : ''}`),
          h('dt', null, 'Agent'), h('dd', null, `${host.agent_version || '—'} · reported ${ago(host.seen_secs_ago)}`,
            host.seen && !host.in_sync ? [' ', badge('applying changes', 'warn')] : null),
          host.pod_prefix ? [h('dt', null, 'Pod addresses'), h('dd', null, h('code', null, host.pod_prefix))] : null,
          edgeLine(host.edge),
          diskLine(host.disks),
          h('dt', null, 'Runs'), h('dd', { class: 'num' }, host.role === 'edge' ? 'dedicated edge' : `${count(host.pods, 'pod')} · ${count(host.volumes, 'volume')}`)),
        host.role === 'edge' ? null : meter('vCPU', host.cpu),
        host.role === 'edge' ? null : meter('Memory', host.memory_mb, 'mb'),
        host.role === 'edge' ? null : (host.volume_mb.sellable > 0 ? meter('Volumes', host.volume_mb, 'mb')
          : h('p', { class: 'muted' }, 'No volume pool: this host takes only projects without a database.')),
        host.projects.length ? h('table', null,
          h('thead', null, h('tr', null, h('th', null, 'Project'), h('th', { class: 'right' }, 'Reserved'), h('th', null, ''))),
          h('tbody', null, host.projects.map((p) => h('tr', {
            class: 'link', onclick: () => { location.hash = `#/projects/${encodeURIComponent(p.name)}`; },
          },
            h('td', null, h('b', null, p.name)),
            h('td', { class: 'num right muted' }, `${vcpu(p.cpu)} vCPU · ${size(p.memory_mb)}`),
            h('td', { class: 'right' },
              p.deploy === 'running' ? badge('deploying', 'accent') : null, ' ',
              p.has_volumes ? badge('has a volume here') : null)))))
          : h('p', { class: 'muted' }, 'No projects are placed here.'),
        h('div', { class: 'row' },
          host.state === 'active' ? h('button', { onclick: () => act(host.name, 'cordon') }, 'Cordon') : null,
          host.state !== 'active' ? h('button', { onclick: () => act(host.name, 'uncordon') }, 'Put back in service') : null,
          host.state !== 'draining' ? h('button', { onclick: () => confirmDrain(host) }, 'Drain') : null))))
        : h('div', { class: 'card empty' }, 'No host has registered yet.'));
  };
  await load();
  stopView = poll(load, 3000);
}

async function auditView(body) {
  let data;
  try { data = await api('GET', '/v1/audit?limit=200'); } catch (error) { return replace(body, failure(error)); }
  replace(body,
    h('div', { class: 'card' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'When'), h('th', null, 'Who'), h('th', null, 'Action'), h('th', null, 'Target'), h('th', null, 'Detail'))),
      h('tbody', null, data.entries.map((entry) => h('tr', null,
        h('td', { class: 'num' }, when(entry.at)),
        h('td', null, entry.actor),
        h('td', null, h('code', null, entry.action)),
        h('td', null, entry.target),
        h('td', { class: 'muted mono' }, Object.entries(entry.detail || {}).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join('  '))))))));
}

// Shared UI state for Doctor one-click fixes and Cmd+K resource jumping.
let pendingMapAction = null;
let activeProjectContext = null;

// ---------- Fyrtal Doctor tab ----------

async function doctorTab(view, base, body, projectName) {
  const wrap = h('div', { class: 'page narrow' });
  replace(body, wrap);
  let filter = 'all';

  const load = async () => {
    let report;
    try { report = await api('GET', `${base}/doctor`); } catch (error) { return replace(wrap, failure(error)); }
    view.doctor = report;
    const ringClass = report.score >= 85 ? 'score-ring' : report.score >= 65 ? 'score-ring warn' : 'score-ring bad';
    const findings = report.findings || [];

    const draw = () => {
      const visible = filter === 'all' ? findings : findings.filter((f) => f.severity === filter);
      const pill = (key, label) => h('button', {
        class: `small ${filter === key ? 'primary' : ''}`,
        onclick: () => { filter = key; draw(); },
      }, label);

      replace(wrap,
        h('div', { class: 'card doctor-hero' },
          h('div', { class: ringClass },
            h('span', { class: 'score-num num' }, report.score),
            h('span', { class: 'score-grade' }, `Grade ${report.grade}`)),
          h('div', { class: 'grow' },
            h('h2', null, `Fyrtal Doctor — ${report.project}`),
            h('p', { class: 'muted' },
              `${report.summary.critical} critical · ${report.summary.warning} warning · ${report.summary.info} info`,
              report.summary.total_monthly_savings > 0
                ? ` · Potential savings: ${money(report.summary.total_monthly_savings)}/month`
                : ' · No unused capacity detected')),
          h('button', { class: 'small', onclick: load }, 'Re-run')),
        h('div', { class: 'filter-pills' },
          pill('all', `All (${findings.length})`),
          pill('critical', `Critical (${report.summary.critical})`),
          pill('warning', `Warning (${report.summary.warning})`),
          pill('info', `Info (${report.summary.info})`)),
        visible.length
          ? h('div', { class: 'stack' }, visible.map((f) => h('div', { class: `card finding-card ${f.severity}` },
              h('div', { class: 'row' },
                badge(f.severity, f.severity === 'critical' ? 'bad' : f.severity === 'warning' ? 'warn' : 'accent'),
                badge(f.category.replace('_', ' ')),
                f.resource ? h('code', null, f.resource) : null,
                f.estimated_monthly_savings ? h('span', { class: 'grow right num muted' }, `~${money(f.estimated_monthly_savings)}/mo`) : null),
              h('b', null, f.title),
              h('p', { class: 'muted' }, f.detail),
              h('p', { class: 'finding-rem' }, 'Remediation: ', f.remediation),
              (f.fix || f.resource) ? h('div', { class: 'finding-actions' },
                f.fix ? h('button', {
                  class: 'small primary',
                  onclick: () => {
                    pendingMapAction = { project: projectName, edits: f.fix.edits, select: f.resource || null };
                    location.hash = `#/projects/${encodeURIComponent(projectName)}/map`;
                  },
                }, `${f.fix.label} →`) : null,
                f.resource ? h('button', {
                  class: 'small',
                  onclick: () => {
                    pendingMapAction = { project: projectName, select: f.resource };
                    location.hash = `#/projects/${encodeURIComponent(projectName)}/map`;
                  },
                }, 'Inspect on Map') : null) : null)))
          : h('div', { class: 'card empty' }, findings.length === 0
            ? 'All reliability, security, backup, and right-sizing checks passed.'
            : 'No findings match this filter.'));
    };
    draw();
  };
  await load();
}

// ---------- Global Cmd+K / Ctrl+K Command Palette ----------

async function openCommandPalette() {
  if (!session.me) return;
  const existing = document.querySelector('dialog.palette');
  if (existing) { existing.close(); return; }

  const items = [
    { label: 'Projects', meta: 'Workspace', run: () => { location.hash = '#/projects'; } },
    { label: 'New project', meta: 'Action', run: () => { location.hash = '#/projects/new'; } },
    { label: 'Organization & Settings', meta: 'Account', run: () => { location.hash = '#/organization'; } },
    { label: 'API tokens', meta: 'Access', run: () => { location.hash = '#/organization/tokens'; } },
  ];
  if (isOperator()) {
    items.push(
      { label: 'Operator: Zones', meta: 'Installation', run: () => { location.hash = '#/zones'; } },
      { label: 'Operator: Hosts', meta: 'Installation', run: () => { location.hash = '#/hosts'; } },
    );
  }
  const matchProject = location.hash.match(/^#\/projects\/([^/]+)/);
  if (matchProject && matchProject[1] !== 'new') {
    const cur = decodeURIComponent(matchProject[1]);
    for (const [tabKey, tabLabel] of [
      ['map', 'Map'], ['doctor', 'Fyrtal Doctor'], ['deploys', 'Deploys'],
      ['gitops', 'GitOps'], ['volumes', 'Volumes'], ['secrets', 'Secrets'],
      ['cost', 'Cost breakdown'], ['settings', 'Settings'],
    ]) {
      items.push({
        label: `${cur} → ${tabLabel}`,
        meta: 'Current project',
        run: () => { location.hash = `#/projects/${encodeURIComponent(cur)}/${tabKey}`; },
      });
    }
    if (activeProjectContext && activeProjectContext.name === cur) {
      for (const n of activeProjectContext.nodes) {
        items.push({
          label: `${n.name}`,
          meta: `${n.kind} · ${cur}`,
          run: () => {
            pendingMapAction = { project: cur, select: n.name };
            const target = `#/projects/${encodeURIComponent(cur)}/map`;
            if (location.hash === target) render();
            else location.hash = target;
          },
        });
      }
    }
  }

  // Load projects in the background for instant jump.
  try {
    const res = await api('GET', '/v1/projects');
    for (const p of (res.projects || [])) {
      items.push({
        label: p.name,
        meta: `Project · rev ${p.revision}`,
        run: () => { location.hash = `#/projects/${encodeURIComponent(p.name)}`; },
      });
    }
  } catch { /* ignore if offline */ }

  let selected = 0;
  let filtered = items;
  const input = h('input', { class: 'palette-input', type: 'text', placeholder: 'Jump to project, resource, Doctor, or action…' });
  const list = h('div', { class: 'palette-list' });
  const dialog = h('dialog', { class: 'palette' },
    input,
    list,
    h('div', { class: 'palette-foot' },
      h('span', null, '↑↓ navigate · Enter open · Esc close'),
      h('span', null, 'Fyrtal Command Palette')));

  const close = () => { dialog.close(); dialog.remove(); };
  dialog.addEventListener('click', (ev) => { if (ev.target === dialog) close(); });

  const renderList = () => {
    const q = input.value.trim().toLowerCase();
    filtered = q ? items.filter((it) => `${it.label} ${it.meta}`.toLowerCase().includes(q)) : items;
    if (selected >= filtered.length) selected = Math.max(0, filtered.length - 1);
    replace(list, filtered.length
      ? filtered.slice(0, 14).map((it, idx) => h('button', {
          class: `palette-item ${idx === selected ? 'selected' : ''}`,
          type: 'button',
          onclick: () => { close(); it.run(); },
        }, h('span', null, it.label), h('span', { class: 'palette-meta' }, it.meta)))
      : h('div', { class: 'palette-item' }, h('span', { class: 'palette-meta' }, 'No matching destinations')));
  };

  input.addEventListener('input', () => { selected = 0; renderList(); });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') { ev.preventDefault(); selected = Math.min(Math.max(0, filtered.length - 1), selected + 1); renderList(); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); selected = Math.max(0, selected - 1); renderList(); }
    else if (ev.key === 'Enter' && filtered[selected]) { ev.preventDefault(); const pick = filtered[selected]; close(); pick.run(); }
    else if (ev.key === 'Escape') { close(); }
  });

  document.body.append(dialog);
  dialog.showModal();
  renderList();
  input.focus();
}

window.addEventListener('keydown', (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
    ev.preventDefault();
    openCommandPalette();
  }
});

render();
