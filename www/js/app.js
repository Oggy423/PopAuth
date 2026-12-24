import { totp, secondsRemaining, parseOtpauth, buildOtpauth, clearKeyCache } from './totp.js';
import { normalizeSecret, isValidBase32 } from './base32.js';
import { exportBackup, importBackup, newId, createVaultV2, unlockAny, unlockVaultV2, unlockWithRecovery, saveVaultV2, setPasswordV2, newRecoveryV2, reopenV2 } from './vault.js';
import { api, getAccount, setAccount, clearAccount } from './api.js';
import { GOOGLE_CLIENT_ID } from './config.js';
import { parseImportFile, parseGoogleMigration, isGoogleMigration, normalizeEntry, buildLinksText } from './importers.js';
import { loadIcons, iconFor } from './icons.js';
import qrcode from '../vendor/qrcode.mjs';

const $ = (id) => document.getElementById(id);
const VAULT_KEY = 'popauth.vault';
const SETTINGS_KEY = 'popauth.settings';
const FAILS_KEY = 'popauth.fails';
const BIO_SERVER = 'com.popauth.app';
const TRASH_DAYS = 30;
const APP_VERSION = '2.0.0';
const REV_KEY = 'popauth.rev';

// ---------------------------------------------------------------- state
const DEFAULTS = { autoLock: 60, lastBackup: 0, sort: 'az', hideCodes: false, bio: false };
const state = { entries: [], session: null, upgrade: null, filter: '', tag: '' };
const revealed = new Map(); // entry id -> time until which its code is shown (hide-codes mode)
function loadSettings() {
  try { return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}') }; } catch { return { ...DEFAULTS }; }
}
let settings = loadSettings();
function saveSettings() {
  try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch {}
}
function getRecord() {
  try { return JSON.parse(localStorage.getItem(VAULT_KEY) || 'null'); } catch { return null; }
}
async function persist() {
  const rec = await saveVaultV2(state.session, state.entries);
  localStorage.setItem(VAULT_KEY, JSON.stringify(rec));
  queueSync();
}
// Passkeys travel inside the vault (so they sync and back up) but are not shown in the code list
const isPk = (e) => e.type === 'passkey';
const active = () => state.entries.filter((e) => !e.deleted && !isPk(e));
const trashed = () => state.entries.filter((e) => e.deleted && !isPk(e));
const pkEntries = () => state.entries.filter(isPk);
const entryKey = (e) => `${e.issuer}|${e.account}|${e.secret}`;

// Fill in fields that older vaults may not have, and drop things that sat in the trash too long
function prepareEntries(list) {
  const cutoff = Date.now() - TRASH_DAYS * 86400000;
  return list
    .map((e) => ({ pinned: false, tags: [], added: 0, deleted: 0, ...e }))
    .filter((e) => !e.deleted || e.deleted > cutoff);
}

// ---------------------------------------------------------------- native bits (Android app only)
const cap = window.Capacitor;
const isNative = !!cap?.isNativePlatform?.();
const Bio = isNative ? cap.Plugins?.NativeBiometric : null;
const Passkeys = isNative ? (cap.Plugins?.Passkeys || cap.registerPlugin?.('Passkeys') || null) : null;
async function bioAvailable() {
  if (!Bio) return false;
  try { return !!(await Bio.isAvailable({ useFallback: false })).isAvailable; } catch { return false; }
}

// ---------------------------------------------------------------- helpers
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

let toastTimer;
function toast(msg, ms = 2000) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), ms);
}

function show(screen) {
  for (const id of ['screen-setup', 'screen-lock', 'screen-main', 'screen-account', 'screen-recovery']) $(id).classList.toggle('hidden', id !== screen);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
}

function hue(str) {
  let h = 0;
  for (const c of str) h = (h * 31 + c.charCodeAt(0)) % 360;
  return h;
}

function groupCode(code) {
  if (code.length === 6) return code.slice(0, 3) + ' ' + code.slice(3);
  if (code.length === 8) return code.slice(0, 4) + ' ' + code.slice(4);
  if (code.length === 7) return code.slice(0, 3) + ' ' + code.slice(3);
  return code;
}

const svg = (d) => `<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
const ICON = {
  camera: svg('<path d="M4 8h3l2-3h6l2 3h3v11H4z"/><circle cx="12" cy="13" r="3.5"/>'),
  image: svg('<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="1.6"/><path d="M21 16l-5-5-9 9"/>'),
  key: svg('<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>'),
  up: svg('<path d="M12 16V4M7 9l5-5 5 5M5 20h14"/>'),
  down: svg('<path d="M12 4v12M7 11l5 5 5-5M5 20h14"/>'),
  lock: svg('<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>'),
  pass: svg('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>'),
  timer: svg('<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2M9 2h6"/>'),
  edit: svg('<path d="M4 20h4L19 9l-4-4L4 16z"/>'),
  trash: svg('<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>'),
  dots: '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor"><circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/></svg>',
  pin: svg('<path d="M9 3h6l-1 6 3 3v2H7v-2l3-3-1-6zM12 14v7"/>'),
  qr: svg('<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v.01M14 20h3M20 17v4"/>'),
  settings: svg('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>'),
  sort: svg('<path d="M3 6h13M3 12h9M3 18h5M17 8v11M14 16l3 3 3-3"/>'),
  eye: svg('<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
  finger: svg('<path d="M12 11c0 3-.5 5-2 8"/><path d="M8.5 21c1.5-2.5 2-5 2-7.5a1.5 1.5 0 013 0c0 3-.5 6-2 9"/><path d="M5 18c.7-2 1-4 1-6a6 6 0 0112 0c0 1.5-.1 3-.5 4.5"/><path d="M3 12a9 9 0 0118 0"/>'),
  info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/>'),
  restore: svg('<path d="M3 12a9 9 0 109-9 9 9 0 00-6.4 2.6L3 8"/><path d="M3 3v5h5"/>'),
  file: svg('<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5"/>'),
  google: svg('<path d="M21 12c0-.7-.1-1.4-.2-2H12v3.8h5.1a4.4 4.4 0 01-1.9 2.9v2.4h3.1c1.8-1.7 2.7-4.1 2.7-7.1z"/><path d="M12 21c2.5 0 4.7-.8 6.3-2.3l-3.1-2.4c-.9.6-2 .9-3.2.9-2.5 0-4.5-1.7-5.3-3.9H3.5v2.5A9.5 9.5 0 0012 21z"/>'),
};

// ---------------------------------------------------------------- layers (sheet / scanner) + Android back button
let layer = null;
function enterLayer(closeFn) {
  if (layer) layer.close();
  else history.pushState({ ui: 1 }, '');
  layer = { close: closeFn };
}
function closeLayer() {
  if (!layer) return;
  const l = layer;
  layer = null;
  l.close();
  history.back();
}
window.addEventListener('popstate', () => {
  if (layer) {
    const l = layer;
    layer = null;
    l.close();
  }
});

function hideSheet() {
  const sheet = $('sheet');
  $('backdrop').classList.add('hidden');
  sheet.classList.add('hidden');
  sheet.innerHTML = '';
  sheet.onclick = null;
}

function openSheet(html, onMount) {
  const sheet = $('sheet');
  // Register the layer first: this closes any previous sheet/scanner before we draw the new one
  enterLayer(hideSheet);
  sheet.onclick = null;
  sheet.innerHTML = '<div class="grab"></div>' + html;
  $('backdrop').classList.remove('hidden');
  sheet.classList.remove('hidden');
  sheet.scrollTop = 0;
  if (onMount) onMount(sheet);
}
$('backdrop').addEventListener('click', closeLayer);

// delegate clicks on [data-act] inside the sheet
function actions(map) {
  return (s) => {
    s.onclick = (ev) => {
      const el = ev.target.closest('[data-act]');
      if (el && map[el.dataset.act]) map[el.dataset.act](el, ev);
    };
  };
}

// ---------------------------------------------------------------- unlock / lock
const failState = () => {
  try { return { n: 0, until: 0, ...JSON.parse(localStorage.getItem(FAILS_KEY) || '{}') }; } catch { return { n: 0, until: 0 }; }
};
function recordFail() {
  const s = failState();
  s.n += 1;
  if (s.n >= 3) s.until = Date.now() + Math.min(300, 5 * 2 ** (s.n - 3)) * 1000;
  localStorage.setItem(FAILS_KEY, JSON.stringify(s));
}
const clearFails = () => localStorage.removeItem(FAILS_KEY);

let lockTimer = 0;
function updateLockout() {
  const err = $('lock-error');
  const btn = $('lock-btn');
  const left = Math.ceil((failState().until - Date.now()) / 1000);
  if (left > 0) {
    err.textContent = `Too many wrong attempts. Try again in ${left}s.`;
    btn.disabled = true;
    if (!lockTimer) lockTimer = setInterval(updateLockout, 500);
  } else {
    if (lockTimer) {
      clearInterval(lockTimer);
      lockTimer = 0;
      if (err.textContent.startsWith('Too many')) err.textContent = '';
    }
    btn.disabled = false;
  }
}

async function showLock() {
  show('screen-lock');
  $('lock-pass').value = '';
  $('lock-error').textContent = '';
  updateLockout();
  const useBio = settings.bio && (await bioAvailable());
  $('bio-btn').classList.toggle('hidden', !useBio);
  if (useBio) tryBio();
  else setTimeout(() => $('lock-pass').focus(), 50);
}

async function unlockWith(password) {
  const res = await unlockAny(password, getRecord());
  clearFails();
  Object.assign(state, { entries: prepareEntries(res.entries), session: res.session, upgrade: res.upgraded || null });
  afterUnlock();
}

// Everything that has to happen between a correct password and the code list
function afterUnlock() {
  if (state.upgrade) {
    // Old (v1) vault: show the new recovery code first. The upgraded copy is only stored once it was seen.
    return showRecovery(state.upgrade.recoveryCode, async () => {
      localStorage.setItem(VAULT_KEY, JSON.stringify(state.upgrade.record));
      state.upgrade = null;
      afterUnlock();
    });
  }
  if (!getAccount()?.token) return showAccount({ legacy: true, onDone: afterAccount });
  enterMain();
}

let bioBusy = false;
async function tryBio() {
  if (bioBusy || !Bio || state.session) return;
  bioBusy = true;
  try {
    await Bio.verifyIdentity({ reason: 'Unlock PopAuth', title: 'Unlock PopAuth', subtitle: '', description: '', negativeButtonText: 'Use password', useFallback: false, maxAttempts: 3 });
    const cred = await Bio.getCredentials({ server: BIO_SERVER });
    await unlockWith(cred.password);
  } catch {
    // cancelled, or the stored password no longer matches: the password field still works
  } finally {
    bioBusy = false;
  }
}
$('bio-btn').addEventListener('click', tryBio);

function boot() {
  clearKeyCache();
  loadIcons();
  if (getRecord()) showLock();
  else if (getAccount()?.token) pullOrSetup();
  else showAccount({ legacy: false, onDone: afterAccount });
}

$('form-setup').addEventListener('submit', async (e) => {
  e.preventDefault();
  const p1 = $('setup-pass').value;
  const p2 = $('setup-pass2').value;
  const err = $('setup-error');
  err.textContent = '';
  if (p1.length < 8) return (err.textContent = 'Use at least 8 characters.');
  if (p1 !== p2) return (err.textContent = 'Passwords do not match.');
  const btn = $('setup-btn');
  btn.disabled = true;
  btn.textContent = 'Creating…';
  try {
    const made = await createVaultV2(p1, []);
    Object.assign(state, { entries: [], session: made.session });
    $('setup-pass').value = $('setup-pass2').value = '';
    showRecovery(made.recoveryCode, async () => {
      localStorage.setItem(VAULT_KEY, JSON.stringify(made.record));
      enterMain();
    });
  } catch (ex) {
    err.textContent = 'Could not create the vault: ' + ex.message;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create vault';
  }
});

$('form-lock').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (failState().until > Date.now()) return updateLockout();
  const err = $('lock-error');
  const btn = $('lock-btn');
  err.textContent = '';
  btn.disabled = true;
  btn.textContent = 'Unlocking…';
  try {
    await unlockWith($('lock-pass').value);
    $('lock-pass').value = '';
  } catch (ex) {
    recordFail();
    err.textContent = ex.message;
    $('lock-pass').select();
  } finally {
    btn.textContent = 'Unlock';
    btn.disabled = false;
    updateLockout();
  }
});

function lockNow() {
  closeLayer();
  stopScan();
  Object.assign(state, { entries: [], session: null, upgrade: null, filter: '', tag: '' });
  revealed.clear();
  $('list').innerHTML = '';
  $('search').value = '';
  $('searchbar').classList.add('hidden');
  clearKeyCache();
  showLock();
}

function enterMain() {
  show('screen-main');
  persist().catch(() => {}); // saves migrated fields / purged trash
  syncPasskeys();
  renderList();
}

// ---------------------------------------------------------------- list + live codes
function visibleEntries() {
  const q = state.filter.trim().toLowerCase();
  let list = active();
  if (state.tag) list = list.filter((e) => e.tags.includes(state.tag));
  if (q) list = list.filter((e) => (e.issuer + ' ' + e.account + ' ' + e.tags.join(' ')).toLowerCase().includes(q));
  const name = (e) => (e.issuer || e.account).toLowerCase();
  const cmp = {
    az: (a, b) => name(a).localeCompare(name(b)),
    new: (a, b) => b.added - a.added || name(a).localeCompare(name(b)),
    old: (a, b) => a.added - b.added || name(a).localeCompare(name(b)),
  }[settings.sort] || ((a, b) => name(a).localeCompare(name(b)));
  return list.sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || cmp(a, b));
}

function avatarHtml(e) {
  const label = e.issuer || e.account || '?';
  const icon = iconFor(e.issuer) || iconFor(e.account.split('@').pop().split('.')[0]);
  if (icon) {
    return `<div class="avatar brand"><i style="--icon:url(icons/${icon.slug}.svg);--c:${icon.color}"></i></div>`;
  }
  return `<div class="avatar" style="background:hsl(${hue(label)} 45% 34%)">${esc(label.trim().charAt(0).toUpperCase())}</div>`;
}

function renderChips() {
  const tags = [...new Set(active().flatMap((e) => e.tags))].sort((a, b) => a.localeCompare(b));
  if (state.tag && !tags.includes(state.tag)) state.tag = '';
  const box = $('chips');
  box.classList.toggle('hidden', tags.length === 0);
  box.innerHTML = tags.length
    ? `<button class="chip ${state.tag ? '' : 'on'}" data-tag="">All</button>` +
      tags.map((t) => `<button class="chip ${state.tag === t ? 'on' : ''}" data-tag="${esc(t)}">${esc(t)}</button>`).join('')
    : '';
}
$('chips').addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-tag]');
  if (!b) return;
  state.tag = b.dataset.tag;
  renderList();
});

function renderList() {
  const list = $('list');
  const items = visibleEntries();
  const total = active().length;
  $('empty').classList.toggle('hidden', total > 0);
  $('backup-banner').classList.toggle('hidden', !(total > 0 && !settings.lastBackup));
  renderChips();
  list.innerHTML = items
    .map((e) => `<article class="card ${e.pinned ? 'pinned' : ''}" data-id="${esc(e.id)}">
        ${avatarHtml(e)}
        <div class="meta">
          <div class="issuer">${e.pinned ? ICON.pin.replace('width="22" height="22"', 'width="14" height="14"') : ''}<span>${esc(e.issuer || e.account)}</span></div>
          <div class="account">${e.issuer ? esc(e.account) : '&nbsp;'}</div>
          ${e.tags.length ? `<div class="tags">${e.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
          <div class="code" data-code>••• •••</div>
          <div class="next" data-next></div>
        </div>
        <svg class="ring" viewBox="0 0 36 36"><circle class="bg" cx="18" cy="18" r="15"/><circle class="fg" cx="18" cy="18" r="15"/></svg>
        <button class="more" data-more aria-label="Options">${ICON.dots}</button>
      </article>`)
    .join('');
  tick(true);
}

const CIRC = 2 * Math.PI * 15;
async function tick(force) {
  if (!state.session) return;
  const now = Date.now();
  for (const card of $('list').children) {
    const entry = state.entries.find((e) => e.id === card.dataset.id);
    if (!entry) continue;
    const left = secondsRemaining(entry.period, now);
    const fraction = (left - (now % 1000) / 1000) / entry.period;
    const fg = card.querySelector('.fg');
    fg.style.strokeDasharray = CIRC.toFixed(2);
    fg.style.strokeDashoffset = (CIRC * (1 - Math.max(0, Math.min(1, fraction)))).toFixed(2);
    card.classList.toggle('urgent', left <= 5);
    card.classList.toggle('soon', left <= 10);
    const counter = Math.floor(now / 1000 / entry.period);
    if (force || card.dataset.counter !== String(counter)) {
      card.dataset.counter = String(counter);
      try {
        const opts = { period: entry.period, digits: entry.digits, algorithm: entry.algorithm };
        card.dataset.raw = await totp(entry.secret, { ...opts, time: now });
        card.dataset.next = await totp(entry.secret, { ...opts, time: now + entry.period * 1000 });
      } catch {
        card.dataset.raw = '';
        card.dataset.next = '';
      }
    }
    paintCard(card, now);
  }
}

function paintCard(card, now = Date.now()) {
  const raw = card.dataset.raw;
  const masked = settings.hideCodes && !((revealed.get(card.dataset.id) || 0) > now);
  const codeEl = card.querySelector('[data-code]');
  const nextEl = card.querySelector('[data-next]');
  if (!raw) {
    codeEl.textContent = 'Error';
    return;
  }
  const text = masked ? '••• •••' : groupCode(raw);
  if (codeEl.textContent !== text) codeEl.textContent = text;
  codeEl.classList.toggle('masked', masked);
  const nextText = masked ? '' : `Next  ${groupCode(card.dataset.next || '')}`;
  if (nextEl.textContent !== nextText) nextEl.textContent = nextText;
}
setInterval(() => tick(false), 250);

$('list').addEventListener('click', async (ev) => {
  const card = ev.target.closest('.card');
  if (!card) return;
  const id = card.dataset.id;
  if (ev.target.closest('[data-more]')) return openEntryMenu(id);
  const masked = settings.hideCodes && !((revealed.get(id) || 0) > Date.now());
  if (masked) {
    revealed.set(id, Date.now() + 10000);
    return paintCard(card);
  }
  if (card.dataset.raw) {
    await copyText(card.dataset.raw);
    toast('Code copied');
  }
});

$('btn-search').addEventListener('click', () => {
  const bar = $('searchbar');
  const open = bar.classList.toggle('hidden') === false;
  if (open) $('search').focus();
  else {
    $('search').value = '';
    state.filter = '';
    renderList();
  }
});
$('search').addEventListener('input', (e) => {
  state.filter = e.target.value;
  renderList();
});

// ---------------------------------------------------------------- add / import many
// Adds parsed accounts. Duplicates are skipped; matching accounts in the trash are restored.
async function addMany(list) {
  const known = new Map(state.entries.map((e) => [entryKey(e), e]));
  let added = 0;
  let dupes = 0;
  let restored = 0;
  let invalid = 0;
  for (const raw of list) {
    const n = normalizeEntry(raw);
    if (!n) {
      invalid++;
      continue;
    }
    const hit = known.get(entryKey(n));
    if (hit) {
      if (hit.deleted) {
        hit.deleted = 0;
        restored++;
      } else dupes++;
      continue;
    }
    const entry = { id: newId(), ...n };
    state.entries.push(entry);
    known.set(entryKey(entry), entry);
    added++;
  }
  if (added || restored) {
    await persist();
    renderList();
  }
  return { added, dupes, restored, invalid };
}

function summary({ added, dupes, restored, invalid }, skipped = 0) {
  const parts = [`Added ${added}`];
  if (restored) parts.push(`restored ${restored}`);
  if (dupes) parts.push(`${dupes} already there`);
  const bad = invalid + skipped;
  if (bad) parts.push(`${bad} not supported`);
  return parts.join(', ');
}

// ---------------------------------------------------------------- add account
$('btn-add').addEventListener('click', openAddSheet);
function openAddSheet() {
  openSheet(`
    <h2>Add account</h2>
    <p class="sub">Choose how to add a new 2FA code.</p>
    <button class="menu-item" data-act="scan">${ICON.camera}<span>Scan a QR code<small>Also works for Google Authenticator exports</small></span></button>
    <button class="menu-item" data-act="image">${ICON.image}<span>Import QR from an image</span></button>
    <button class="menu-item" data-act="manual">${ICON.key}<span>Enter a setup key</span></button>
    <button class="menu-item" data-act="import">${ICON.down}<span>Import from another app<small>Google Authenticator, Aegis, 2FAS, text list</small></span></button>
  `, actions({
    scan: startScan,
    image: () => { closeLayer(); $('scan-file').click(); },
    manual: () => openManualForm(),
    import: openImportSheet,
  }));
}

function openManualForm() {
  openSheet(`
    <h2>Enter a setup key</h2>
    <p class="sub">You can find this key next to the QR code on the website.</p>
    <form id="manual-form" autocomplete="off">
      <label class="field"><span>Service</span><input name="issuer" placeholder="GitHub"></label>
      <label class="field"><span>Account</span><input name="account" placeholder="you@example.com" required></label>
      <label class="field"><span>Secret key</span><input class="mono" name="secret" placeholder="JBSW Y3DP EHPK 3PXP" autocapitalize="characters" spellcheck="false" required></label>
      <details>
        <summary>Advanced</summary>
        <div class="grid2">
          <label class="field"><span>Digits</span><select name="digits"><option>6</option><option>7</option><option>8</option></select></label>
          <label class="field"><span>Period (s)</span><input name="period" type="number" min="1" max="300" value="30"></label>
          <label class="field"><span>Algorithm</span><select name="algorithm"><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></label>
        </div>
      </details>
      <p class="error" id="manual-error"></p>
      <button class="btn primary block" type="submit">Add</button>
    </form>
  `, (s) => {
    s.querySelector('#manual-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const secret = normalizeSecret(f.get('secret'));
      if (!isValidBase32(secret)) return (s.querySelector('#manual-error').textContent = 'That secret key is not valid. Use letters A–Z and digits 2–7.');
      const r = await addMany([{
        issuer: String(f.get('issuer')).trim(),
        account: String(f.get('account')).trim(),
        secret,
        algorithm: f.get('algorithm'),
        digits: parseInt(f.get('digits'), 10),
        period: parseInt(f.get('period'), 10) || 30,
      }]);
      if (r.added || r.restored) {
        closeLayer();
        toast('Account added');
      } else {
        toast('That account is already added');
      }
    });
  });
}

// ---------------------------------------------------------------- entry menu: pin, edit, QR, trash
function openEntryMenu(id) {
  const e = state.entries.find((x) => x.id === id);
  if (!e) return;
  openSheet(`
    <h2>${esc(e.issuer || e.account)}</h2>
    <p class="sub">${esc(e.issuer ? e.account : '')}</p>
    <button class="menu-item" data-act="pin">${ICON.pin}<span>${e.pinned ? 'Unpin from top' : 'Pin to top'}</span></button>
    <button class="menu-item" data-act="edit">${ICON.edit}<span>Edit name and tags</span></button>
    <button class="menu-item" data-act="qr">${ICON.qr}<span>Show QR code and key<small>To add this account on another device</small></span></button>
    <button class="menu-item danger" data-act="trash">${ICON.trash}<span>Move to trash</span></button>
  `, actions({
    pin: async () => {
      e.pinned = !e.pinned;
      await persist();
      closeLayer();
      renderList();
    },
    edit: () => openEditForm(e),
    qr: () => openQr(e),
    trash: async () => {
      e.deleted = Date.now();
      await persist();
      closeLayer();
      renderList();
      toast('Moved to trash');
    },
  }));
}

function openEditForm(e) {
  openSheet(`
    <h2>Edit account</h2>
    <form id="edit-form" autocomplete="off">
      <label class="field"><span>Service</span><input name="issuer" value="${esc(e.issuer)}"></label>
      <label class="field"><span>Account</span><input name="account" value="${esc(e.account)}" required></label>
      <label class="field"><span>Tags</span><input name="tags" value="${esc(e.tags.join(', '))}" placeholder="work, banking"><small>Separate tags with commas. Tags let you filter the list.</small></label>
      <button class="btn primary block" type="submit">Save</button>
    </form>
  `, (s) => {
    s.querySelector('#edit-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const f = new FormData(ev.target);
      e.issuer = String(f.get('issuer')).trim();
      e.account = String(f.get('account')).trim();
      e.tags = [...new Set(String(f.get('tags')).split(',').map((t) => t.trim()).filter(Boolean))].slice(0, 10);
      await persist();
      closeLayer();
      renderList();
    });
  });
}

function openQr(e) {
  const qr = qrcode(0, 'M');
  qr.addData(buildOtpauth(e));
  qr.make();
  const key = e.secret.match(/.{1,4}/g).join(' ');
  openSheet(`
    <h2>${esc(e.issuer || e.account)}</h2>
    <p class="sub">Scan this with another authenticator app. Anyone who can see it can make codes for this account, so keep it private.</p>
    <div class="qrbox">${qr.createSvgTag({ cellSize: 4, margin: 0, scalable: true })}</div>
    <div class="keybox" id="keybox">${esc(key)}</div>
    <div class="row"><button class="btn" data-act="copy">Copy key</button><button class="btn primary" data-act="done">Done</button></div>
  `, actions({
    copy: async () => { await copyText(e.secret); toast('Key copied'); },
    done: closeLayer,
  }));
}

// ---------------------------------------------------------------- QR scanning
let stream = null;
let scanRaf = 0;
let scanning = false;

async function startScan() {
  const video = $('scan-video');
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
  } catch {
    toast('Camera not available. Try importing an image instead.');
    return;
  }
  $('backdrop').classList.add('hidden');
  $('sheet').classList.add('hidden');
  $('scanner').classList.remove('hidden');
  enterLayer(stopScan);
  $('scan-hint').textContent = 'Point the camera at the QR code';
  video.srcObject = stream;
  await video.play().catch(() => {});
  scanning = true;
  scanRaf = requestAnimationFrame(scanLoop);
}

function scanLoop() {
  if (!scanning) return;
  const video = $('scan-video');
  const canvas = $('scan-canvas');
  if (video.readyState >= 2 && video.videoWidth) {
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const scale = Math.min(1, 640 / video.videoWidth);
    canvas.width = Math.round(video.videoWidth * scale);
    canvas.height = Math.round(video.videoHeight * scale);
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const hit = window.jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
    if (hit && hit.data) {
      handleScanned(hit.data);
      return;
    }
  }
  scanRaf = requestAnimationFrame(scanLoop);
}

function stopScan() {
  scanning = false;
  cancelAnimationFrame(scanRaf);
  if (stream) stream.getTracks().forEach((t) => t.stop());
  stream = null;
  $('scan-video').srcObject = null;
  $('scanner').classList.add('hidden');
}

function resumeScanSoon() {
  setTimeout(() => {
    if (stream && !scanning) {
      scanning = true;
      scanRaf = requestAnimationFrame(scanLoop);
    }
  }, 1300);
}

// Handles any scanned text. Returns { done, message } where done=false means "keep scanning".
async function processCode(text) {
  if (/^FIDO:\//i.test(text.trim())) {
    if (!Passkeys) throw new Error('Passkey sign-in works in the Android app only');
    await Passkeys.openFido({ uri: text.trim() });
    return { done: true, message: 'Opening Android passkey sign-in…' };
  }
  if (isGoogleMigration(text)) {
    const res = parseGoogleMigration(text);
    const r = await addMany(res.entries);
    const more = res.batch.size > 1 && res.batch.index < res.batch.size - 1;
    const msg = summary(r, res.skipped) + (more ? `. Now scan code ${res.batch.index + 2} of ${res.batch.size}` : '');
    return { done: !more, message: msg };
  }
  const parsed = parseOtpauth(text);
  const r = await addMany([parsed]);
  return { done: true, message: r.added || r.restored ? 'Account added' : 'That account is already added' };
}

async function handleScanned(text) {
  scanning = false;
  try {
    const { done, message } = await processCode(text);
    if (done) {
      closeLayer();
      toast(message, 3200);
    } else {
      $('scan-hint').textContent = message;
      resumeScanSoon();
    }
  } catch (ex) {
    $('scan-hint').textContent = ex.message + '. Try another code.';
    resumeScanSoon();
  }
}

$('scan-close').addEventListener('click', closeLayer);
$('scan-file').addEventListener('change', async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file) return;
  try {
    const bmp = await createImageBitmap(file);
    const scale = Math.min(1, 1200 / Math.max(bmp.width, bmp.height));
    const c = document.createElement('canvas');
    c.width = Math.round(bmp.width * scale);
    c.height = Math.round(bmp.height * scale);
    const ctx = c.getContext('2d');
    ctx.drawImage(bmp, 0, 0, c.width, c.height);
    const img = ctx.getImageData(0, 0, c.width, c.height);
    const hit = window.jsQR(img.data, img.width, img.height);
    if (!hit) return toast('No QR code found in that image');
    if (layer) closeLayer();
    const { message } = await processCode(hit.data);
    toast(message, 3200);
  } catch (ex) {
    toast(ex.message || 'Could not read that image');
  }
});

// ---------------------------------------------------------------- main menu
$('btn-menu').addEventListener('click', openMainMenu);
$('banner-backup').addEventListener('click', openExportSheet);

function openMainMenu() {
  openSheet(`
    <h2>Menu</h2>
    <p class="sub">${active().length} account${active().length === 1 ? '' : 's'}</p>
    <button class="menu-item" data-act="export">${ICON.up}<span>Export<small>${settings.lastBackup ? 'Last backup: ' + new Date(settings.lastBackup).toLocaleDateString() : 'Never backed up'}</small></span></button>
    <button class="menu-item" data-act="import">${ICON.down}<span>Import<small>PopAuth backup, Google Authenticator, Aegis, 2FAS</small></span></button>
    <button class="menu-item" data-act="trash">${ICON.trash}<span>Trash<small>${trashed().length} item${trashed().length === 1 ? '' : 's'}, kept ${TRASH_DAYS} days</small></span></button>
    ${Passkeys ? `<button class="menu-item" data-act="passkeys">${ICON.key}<span>Passkeys<small>Save and use passkeys for websites</small></span></button>` : ''}
    <button class="menu-item" data-act="settings">${ICON.settings}<span>Settings</span></button>
    <button class="menu-item" data-act="lock">${ICON.lock}<span>Lock now</span></button>
  `, actions({
    export: openExportSheet,
    import: openImportSheet,
    trash: openTrash,
    passkeys: openPasskeys,
    settings: openSettings,
    lock: lockNow,
  }));
}

// ---------------------------------------------------------------- settings
const LOCK_OPTIONS = [[0, 'Immediately'], [30, 'After 30 seconds'], [60, 'After 1 minute'], [300, 'After 5 minutes'], [900, 'After 15 minutes'], [-1, 'Never']];
const SORT_OPTIONS = [['az', 'A to Z'], ['new', 'Newest first'], ['old', 'Oldest first']];
const lockLabel = () => (LOCK_OPTIONS.find((o) => o[0] === settings.autoLock) || LOCK_OPTIONS[2])[1];
const sortLabel = () => (SORT_OPTIONS.find((o) => o[0] === settings.sort) || SORT_OPTIONS[0])[1];

async function openSettings() {
  const canBio = await bioAvailable();
  openSheet(`
    <h2>Settings</h2>
    <p class="sub">PopAuth ${APP_VERSION}</p>
    <button class="menu-item" data-act="autolock">${ICON.timer}<span>Auto-lock<small>${lockLabel()}</small></span></button>
    <button class="menu-item" data-act="sort">${ICON.sort}<span>Sort order<small>${sortLabel()}. Pinned accounts stay on top</small></span></button>
    <button class="menu-item" data-act="hide">${ICON.eye}<span>Hide codes<small>Tap a card to reveal its code for 10 seconds</small></span><div class="switch ${settings.hideCodes ? 'on' : ''}"></div></button>
    ${canBio ? `<button class="menu-item" data-act="bio">${ICON.finger}<span>Fingerprint unlock<small>Unlock with your fingerprint instead of typing the password</small></span><div class="switch ${settings.bio ? 'on' : ''}"></div></button>` : ''}
    <button class="menu-item" data-act="account">${ICON.google}<span>Account<small>${esc(getAccount()?.email || 'Sign in')}</small></span></button>
    <button class="menu-item" data-act="password">${ICON.pass}<span>Change password</span></button>
    <button class="menu-item" data-act="about">${ICON.info}<span>About PopAuth</span></button>
  `, actions({
    autolock: openAutoLock,
    sort: openSortSheet,
    hide: () => {
      settings.hideCodes = !settings.hideCodes;
      saveSettings();
      revealed.clear();
      renderList();
      openSettings();
    },
    bio: () => (settings.bio ? disableBio() : openEnableBio()),
    account: openAccount,
    password: openChangePassword,
    about: openAbout,
  }));
}

function pickSheet(title, sub, options, current, onPick) {
  openSheet(`
    <h2>${title}</h2>
    <p class="sub">${sub}</p>
    ${options.map(([v, l]) => `<button class="menu-item" data-act="pick" data-v="${v}"><span>${l}${v === current ? ' ✓' : ''}</span></button>`).join('')}
  `, actions({ pick: (el) => onPick(el.dataset.v) }));
}
function openAutoLock() {
  pickSheet('Auto-lock', 'Lock the app after it has been in the background for:', LOCK_OPTIONS, settings.autoLock, (v) => {
    settings.autoLock = parseInt(v, 10);
    saveSettings();
    openSettings();
  });
}
function openSortSheet() {
  pickSheet('Sort order', 'How accounts are ordered in the list.', SORT_OPTIONS, settings.sort, (v) => {
    settings.sort = v;
    saveSettings();
    renderList();
    openSettings();
  });
}

function openAbout() {
  openSheet(`
    <h2>PopAuth ${APP_VERSION}</h2>
    <p class="sub">Free, open-source two-factor authenticator. Your codes are encrypted with AES-256 on this phone before they sync to your account, so only you can read them. No tracking, no ads.</p>
    <p class="sub">Brand icons come from the Simple Icons project (CC0). Logos belong to their owners.</p>
    <p class="sub">github.com/Oggy423/PopAuth</p>
    <button class="btn block" data-act="back">Back</button>
  `, actions({ back: openSettings }));
}

// ---------------------------------------------------------------- fingerprint unlock
function openEnableBio() {
  openSheet(`
    <h2>Fingerprint unlock</h2>
    <p class="sub">Enter your password once. It is stored in the Android Keystore and only released after your fingerprint is confirmed. You can still always use the password.</p>
    <form id="bio-form" autocomplete="off">
      <label class="field"><span>Password</span><input name="pw" type="password" required autocomplete="current-password"></label>
      <p class="error" id="bio-error"></p>
      <button class="btn primary block" type="submit" id="bio-go">Turn on</button>
    </form>
  `, (s) => {
    s.querySelector('#bio-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pw = String(new FormData(e.target).get('pw'));
      const err = s.querySelector('#bio-error');
      const btn = s.querySelector('#bio-go');
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = 'Checking…';
      try {
        await unlockVaultV2(pw, getRecord());
        await Bio.verifyIdentity({ reason: 'Confirm your fingerprint', title: 'Turn on fingerprint unlock', subtitle: '', description: '', negativeButtonText: 'Cancel', useFallback: false, maxAttempts: 3 });
        await Bio.setCredentials({ username: 'vault', password: pw, server: BIO_SERVER });
        settings.bio = true;
        saveSettings();
        toast('Fingerprint unlock is on');
        openSettings();
      } catch (ex) {
        err.textContent = /Wrong password/.test(ex.message) ? ex.message : 'Fingerprint was not confirmed. Nothing was changed.';
        btn.disabled = false;
        btn.textContent = 'Turn on';
      }
    });
  });
}
async function disableBio() {
  try { await Bio.deleteCredentials({ server: BIO_SERVER }); } catch {}
  settings.bio = false;
  saveSettings();
  toast('Fingerprint unlock is off');
  openSettings();
}

// ---------------------------------------------------------------- export
function openExportSheet() {
  if (!active().length) {
    closeLayer();
    return toast('Nothing to export yet');
  }
  openSheet(`
    <h2>Export</h2>
    <p class="sub">Choose a format.</p>
    <button class="menu-item" data-act="enc">${ICON.lock}<span>Encrypted backup (recommended)<small>Protected with a password. Restores everything, including tags and pins.</small></span></button>
    <button class="menu-item danger" data-act="plain">${ICON.file}<span>Plain text list (not encrypted)<small>One otpauth:// link per line, to move to another app</small></span></button>
  `, actions({ enc: openEncryptedExport, plain: openPlainExport }));
}

function openEncryptedExport() {
  openSheet(`
    <h2>Encrypted backup</h2>
    <p class="sub">The file is encrypted with the password you choose here. You need that password to restore it.</p>
    <form id="export-form" autocomplete="off">
      <label class="field"><span>Backup password</span><input name="p1" type="password" minlength="8" required autocomplete="new-password"></label>
      <label class="field"><span>Confirm password</span><input name="p2" type="password" minlength="8" required autocomplete="new-password"></label>
      <p class="error" id="export-error"></p>
      <button class="btn primary block" type="submit" id="export-btn">Export</button>
    </form>
  `, (s) => {
    s.querySelector('#export-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const f = new FormData(ev.target);
      const err = s.querySelector('#export-error');
      if (f.get('p1') !== f.get('p2')) return (err.textContent = 'Passwords do not match.');
      const btn = s.querySelector('#export-btn');
      btn.disabled = true;
      btn.textContent = 'Encrypting…';
      try {
        await syncPasskeys();
        const keys = pkEntries().filter((e) => !e.deleted && e.passkey);
        const text = await exportBackup([...active(), ...keys], String(f.get('p1')));
        await deliverFile(`popauth-backup-${new Date().toISOString().slice(0, 10)}.json`, text, 'application/json');
        settings.lastBackup = Date.now();
        saveSettings();
        closeLayer();
        renderList();
      } catch (ex) {
        err.textContent = 'Export failed: ' + ex.message;
        btn.disabled = false;
        btn.textContent = 'Export';
      }
    });
  });
}

function openPlainExport() {
  openSheet(`
    <h2>Plain text export</h2>
    <p class="warn">This file is NOT encrypted. Anyone who gets it can make codes for all your accounts. Delete it as soon as you have imported it elsewhere.</p>
    <form id="plain-form" autocomplete="off">
      <label class="field"><span>Confirm with your password</span><input name="pw" type="password" required autocomplete="current-password"></label>
      <p class="error" id="plain-error"></p>
      <button class="btn danger block" type="submit" id="plain-btn">Export unencrypted</button>
    </form>
  `, (s) => {
    s.querySelector('#plain-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = s.querySelector('#plain-error');
      const btn = s.querySelector('#plain-btn');
      btn.disabled = true;
      err.textContent = '';
      try {
        await unlockVaultV2(String(new FormData(ev.target).get('pw')), getRecord());
        await deliverFile(`popauth-plain-${new Date().toISOString().slice(0, 10)}.txt`, buildLinksText(active(), buildOtpauth), 'text/plain');
        closeLayer();
      } catch (ex) {
        err.textContent = ex.message;
        btn.disabled = false;
      }
    });
  });
}

async function deliverFile(name, text, mime) {
  if (isNative && cap.Plugins?.Filesystem && cap.Plugins?.Share) {
    const { Filesystem, Share } = cap.Plugins;
    const res = await Filesystem.writeFile({ path: name, data: text, directory: 'CACHE', encoding: 'utf8' });
    await Share.share({ title: 'PopAuth export', files: [res.uri], dialogTitle: 'Save your file' });
    return;
  }
  const blob = new Blob([text], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  toast('File saved');
}

// ---------------------------------------------------------------- import
function openImportSheet() {
  openSheet(`
    <h2>Import</h2>
    <p class="sub">Bring your accounts in from another app.</p>
    <button class="menu-item" data-act="google">${ICON.google}<span>Google Authenticator<small>Scan the export QR code</small></span></button>
    <button class="menu-item" data-act="file">${ICON.file}<span>From a file<small>PopAuth backup, Aegis or 2FAS (unencrypted), text list of otpauth:// links</small></span></button>
  `, actions({ google: openGoogleHelp, file: () => { closeLayer(); $('import-file').click(); } }));
}

function openGoogleHelp() {
  openSheet(`
    <h2>From Google Authenticator</h2>
    <ol class="steps">
      <li>Open Google Authenticator and tap the menu (⋮ or your profile picture).</li>
      <li>Tap <b>Transfer accounts</b>, then <b>Export accounts</b>.</li>
      <li>Choose the accounts. A QR code appears.</li>
      <li>Scan it here. If there are several codes, scan them one after another.</li>
    </ol>
    <p class="sub">Google blocks screenshots of that screen, so scan it with a second device, or use the camera.</p>
    <button class="btn primary block" data-act="scan">Scan the export QR code</button>
  `, actions({ scan: startScan }));
}

$('import-file').addEventListener('change', async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file) return;
  let text;
  try {
    text = await file.text();
  } catch {
    return toast('Could not read that file');
  }
  let parsed;
  try {
    parsed = parseImportFile(text);
  } catch (ex) {
    return toast(ex.message, 4200);
  }
  if (parsed.encrypted) return openBackupPassword(file.name, text);
  const r = await addMany(parsed.entries);
  toast(`${parsed.source}: ${summary(r, parsed.skipped)}`, 3500);
});

function openBackupPassword(fileName, text) {
  openSheet(`
    <h2>Import backup</h2>
    <p class="sub">Enter the password you used when you exported <b>${esc(fileName)}</b>.</p>
    <form id="import-form" autocomplete="off">
      <label class="field"><span>Backup password</span><input name="p" type="password" required autocomplete="off"></label>
      <p class="error" id="import-error"></p>
      <button class="btn primary block" type="submit" id="import-btn">Import</button>
    </form>
  `, (s) => {
    s.querySelector('#import-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = s.querySelector('#import-error');
      const btn = s.querySelector('#import-btn');
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = 'Decrypting…';
      try {
        const incoming = await importBackup(text, String(new FormData(e.target).get('p')));
        const keys = await addPasskeysFromBackup(incoming.filter(isPk));
        const r = await addMany(incoming.filter((x) => !isPk(x)));
        closeLayer();
        toast(summary(r) + (keys ? `, ${keys} passkey${keys === 1 ? '' : 's'}` : ''), 3200);
      } catch (ex) {
        err.textContent = ex.message;
        btn.disabled = false;
        btn.textContent = 'Import';
      }
    });
  });
}

// ---------------------------------------------------------------- trash
function openTrash() {
  const items = trashed().sort((a, b) => b.deleted - a.deleted);
  openSheet(`
    <h2>Trash</h2>
    <p class="sub">Items are deleted for good after ${TRASH_DAYS} days.</p>
    ${items.length ? items.map((e) => `<div class="trash-row" data-id="${esc(e.id)}">
        <div class="meta"><div class="issuer"><span>${esc(e.issuer || e.account)}</span></div><div class="account">${esc(e.issuer ? e.account : '')}</div></div>
        <button class="btn" data-act="restore">Restore</button>
        <button class="btn danger" data-act="forget">Delete</button>
      </div>`).join('') : '<p class="muted">The trash is empty.</p>'}
    ${items.length ? '<button class="btn danger block" data-act="empty" style="margin-top:14px">Empty trash</button>' : ''}
  `, (s) => {
    s.onclick = async (ev) => {
      const el = ev.target.closest('[data-act]');
      if (!el) return;
      const row = el.closest('.trash-row');
      const entry = row && state.entries.find((x) => x.id === row.dataset.id);
      if (el.dataset.act === 'restore' && entry) entry.deleted = 0;
      else if (el.dataset.act === 'forget' && entry) state.entries = state.entries.filter((x) => x !== entry);
      else if (el.dataset.act === 'empty') state.entries = state.entries.filter((x) => !x.deleted);
      else return;
      await persist();
      renderList();
      openTrash();
    };
  });
}

// ---------------------------------------------------------------- passkeys (Android 14+, handled by the Rust engine)
// Keeps the passkeys on this phone and the copies inside the vault the same. Deleting leaves a marker, so a
// passkey removed on one phone is also removed on the others.
let pkSyncing = false;
async function syncPasskeys() {
  if (!Passkeys || !state.session || pkSyncing) return;
  pkSyncing = true;
  let changed = false;
  try {
    const st = await Passkeys.status();
    if (st.sdk < 34) return;
    const nat = (await Passkeys.exportAll()).items || [];
    const have = new Set(nat.map((r) => r.id));
    const byId = new Map(pkEntries().map((e) => [e.id, e]));
    for (const r of nat) {
      const e = byId.get(r.id);
      if (!e) {
        state.entries.push({ id: r.id, type: 'passkey', passkey: r, added: Date.now(), deleted: 0, pinned: false, tags: [] });
        changed = true;
      } else if (e.deleted) {
        await Passkeys.remove({ id: r.id }); // removed on another phone
        have.delete(r.id);
      }
    }
    const missing = pkEntries().filter((e) => !e.deleted && e.passkey && !have.has(e.id)).map((e) => e.passkey);
    if (missing.length) await Passkeys.importAll({ records: missing });
  } catch {
    // no passkey support here: nothing to do
  } finally {
    pkSyncing = false;
  }
  if (changed) await persist();
}

async function addPasskeysFromBackup(list) {
  const known = new Map(pkEntries().map((e) => [e.id, e]));
  let n = 0;
  for (const e of list) {
    if (!e || e.deleted || !e.passkey || known.has(e.id)) continue;
    state.entries.push({ id: String(e.id), type: 'passkey', passkey: e.passkey, added: Date.now(), deleted: 0, pinned: false, tags: [] });
    n++;
  }
  if (n) {
    await persist();
    await syncPasskeys();
  }
  return n;
}

async function forgetPasskey(id) {
  await Passkeys.remove({ id });
  const e = pkEntries().find((x) => x.id === id);
  if (e) Object.assign(e, { passkey: null, deleted: Date.now() });
  else state.entries.push({ id, type: 'passkey', passkey: null, added: Date.now(), deleted: Date.now(), pinned: false, tags: [] });
  await persist();
}

async function openPasskeys() {
  await syncPasskeys();
  let st = { sdk: 0, engine: false };
  let items = [];
  try {
    st = await Passkeys.status();
    if (st.sdk >= 34) items = (await Passkeys.list()).items || [];
  } catch {}
  const supported = st.sdk >= 34;
  openSheet(`
    <h2>Passkeys</h2>
    <p class="sub">${supported
      ? 'Save passkeys for websites in Chrome and other supported browsers. They stay on this phone, and every use asks for your fingerprint or screen lock.'
      : 'Passkeys need Android 14 or newer.'}</p>
    ${supported && !st.engine ? '<p class="warn">The passkey engine is missing from this build. Install the latest PopAuth.apk.</p>' : ''}
    ${supported ? `<button class="btn primary block" data-act="enable">Turn on PopAuth for passkeys</button>
      <p class="sub" style="margin-top:10px">Android opens its settings. Choose <b>PopAuth</b> in the list of passkey and password services.</p>
      <p class="sub">Passkeys are saved in your encrypted vault, so they sync to your account and are included in encrypted backups. Keep another way to sign in to each site anyway.</p>
      <button class="btn block" data-act="qr" style="margin-top:6px">Scan a sign-in QR code</button>
      <h2 style="margin-top:18px">Saved on this phone</h2>` : ''}
    ${supported ? (items.length ? items.map((m) => `<div class="trash-row" data-id="${esc(m.id)}">
        <div class="meta"><div class="issuer"><span>${esc(m.rpName || m.rpId)}</span></div>
        <div class="account">${esc(m.userName || m.displayName || '')}${m.created ? ' · ' + esc(new Date(m.created).toLocaleDateString()) : ''}</div></div>
        <button class="btn danger" data-act="del">Delete</button></div>`).join('')
      : '<p class="muted">No passkeys yet. When a site offers to create a passkey, choose PopAuth.</p>') : ''}
  `, (s) => {
    s.onclick = (ev) => {
      const el = ev.target.closest('[data-act]');
      if (!el) return;
      if (el.dataset.act === 'qr') startScan();
      if (el.dataset.act === 'enable') Passkeys.openSettings().catch(() => toast('Could not open Android settings'));
      if (el.dataset.act === 'del') {
        const m = items.find((x) => x.id === el.closest('.trash-row').dataset.id);
        if (m) openPasskeyDelete(m);
      }
    };
  });
}

function openPasskeyDelete(m) {
  openSheet(`
    <h2>Delete this passkey?</h2>
    <p class="sub">${esc(m.rpName || m.rpId)}${m.userName ? ' (' + esc(m.userName) + ')' : ''}. You will not be able to sign in with it again. Make sure you have another way to sign in to this site.</p>
    <div class="row">
      <button class="btn" data-act="cancel">Cancel</button>
      <button class="btn danger" data-act="confirm">Delete</button>
    </div>
  `, actions({
    cancel: openPasskeys,
    confirm: async () => {
      try { await forgetPasskey(m.id); toast('Passkey deleted'); } catch { toast('Could not delete it'); }
      openPasskeys();
    },
  }));
}

// ---------------------------------------------------------------- change password
function openChangePassword() {
  openSheet(`
    <h2>Change password</h2>
    <form id="pw-form" autocomplete="off">
      <label class="field"><span>Current password</span><input name="cur" type="password" required autocomplete="current-password"></label>
      <label class="field"><span>New password</span><input name="n1" type="password" minlength="8" required autocomplete="new-password"></label>
      <label class="field"><span>Confirm new password</span><input name="n2" type="password" minlength="8" required autocomplete="new-password"></label>
      <p class="error" id="pw-error"></p>
      <button class="btn primary block" type="submit" id="pw-btn">Change password</button>
    </form>
  `, (s) => {
    s.querySelector('#pw-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const err = s.querySelector('#pw-error');
      const btn = s.querySelector('#pw-btn');
      err.textContent = '';
      if (f.get('n1') !== f.get('n2')) return (err.textContent = 'New passwords do not match.');
      btn.disabled = true;
      btn.textContent = 'Working…';
      try {
        await unlockVaultV2(String(f.get('cur')), getRecord());
        const { record, session } = await setPasswordV2(state.session, String(f.get('n1')), state.entries);
        localStorage.setItem(VAULT_KEY, JSON.stringify(record));
        state.session = session;
        queueSync();
        if (settings.bio && Bio) {
          try { await Bio.setCredentials({ username: 'vault', password: String(f.get('n1')), server: BIO_SERVER }); } catch {}
        }
        closeLayer();
        toast('Password changed');
      } catch (ex) {
        err.textContent = ex.message;
        btn.disabled = false;
        btn.textContent = 'Change password';
      }
    });
  });
}

// ---------------------------------------------------------------- auto-lock
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (!state.session) return;
    hiddenAt = Date.now();
    if (settings.autoLock === 0) lockNow();
  } else if (state.session) {
    queueSync();
    syncPasskeys();
    if (hiddenAt && settings.autoLock > 0 && Date.now() - hiddenAt > settings.autoLock * 1000) lockNow();
  } else if (!$('screen-lock').classList.contains('hidden') && settings.bio) {
    tryBio();
  }
});

// ---------------------------------------------------------------- account (email code or Google) + recovery code
let accCtx = null;
let accEmail = '';
const googlePlugin = () => (isNative ? cap.Plugins?.PopGoogle : null);

function showAccount({ legacy, onDone, notice = '' }) {
  accCtx = { legacy, onDone };
  show('screen-account');
  $('form-email').classList.remove('hidden');
  $('form-code').classList.add('hidden');
  $('email-error').textContent = notice;
  $('code-error').textContent = '';
  $('acc-offline').classList.add('hidden');
  $('acc-title').textContent = legacy ? 'One more step' : 'Welcome to PopAuth';
  $('acc-sub').textContent = legacy
    ? 'PopAuth now has an account so your codes can be restored on a new phone. Your codes stay end-to-end encrypted. Sign in or create an account with your email.'
    : 'Sign in or create your account with your email. We send you a 6-digit code, there is no account password to remember.';
  $('google-btn').classList.toggle('hidden', !(GOOGLE_CLIENT_ID && googlePlugin()));
  setTimeout(() => $('acc-email').focus(), 50);
}

function offerOffline(err) {
  // Only people who already have codes on this phone may skip when there is no connection, so they are never locked out
  if (err.offline && accCtx?.legacy && state.session) {
    const b = $('acc-offline');
    b.classList.remove('hidden');
    b.onclick = () => enterMain();
  }
}

async function sendCode() {
  const err = $('email-error');
  err.textContent = '';
  accEmail = $('acc-email').value.trim();
  const btn = $('email-btn');
  btn.disabled = true;
  btn.textContent = 'Sending…';
  try {
    await api.requestCode(accEmail);
    $('form-email').classList.add('hidden');
    $('form-code').classList.remove('hidden');
    $('code-label').textContent = `6-digit code sent to ${accEmail}`;
    $('acc-code').value = '';
    $('code-error').textContent = '';
    setTimeout(() => $('acc-code').focus(), 50);
  } catch (ex) {
    err.textContent = ex.message;
    offerOffline(ex);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Continue with email';
  }
}
$('form-email').addEventListener('submit', (e) => { e.preventDefault(); sendCode(); });
$('code-back').addEventListener('click', () => showAccount(accCtx));
$('code-resend').addEventListener('click', async () => {
  const err = $('code-error');
  try {
    await api.requestCode(accEmail);
    err.textContent = '';
    toast('New code sent');
  } catch (ex) {
    err.textContent = ex.message;
  }
});

async function finishLogin(res) {
  setAccount({ email: res.email || accEmail, token: res.token });
  let rev = 0;
  try { rev = (await api.me()).rev || 0; } catch {}
  localStorage.setItem(REV_KEY, String(rev));
  accCtx.onDone({ hasVault: res.hasVault, rev });
}

$('form-code').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('code-error');
  const btn = $('code-btn');
  err.textContent = '';
  btn.disabled = true;
  btn.textContent = 'Checking…';
  try {
    await finishLogin(await api.verify(accEmail, $('acc-code').value));
  } catch (ex) {
    err.textContent = ex.message;
    offerOffline(ex);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Verify';
  }
});

$('google-btn').addEventListener('click', async () => {
  const err = $('email-error');
  err.textContent = '';
  try {
    const { idToken } = await googlePlugin().signIn({ clientId: GOOGLE_CLIENT_ID });
    const res = await api.google(idToken);
    accEmail = res.email || '';
    await finishLogin(res);
  } catch (ex) {
    err.textContent = ex.message && !/cancel/i.test(ex.message) ? ex.message : '';
    offerOffline(ex);
  }
});

// What happens right after sign-in
async function afterAccount({ hasVault }) {
  if (!state.session) return hasVault ? pullOrSetup() : show('screen-setup'); // fresh phone: take the cloud vault, or make a new one
  if (hasVault) {
    // This phone has codes and the account already has a cloud vault
    const useCloud = confirm('This account already has codes saved online.\n\nOK = replace the codes on this phone with the online copy.\nCancel = keep this phone\'s codes and replace the online copy.');
    if (useCloud) {
      try {
        const r = await api.getVault();
        localStorage.setItem('popauth.vault.bak', localStorage.getItem(VAULT_KEY) || '');
        localStorage.setItem(VAULT_KEY, JSON.stringify(r.record));
        localStorage.setItem(REV_KEY, String(r.rev));
        lockNow();
        return;
      } catch (ex) {
        toast(ex.message);
      }
    }
  }
  enterMain();
}

async function pullOrSetup() {
  try {
    const r = await api.getVault();
    localStorage.setItem(VAULT_KEY, JSON.stringify(r.record));
    localStorage.setItem(REV_KEY, String(r.rev));
    showLock();
  } catch (ex) {
    if (ex.status === 404) return show('screen-setup');
    if (ex.status === 401) { clearAccount(); return showAccount({ legacy: false, onDone: afterAccount, notice: 'Please sign in again' }); }
    showAccount({ legacy: false, onDone: afterAccount, notice: ex.message });
  }
}

let recoveryDone = null;
function showRecovery(code, onDone) {
  show('screen-recovery');
  recoveryDone = onDone;
  $('rec-code').textContent = code;
  $('rec-ok').checked = false;
  $('rec-done').disabled = true;
}
$('rec-ok').addEventListener('change', () => { $('rec-done').disabled = !$('rec-ok').checked; });
$('rec-copy').addEventListener('click', async () => { await copyText($('rec-code').textContent); toast('Copied. Paste it somewhere safe'); });
$('rec-share').addEventListener('click', () => deliverFile('popauth-recovery-code.txt', `PopAuth recovery code\n\n${$('rec-code').textContent}\n\nKeep this private. Anyone with it and your encrypted data can open your codes.\n`, 'text/plain').catch(() => {}));
$('rec-done').addEventListener('click', async () => {
  const fn = recoveryDone;
  recoveryDone = null;
  if (fn) await fn();
});

// ---------------------------------------------------------------- forgot password (recovery code)
$('forgot-btn').addEventListener('click', () => {
  const rec = getRecord();
  if (rec?.v !== 2) {
    return openSheet(`<h2>Forgot password?</h2><p class="sub">Your vault is from an older version and has no recovery code yet. It gets one the first time you unlock it. Without the password, restore from an encrypted backup instead.</p>`);
  }
  openSheet(`
    <h2>Reset with recovery code</h2>
    <p class="sub">Enter the recovery code you saved when you made your account, then choose a new password. Your codes stay as they are.</p>
    <form id="rec-form" autocomplete="off">
      <label class="field"><span>Recovery code</span><input name="code" class="mono" required autocapitalize="characters" autocomplete="off" placeholder="XXXX-XXXX-XXXX-…"></label>
      <label class="field"><span>New password</span><input name="n1" type="password" minlength="8" required autocomplete="new-password"></label>
      <label class="field"><span>Confirm new password</span><input name="n2" type="password" minlength="8" required autocomplete="new-password"></label>
      <p class="error" id="rec-error"></p>
      <button class="btn primary block" type="submit" id="rec-go">Reset password</button>
    </form>
  `, (sh) => {
    sh.querySelector('#rec-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const err = sh.querySelector('#rec-error');
      const btn = sh.querySelector('#rec-go');
      err.textContent = '';
      if (f.get('n1') !== f.get('n2')) return (err.textContent = 'New passwords do not match.');
      btn.disabled = true;
      btn.textContent = 'Working…';
      try {
        const opened = await unlockWithRecovery(String(f.get('code')), rec);
        const { record, session } = await setPasswordV2(opened.session, String(f.get('n1')), opened.entries);
        localStorage.setItem(VAULT_KEY, JSON.stringify(record));
        if (settings.bio && Bio) {
          try { await Bio.setCredentials({ username: 'vault', password: String(f.get('n1')), server: BIO_SERVER }); } catch {}
        }
        clearFails();
        Object.assign(state, { entries: prepareEntries(opened.entries), session, upgrade: null });
        closeLayer();
        toast('Password reset');
        afterUnlock();
      } catch (ex) {
        err.textContent = ex.message;
        btn.disabled = false;
        btn.textContent = 'Reset password';
      }
    });
  });
});

// ---------------------------------------------------------------- sync of the encrypted vault
let syncing = false;
let syncAgain = false;
const SYNCED_KEY = 'popauth.synced';

function queueSync() {
  if (!getAccount()?.token || !state.session) return;
  if (syncing) { syncAgain = true; return; }
  syncNow();
}

async function syncNow() {
  syncing = true;
  try {
    for (let i = 0; i < 5; i++) {
      syncAgain = false;
      if (!state.session) break;
      try {
        const r = await api.putVault(getRecord(), Number(localStorage.getItem(REV_KEY) || 0));
        localStorage.setItem(REV_KEY, String(r.rev));
        localStorage.setItem(SYNCED_KEY, String(Date.now()));
      } catch (ex) {
        if (ex.status === 409 && ex.data?.record) {
          try {
            await mergeRemote(ex.data.record, ex.data.rev);
          } catch {
            break; // the person chose to stop syncing for now
          }
          syncAgain = true;
        } else if (ex.status === 401) {
          clearAccount();
          toast('Please sign in again next time you open PopAuth', 3500);
          break;
        } else break; // offline etc: we try again on the next change or when the app comes back
      }
      if (!syncAgain) break;
    }
  } finally {
    syncing = false;
  }
  syncPasskeys(); // passkeys that arrived from another phone
}

// Another device changed the vault: add what it has and we do not, then try again
async function mergeRemote(remote, rev) {
  try {
    const res = await reopenV2(state.session, remote);
    const have = new Set(state.entries.map((e) => e.id));
    const remoteList = prepareEntries(res.entries);
    for (const r of remoteList) {
      const mine = state.entries.find((e) => e.id === r.id);
      if (mine && isPk(r) && r.deleted && !mine.deleted) Object.assign(mine, r); // a passkey deleted elsewhere stays deleted
    }
    state.entries = [...state.entries, ...remoteList.filter((e) => !have.has(e.id))];
    state.session = res.session; // takes over a password change made on the other device
    localStorage.setItem(VAULT_KEY, JSON.stringify(await saveVaultV2(state.session, state.entries)));
    localStorage.setItem(REV_KEY, String(rev));
    if (!$('screen-main').classList.contains('hidden')) renderList();
  } catch {
    // The online copy belongs to a different vault (made on another phone before they were linked)
    if (confirm('The online copy of your codes is a different vault from the one on this phone.\n\nOK = replace the online copy with this phone\'s codes.\nCancel = stop syncing for now.')) {
      localStorage.setItem(REV_KEY, String(rev));
    } else {
      syncAgain = false;
      throw Object.assign(new Error('stopped'), { stop: true });
    }
  }
}

window.addEventListener('online', queueSync);

// ---------------------------------------------------------------- account sheet
function openAccount() {
  const acc = getAccount();
  const last = Number(localStorage.getItem(SYNCED_KEY) || 0);
  openSheet(`
    <h2>Account</h2>
    <p class="sub">${esc(acc?.email || 'Not signed in')}</p>
    <p class="sub">${last ? 'Last synced ' + esc(new Date(last).toLocaleString()) : 'Not synced yet'}. Your codes are encrypted on this phone before they are uploaded. We can not read them.</p>
    <button class="menu-item" data-act="sync">${ICON.restore}<span>Sync now</span></button>
    <button class="menu-item" data-act="recovery">${ICON.key}<span>New recovery code<small>The old code stops working</small></span></button>
    <button class="menu-item" data-act="out">${ICON.lock}<span>Sign out<small>Locks the app. Sign in again to keep syncing</small></span></button>
    <button class="menu-item danger" data-act="del">${ICON.trash}<span>Delete account<small>Removes the online copy. Codes on this phone stay</small></span></button>
  `, actions({
    sync: async () => { await syncNow(); openAccount(); },
    recovery: async () => {
      const made = await newRecoveryV2(state.session, state.entries);
      closeLayer();
      showRecovery(made.recoveryCode, async () => {
        state.session = made.session;
        localStorage.setItem(VAULT_KEY, JSON.stringify(made.record));
        queueSync();
        enterMain();
      });
    },
    out: async () => {
      try { await api.logout(); } catch {}
      clearAccount();
      lockNow();
    },
    del: () => openSheet(`
      <h2>Delete your account?</h2>
      <p class="sub">The online copy of your codes and your email are removed for good. The codes on this phone stay, and you will sign in again to keep using PopAuth.</p>
      <div class="row"><button class="btn" data-act="no">Cancel</button><button class="btn danger" data-act="yes">Delete</button></div>
    `, actions({
      no: openAccount,
      yes: async () => {
        try {
          await api.deleteAccount();
          clearAccount();
          localStorage.removeItem(REV_KEY);
          lockNow();
          toast('Account deleted');
        } catch (ex) { toast(ex.message); }
      },
    })),
  }));
}

boot();
