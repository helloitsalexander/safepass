// SafePass vault app: runs as the iPhone web app and as the extension's full vault page on the Mac.
import { Vault, SCHEMA, newItem } from './vault.js';
import { icon } from './icons.js';
import { codeFor } from './totp.js';
import { generate, DEFAULT_GEN } from './generator.js';
import { strength, healthReport, pwnedCount } from './health.js';
import { csvToItems, itemsToCSV, hostOf } from './csv.js';
import { b64, unb64, uid } from './crypto.js';
import { isExtension, session } from './platform.js';
import { esc, toast, copyText, avatar, subtitle, meter, modal, confirmDlg, promptDlg, downloadFile, shareOrDownload, pickFiles, stamp, fmtDate, fmtSize, onMac } from './ui.js';

const VERSION = '1.0.0';
const MAX_FILE = 5 * 1024 * 1024;
const SECRET_KEYS = new Set(['password', 'cvc', 'pin', 'number', 'totp', 'idNumber']);
const vault = new Vault();
const root = document.getElementById('app');

const S = {
  view: 'vault', filter: 'all', q: '', sel: null, edit: null,
  reveal: new Set(), menu: false, gen: loadGen(), genValue: '',
  syncNote: null, breach: null, setupMeter: null,
};

function loadGen() {
  try { return { ...structuredClone(DEFAULT_GEN), ...JSON.parse(localStorage.getItem('sp_gen')) }; } catch { return structuredClone(DEFAULT_GEN); }
}
const saveGen = () => localStorage.setItem('sp_gen', JSON.stringify(S.gen));

// ---------------------------------------------------------------- rendering
function render() {
  if (S.edit) captureEdit();
  const keep = ['#list', '#detail', '#page'].map((sel) => [sel, root.querySelector(sel)?.scrollTop || 0]);
  const prevView = root.dataset.view;
  const viewKey = !vault.exists ? 'setup' : !vault.unlocked ? 'lock' : 'main';
  root.innerHTML = viewKey === 'setup' ? setupView() : viewKey === 'lock' ? lockView() : mainView();
  root.dataset.view = viewKey;
  if (prevView === viewKey) for (const [sel, top] of keep) { const el = root.querySelector(sel); if (el) el.scrollTop = top; }
  root.querySelector('[data-autofocus]')?.focus();
  tickTotp();
}

function setupView() {
  return `<div class="gate">
    <img class="gate-logo" src="logo.svg" alt="">
    <h1>Welcome to SafePass</h1>
    <p class="muted">Your passwords stay on this device, encrypted with your master password. Nothing is uploaded anywhere.</p>
    <form class="card gate-card" data-form="setup">
      <h2>Create your vault</h2>
      <input type="text" name="username" value="SafePass" autocomplete="username" hidden>
      <label class="lbl">Master password
        <input class="input" type="password" name="pw" autocomplete="new-password" minlength="10" required data-on="setupMeter" data-autofocus>
      </label>
      <div class="meter-row" id="setupMeter">${meter(strength(''))}</div>
      <label class="lbl">Repeat master password
        <input class="input" type="password" name="pw2" autocomplete="new-password" required>
      </label>
      <label class="check"><input type="checkbox" name="ok" required> I understand SafePass can't recover a forgotten master password.</label>
      <button class="btn primary wide" type="submit">Create vault</button>
      <p class="tip">Tip: a passphrase of 4–5 random words, like <em>Tiger-Mango-Violin-Harbor</em>, is strong and easy to remember.</p>
    </form>
    <div class="card gate-card">
      <h2>Already use SafePass on another device?</h2>
      <p class="muted">Send a sync file from your other device (Sync → Send), then pick it here. It also restores a backup.</p>
      <button class="btn wide" data-act="setupFromFile">${icon('download')} Set up from a sync file</button>
    </div>
  </div>`;
}

function lockView() {
  return `<div class="gate">
    <img class="gate-logo" src="logo.svg" alt="">
    <h1>SafePass is locked</h1>
    <form class="card gate-card" data-form="unlock">
      <input type="text" name="username" value="SafePass" autocomplete="username" hidden>
      <label class="lbl">Master password
        <input class="input" type="password" name="pw" autocomplete="current-password" required data-autofocus>
      </label>
      <p class="err" id="unlockErr" hidden></p>
      <button class="btn primary wide" type="submit">${icon('lock')} Unlock</button>
    </form>
    <button class="linkish" data-act="eraseFromLock">Forgot your master password?</button>
  </div>`;
}

function mainView() {
  const detailOpen = S.view === 'vault' && (S.sel || S.edit);
  return `<div class="shell ${S.menu ? 'menu-open' : ''} ${detailOpen ? 'show-detail' : ''}">
    <aside class="side" id="side">${sideView()}</aside>
    <div class="scrim" data-act="closeMenu"></div>
    <main class="main">${S.view === 'vault' ? vaultView() : pageWrap()}</main>
  </div>`;
}

function counts() {
  const live = vault.items.filter((i) => !i.deletedAt);
  const c = { all: live.length, fav: live.filter((i) => i.favorite).length, trash: vault.items.length - live.length, totp: live.filter((i) => i.fields?.totp).length };
  for (const t of Object.keys(SCHEMA)) c[t] = live.filter((i) => i.type === t).length;
  for (const f of vault.folders) c['folder:' + f.id] = live.filter((i) => i.folder === f.id).length;
  return c;
}

function sideView() {
  const c = counts();
  const isF = (f) => S.view === 'vault' && S.filter === f;
  const nav = (attrs, ic, label, count, active) =>
    `<button class="nav ${active ? 'active' : ''}" ${attrs}>${icon(ic)}<span>${esc(label)}</span>${count != null ? `<em>${count}</em>` : ''}</button>`;
  const f = (key, ic, label) => nav(`data-act="filter" data-f="${key}"`, ic, label, c[key], isF(key));
  const v = (view, ic, label, count) => nav(`data-act="go" data-view="${view}"`, ic, label, count, S.view === view);
  return `<div class="brand"><img src="logo.svg" alt=""><span>SafePass</span></div>
    <nav class="nav-list">
      ${f('all', 'grid', 'All items')}${f('fav', 'star', 'Favorites')}
      ${f('login', 'key', 'Passwords')}${f('card', 'card', 'Credit cards')}${f('note', 'note', 'Secure notes')}${f('identity', 'person', 'Personal info')}
      <div class="nav-head">Folders <button class="mini" data-act="newFolder" title="New folder" aria-label="New folder">${icon('plus')}</button></div>
      ${vault.folders.map((fo) => nav(`data-act="filter" data-f="folder:${fo.id}"`, 'folder', fo.name, c['folder:' + fo.id], isF('folder:' + fo.id))).join('') || '<p class="nav-empty">No folders yet</p>'}
      <div class="nav-head">Tools</div>
      ${v('authenticator', 'clock', 'Authenticator', c.totp)}${v('health', 'heart', 'Password health')}${v('generator', 'wand', 'Generator')}
      ${f('trash', 'trash', 'Trash')}
    </nav>
    <div class="side-foot">
      ${v('sync', 'sync', 'Sync')}${v('settings', 'gear', 'Settings')}
      <button class="nav" data-act="lock">${icon('lock')}<span>Lock</span></button>
    </div>`;
}

function topbar(title, { add = false } = {}) {
  return `<header class="topbar">
    <button class="icon-btn only-mobile" data-act="openMenu" aria-label="Menu">${icon('menu')}</button>
    <h1>${esc(title)}</h1><div class="grow"></div>
    ${add ? `<button class="icon-btn accent" data-act="newItem" title="New item" aria-label="New item">${icon('plus')}</button>` : ''}
    ${S.view !== 'sync' ? `<button class="btn sync-btn" data-act="go" data-view="sync">${icon('sync')}<span>Sync</span></button>` : ''}
  </header>`;
}

function filterTitle() {
  if (S.filter === 'all') return 'All items';
  if (S.filter === 'fav') return 'Favorites';
  if (S.filter === 'trash') return 'Trash';
  if (SCHEMA[S.filter]) return SCHEMA[S.filter].plural;
  return vault.folders.find((f) => 'folder:' + f.id === S.filter)?.name || 'Folder';
}

function visibleItems() {
  const q = S.q.trim().toLowerCase();
  let list = vault.items.filter((i) => (S.filter === 'trash' ? i.deletedAt : !i.deletedAt));
  if (S.filter === 'fav') list = list.filter((i) => i.favorite);
  else if (SCHEMA[S.filter]) list = list.filter((i) => i.type === S.filter);
  else if (S.filter.startsWith('folder:')) list = list.filter((i) => i.folder === S.filter.slice(7));
  if (q) {
    list = list.filter((i) => [
      i.title, i.notes, SCHEMA[i.type].label,
      ...Object.entries(i.fields || {}).filter(([k]) => !SECRET_KEYS.has(k)).map(([, val]) => val),
      ...(i.custom || []).filter((c) => !c.hidden).map((c) => c.label + ' ' + c.value),
    ].join(' ').toLowerCase().includes(q));
  }
  return list.sort((a, b) => (a.title || '').localeCompare(b.title || '', undefined, { sensitivity: 'base' }));
}

function vaultView() {
  return `<section class="listcol">
      ${topbar(filterTitle(), { add: S.filter !== 'trash' })}
      <div class="searchbar">${icon('search')}<input class="search" type="search" placeholder="Search" value="${esc(S.q)}" data-on="search" aria-label="Search"></div>
      ${S.filter === 'trash' && visibleItems().length ? `<div class="trashbar"><span class="muted">Items in Trash stay until you delete them.</span><button class="btn small danger" data-act="emptyTrash">Empty trash</button></div>` : ''}
      <div class="list" id="list">${listView()}</div>
    </section>
    <section class="detailcol" id="detail">${S.edit ? editView() : detailView()}</section>`;
}

function listView() {
  const items = visibleItems();
  if (!items.length) {
    if (S.q) return `<div class="empty">No matches for “${esc(S.q)}”.</div>`;
    if (S.filter === 'trash') return `<div class="empty">${icon('trash')}<p>Trash is empty.</p></div>`;
    return `<div class="empty">${icon('shield')}<p>Nothing here yet.</p><button class="btn primary" data-act="newItem">${icon('plus')} Add an item</button>
      ${S.filter === 'all' ? `<button class="btn" data-act="importCSV">${icon('upload')} Import from NordPass or a browser (CSV)</button>` : ''}</div>`;
  }
  return items.map((it) => `<button class="row ${S.sel === it.id ? 'active' : ''}" data-act="select" data-id="${it.id}">
      ${avatar(it)}<span class="row-text"><b>${esc(it.title || 'Untitled')}</b><small>${esc(subtitle(it) || SCHEMA[it.type].label)}</small></span>
      ${it.favorite ? `<span class="row-star">${icon('starFill')}</span>` : ''}
    </button>`).join('');
}

function fieldRow(label, value, { secret = false, key = '', link = null, extra = '', mono = false } = {}) {
  if (!value) return '';
  const shown = !secret || S.reveal.has(key);
  const display = shown ? (key === 'f:number' ? value.replace(/\s/g, '').replace(/(.{4})/g, '$1 ').trim() : value) : '••••••••••••';
  return `<div class="field"><label>${esc(label)}</label>
    <div class="fv"><span class="val ${secret || mono ? 'mono' : ''}">${esc(display)}</span>
      ${link ? `<a class="icon-btn" href="${esc(link)}" target="_blank" rel="noopener noreferrer" title="Open website" aria-label="Open website">${icon('external')}</a>` : ''}
      ${secret ? `<button class="icon-btn" data-act="reveal" data-k="${key}" title="${shown ? 'Hide' : 'Show'}" aria-label="${shown ? 'Hide' : 'Show'}">${icon(shown ? 'eyeOff' : 'eye')}</button>` : ''}
      <button class="icon-btn" data-act="copy" data-k="${key}" data-label="${esc(label)}" title="Copy" aria-label="Copy ${esc(label)}">${icon('copy')}</button>
    </div>${extra}</div>`;
}

function detailHeader(title, actions = '') {
  return `<header class="topbar detail-top"><button class="icon-btn only-mobile" data-act="back" aria-label="Back">${icon('back')}</button><h1>${esc(title)}</h1><div class="grow"></div>${actions}</header>`;
}

function detailView() {
  const it = S.sel && vault.get(S.sel);
  if (!it) return `<div class="placeholder"><img src="logo.svg" alt=""><p>Select an item to see its details.</p></div>`;
  const f = it.fields || {};
  const folder = vault.folders.find((x) => x.id === it.folder);
  const trashed = !!it.deletedAt;
  const actions = trashed
    ? `<button class="btn small" data-act="restore">${icon('refresh')} Restore</button><button class="btn small danger" data-act="purge">${icon('trash')} Delete forever</button>`
    : `<button class="icon-btn ${it.favorite ? 'fav' : ''}" data-act="fav" title="Favorite" aria-label="Favorite">${icon(it.favorite ? 'starFill' : 'star')}</button>
       <button class="icon-btn" data-act="edit" title="Edit" aria-label="Edit">${icon('edit')}</button>
       <button class="icon-btn" data-act="trash" title="Move to trash" aria-label="Move to trash">${icon('trash')}</button>`;
  let warnings = '';
  if (it.type === 'login' && f.password && !trashed) {
    const rep = healthReport(vault.items);
    const w = [];
    if (it.breach?.count > 0) w.push(`Found in ${it.breach.count.toLocaleString()} data breaches. Change it now.`);
    if (rep.reused.some((x) => x.id === it.id)) w.push(`Also used in ${rep.reused.filter((x) => x.fields.password === f.password).length - 1} other item(s).`);
    if (strength(f.password).score <= 1) w.push('This password is weak.');
    warnings = w.map((t) => `<div class="warn">${icon('alert')}<span>${esc(t)}</span></div>`).join('');
  }
  const urlHref = f.url ? (/^https?:\/\//i.test(f.url) ? f.url : 'https://' + f.url) : null;
  return `${detailHeader(SCHEMA[it.type].label, actions)}
    <div class="detail" >
      <div class="detail-head">${avatar(it)}<div><h2>${esc(it.title || 'Untitled')}</h2><p class="muted">${esc(SCHEMA[it.type].label)}${folder ? ' · ' + esc(folder.name) : ''}${trashed ? ' · in Trash' : ''}</p></div></div>
      ${warnings}
      <div class="card fields">
        ${SCHEMA[it.type].fields.map(([k, label, kind]) => {
          if (k === 'totp') return f.totp ? `<div class="field"><label>One-time code (2FA)</label><div class="fv"><span class="val mono totp" data-totp="${it.id}">··· ···</span><span class="ring" data-ring="${it.id}"></span><button class="icon-btn" data-act="copyTotp" data-id="${it.id}" title="Copy code" aria-label="Copy code">${icon('copy')}</button></div></div>` : '';
          const extra = k === 'password' ? `<div class="meter-row">${meter(strength(f.password))}</div>` : '';
          return fieldRow(label, f[k], { secret: kind === 'password' || kind === 'secret', key: 'f:' + k, link: k === 'url' ? urlHref : null, extra });
        }).join('')}
        ${(it.custom || []).map((c, i) => fieldRow(c.label || 'Custom field', c.value, { secret: c.hidden, key: 'c:' + i })).join('')}
      </div>
      ${it.notes ? `<div class="card"><label class="cap">Notes</label><div class="notes">${esc(it.notes)}</div></div>` : ''}
      ${(it.attachments || []).length ? `<div class="card"><label class="cap">Files</label>${it.attachments.map((a) => `<button class="file-row" data-act="openFile" data-id="${a.id}">${icon('clip')}<span>${esc(a.name)}</span><small>${fmtSize(a.size)}</small>${icon('download')}</button>`).join('')}</div>` : ''}
      ${(it.passwordHistory || []).length ? `<details class="card"><summary>${icon('history')} Password history (${it.passwordHistory.length})</summary>
          ${it.passwordHistory.map((h, i) => fieldRow(fmtDate(h.changedAt), h.password, { secret: true, key: 'h:' + i })).join('')}</details>` : ''}
      <p class="meta">Created ${fmtDate(it.createdAt)} · Modified ${fmtDate(it.updatedAt)}</p>
    </div>`;
}

function editView() {
  const it = S.edit;
  const isNew = !vault.get(it.id);
  const input = (k, label, kind) => {
    const val = esc(it.fields[k] ?? '');
    if (k === 'password') {
      return `<label class="lbl">${label}<span class="pw-wrap">
          <input class="input mono" type="password" name="f_password" value="${val}" autocomplete="off" autocapitalize="off" spellcheck="false" data-on="editMeter">
          <button type="button" class="icon-btn" data-act="toggleInput" title="Show" aria-label="Show password">${icon('eye')}</button>
          <button type="button" class="icon-btn accent" data-act="genFill" title="Generate a strong password" aria-label="Generate password">${icon('wand')}</button></span></label>
        <div class="meter-row" id="editMeter">${meter(strength(it.fields.password))}</div>`;
    }
    if (k === 'totp') {
      return `<label class="lbl">${label}<input class="input mono" name="f_totp" value="${val}" placeholder="Setup key or otpauth:// link" autocomplete="off" autocapitalize="off" spellcheck="false">
        <small class="hint">When a website shows a QR code to turn on two-factor login, choose “can't scan?” and paste the key here.</small></label>`;
    }
    const type = kind === 'secret' ? 'password' : kind === 'url' ? 'text' : kind;
    const mode = k === 'number' || k === 'cvc' || k === 'pin' ? 'inputmode="numeric"' : '';
    return `<label class="lbl">${label}<input class="input ${kind === 'secret' ? 'mono' : ''}" type="${type}" name="f_${k}" value="${val}" ${mode} autocomplete="off" autocapitalize="off" spellcheck="false" ${kind === 'url' ? 'placeholder="example.com"' : ''}></label>`;
  };
  return `${detailHeader(isNew ? 'New ' + SCHEMA[it.type].label.toLowerCase() : 'Edit', `<button class="btn small" data-act="cancelEdit">Cancel</button><button class="btn small primary" data-act="saveEdit">Save</button>`)}
    <form class="detail editor" data-form="item">
      <label class="lbl">Title<input class="input" name="title" value="${esc(it.title)}" placeholder="${it.type === 'login' ? 'e.g. Amazon' : 'Title'}" data-autofocus></label>
      <label class="lbl">Folder<select class="input" name="folder"><option value="">No folder</option>${vault.folders.map((f) => `<option value="${f.id}" ${it.folder === f.id ? 'selected' : ''}>${esc(f.name)}</option>`).join('')}</select></label>
      ${SCHEMA[it.type].fields.map(([k, label, kind]) => input(k, label, kind)).join('')}
      <div class="sub-head">Custom fields <button type="button" class="btn small" data-act="addCustom">${icon('plus')} Add field</button></div>
      ${it.custom.map((c, i) => `<div class="custom-row">
          <input class="input" name="cl_${i}" value="${esc(c.label)}" placeholder="Label">
          <input class="input ${c.hidden ? 'mono' : ''}" type="${c.hidden ? 'password' : 'text'}" name="cv_${i}" value="${esc(c.value)}" placeholder="Value" autocomplete="off">
          <label class="check small"><input type="checkbox" name="ch_${i}" ${c.hidden ? 'checked' : ''}> Hidden</label>
          <button type="button" class="icon-btn" data-act="removeCustom" data-i="${i}" aria-label="Remove field">${icon('x')}</button></div>`).join('')}
      <label class="lbl">Notes<textarea class="input" name="notes" rows="5">${esc(it.notes)}</textarea></label>
      <div class="sub-head">Files <button type="button" class="btn small" data-act="addFile">${icon('clip')} Attach</button></div>
      ${it.attachments.map((a, i) => `<div class="file-row">${icon('clip')}<span>${esc(a.name)}</span><small>${fmtSize(a.size)}</small><button type="button" class="icon-btn" data-act="removeFile" data-i="${i}" aria-label="Remove file">${icon('x')}</button></div>`).join('') || '<p class="hint">Up to 5 MB per file. Files are encrypted inside your vault.</p>'}
      <button class="btn primary wide" type="submit">Save</button>
    </form>`;
}

function captureEdit() {
  const form = root.querySelector('form[data-form=item]');
  const it = S.edit;
  if (!form || !it) return;
  const fd = new FormData(form);
  it.title = fd.get('title') ?? it.title;
  it.folder = fd.get('folder') ?? it.folder;
  for (const [k] of SCHEMA[it.type].fields) if (fd.has('f_' + k)) it.fields[k] = fd.get('f_' + k);
  it.notes = fd.get('notes') ?? it.notes;
  it.custom = it.custom.map((c, i) => ({
    label: fd.get('cl_' + i) ?? c.label,
    value: fd.get('cv_' + i) ?? c.value,
    hidden: form.querySelector(`[name="ch_${i}"]`) ? fd.has('ch_' + i) : c.hidden,
  }));
}

// ---------------------------------------------------------------- tool pages
const PAGES = {
  authenticator: ['Authenticator', authenticatorView],
  health: ['Password health', healthView],
  generator: ['Generator', generatorView],
  sync: ['Sync', syncView],
  settings: ['Settings', settingsView],
};

function pageWrap() {
  const [title, fn] = PAGES[S.view];
  return `<div class="page">${topbar(title)}<div class="page-body" id="page">${fn()}</div></div>`;
}

function authenticatorView() {
  const list = vault.items.filter((i) => !i.deletedAt && i.fields?.totp).sort((a, b) => a.title.localeCompare(b.title));
  if (!list.length) {
    return `<div class="empty">${icon('clock')}<p><b>No authenticator codes yet.</b></p>
      <p class="muted narrow">SafePass can replace your authenticator app. When a website turns on two-factor login, pick “can't scan the QR code?”, copy the setup key, and paste it into the “Authenticator key” field of that website's password item.</p></div>`;
  }
  return `<p class="muted">Tap a code to copy it. Codes refresh every 30 seconds.</p>
    <div class="otp-grid">${list.map((it) => `<button class="otp-card" data-act="copyTotp" data-id="${it.id}">
      ${avatar(it)}<span class="row-text"><b>${esc(it.title)}</b><small>${esc(it.fields.username || hostOf(it.fields.url))}</small></span>
      <span class="otp-code mono" data-totp="${it.id}">··· ···</span><span class="ring" data-ring="${it.id}"></span></button>`).join('')}</div>`;
}

function healthView() {
  const r = healthReport(vault.items);
  if (!r.total) return `<div class="empty">${icon('heart')}<p>Add some passwords and SafePass will check how healthy they are.</p></div>`;
  const color = r.score >= 80 ? 'good' : r.score >= 50 ? 'mid' : 'bad';
  const tile = (n, label, ic, cls, sub = '') => `<div class="tile ${n ? cls : ''}">${icon(ic)}<b>${n}</b><span>${label}</span>${sub ? `<small>${sub}</small>` : ''}</div>`;
  const section = (title, list, why) => (list.length ? `<div class="card"><h3>${title} <em>${list.length}</em></h3><p class="muted">${why}</p>${list.map((it) => `<button class="row" data-act="openItem" data-id="${it.id}">${avatar(it)}<span class="row-text"><b>${esc(it.title)}</b><small>${esc(it.fields.username || hostOf(it.fields.url))}${it.breach?.count ? ' · seen ' + it.breach.count.toLocaleString() + '× in breaches' : ''}</small></span>${icon('back', 'flip')}</button>`).join('')}</div>` : '');
  const b = S.breach;
  return `<div class="health-top card">
      <div class="score ${color}" style="--p:${r.score}"><b>${r.score}</b><small>out of 100</small></div>
      <div><h2>${r.score >= 80 ? 'Looking good' : r.score >= 50 ? 'Room for improvement' : 'Needs attention'}</h2>
      <p class="muted">${r.total} passwords checked on this device.</p></div>
    </div>
    <div class="tiles">
      ${tile(r.weak.length, 'Weak', 'alert', 'bad')}
      ${tile(r.reused.length, 'Reused', 'copy', 'bad')}
      ${tile(r.old.length, 'Older than 1 year', 'clock', 'mid')}
      ${tile(r.lastCheck ? r.breached.length : '–', 'Breached', 'shield', 'bad', r.lastCheck ? 'checked ' + fmtDate(r.lastCheck) : 'not checked yet')}
    </div>
    <div class="card breach">
      <h3>${icon('shield')} Data breach check</h3>
      <p class="muted">Checks your passwords against more than 900 million leaked passwords (Have I Been Pwned). Only runs when you press the button. Your passwords never leave this device. SafePass sends only the first 5 characters of a scrambled fingerprint (SHA-1 hash), which can't be turned back into the password.</p>
      ${b?.running ? `<div class="progress"><i style="width:${Math.round((b.done / b.total) * 100)}%"></i></div><p class="muted">Checking ${b.done} of ${b.total}…</p>`
        : `<button class="btn primary" data-act="checkBreaches">${icon('shield')} Check for breaches</button>`}
    </div>
    ${section('Breached passwords', r.breached, 'These passwords appeared in public data leaks. Change them first.')}
    ${section('Weak passwords', r.weak, 'Short or easy to guess. Use the generator to replace them.')}
    ${section('Reused passwords', r.reused, 'If one site leaks, every account with the same password is at risk.')}
    ${section('Old passwords', r.old, 'Not changed for over a year.')}`;
}

function generatorView() {
  const g = S.gen;
  const p = g.password, pp = g.passphrase;
  const chk = (path, label, on) => `<label class="check"><input type="checkbox" data-gen="${path}" ${on ? 'checked' : ''}> ${label}</label>`;
  return `<div class="card gen">
      <div class="seg"><button class="${g.mode === 'password' ? 'on' : ''}" data-act="genMode" data-mode="password">Password</button><button class="${g.mode === 'passphrase' ? 'on' : ''}" data-act="genMode" data-mode="passphrase">Passphrase</button></div>
      <div class="gen-out mono" id="genOut">${esc(S.genValue)}</div>
      <div class="meter-row" id="genMeter">${meter(strength(S.genValue))}</div>
      <div class="row-btns"><button class="btn" data-act="regen">${icon('refresh')} New</button><button class="btn primary" data-act="copyGen">${icon('copy')} Copy</button></div>
    </div>
    <div class="card gen-opts">
      ${g.mode === 'password' ? `
        <label class="lbl">Length <b id="lenVal">${p.length}</b><input type="range" min="8" max="64" value="${p.length}" data-gen="password.length"></label>
        ${chk('password.upper', 'Capital letters (A–Z)', p.upper)}${chk('password.lower', 'Small letters (a–z)', p.lower)}
        ${chk('password.digits', 'Numbers (0–9)', p.digits)}${chk('password.symbols', 'Symbols (!@#$…)', p.symbols)}
        ${chk('password.avoidAmbiguous', 'Avoid look-alikes (l, 1, O, 0)', p.avoidAmbiguous)}`
      : `
        <label class="lbl">Words <b id="lenVal">${pp.words}</b><input type="range" min="3" max="10" value="${pp.words}" data-gen="passphrase.words"></label>
        <label class="lbl">Separator<select class="input" data-gen="passphrase.separator">${['-', '.', '_', ' ', ','].map((s) => `<option value="${s}" ${pp.separator === s ? 'selected' : ''}>${s === ' ' ? 'Space' : s}</option>`).join('')}</select></label>
        ${chk('passphrase.capitalize', 'Capitalize words', pp.capitalize)}${chk('passphrase.number', 'Add a number', pp.number)}`}
    </div>`;
}

function syncView() {
  const n = S.syncNote;
  const other = onMac ? 'iPhone' : 'Mac';
  return `<div class="sync-hero card">
      <img src="logo.svg" alt="">
      <div><h2>Sync with your ${other}</h2>
      <p class="muted">SafePass syncs only when you press a button here. The encrypted vault goes directly to your other device by AirDrop (Bluetooth + direct Wi-Fi), never through the internet or any server.</p></div>
    </div>
    ${n ? `<div class="note ${n.ok ? 'ok' : 'bad'}">${icon(n.ok ? 'check' : 'alert')}<span>${esc(n.text)}</span></div>` : ''}
    <div class="sync-actions">
      <button class="sync-big" data-act="syncSend">${icon('send')}<b>Send to ${other}</b><small>${onMac ? 'Creates an encrypted sync file for AirDrop' : 'Opens AirDrop: pick your Mac'}</small></button>
      <button class="sync-big" data-act="syncReceive">${icon('download')}<b>Receive from ${other}</b><small>Pick the sync file your ${other} sent</small></button>
    </div>
    <div class="card steps">
      <h3>How a full two-way sync works</h3>
      <ol>
        <li><b>iPhone:</b> Sync → <em>Send to Mac</em> → AirDrop → your Mac. The file lands in your Mac's Downloads folder.</li>
        <li><b>Mac:</b> SafePass → Sync → <em>Receive from iPhone</em> → pick that file. Both vaults are merged.</li>
        <li><b>Mac:</b> <em>Send to iPhone</em>. Then in Finder, right-click the file → Share → AirDrop → your iPhone (if the share sheet didn't open on its own).</li>
        <li><b>iPhone:</b> When AirDrop asks, choose <em>Save to Files</em>. Then Sync → <em>Receive from Mac</em> → pick it.</li>
      </ol>
      <p class="muted">Changes made on both devices are combined: the newest edit of each item wins, and deleted items stay deleted. Sync files are encrypted with your master password. Delete them afterwards if you like.</p>
    </div>
    <p class="meta">Last received: ${fmtDate(vault.meta?.lastSync)} · Last sent: ${fmtDate(vault.meta?.lastSent)}</p>`;
}

function settingsView() {
  const st = vault.settings;
  const sel = (key, opts) => `<select class="input" data-setting="${key}">${opts.map(([v, l]) => `<option value="${v}" ${String(st[key]) === String(v) ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
  return `<div class="card"><h3>${icon('lock')} Security</h3>
      <label class="lbl">Lock automatically after${sel('autoLockMinutes', [[1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [60, '1 hour'], [240, '4 hours'], [0, 'Never']])}</label>
      <label class="lbl">Clear copied passwords from the clipboard after${sel('clipboardSeconds', [[30, '30 seconds'], [60, '1 minute'], [120, '2 minutes'], [0, 'Never']])}</label>
      <label class="check"><input type="checkbox" data-setting="lockOnHide" ${st.lockOnHide ? 'checked' : ''}> Lock as soon as I leave SafePass</label>
      ${!isExtension ? '<p class="hint">On iPhone, clearing the clipboard only works while SafePass is open. iOS also clears it on its own after a while.</p>' : ''}
    </div>
    <form class="card" data-form="chpw"><h3>${icon('key')} Change master password</h3>
      <input type="text" name="username" value="SafePass" autocomplete="username" hidden>
      <input class="input" type="password" name="cur" placeholder="Current master password" autocomplete="current-password" required>
      <input class="input" type="password" name="pw" placeholder="New master password (10+ characters)" autocomplete="new-password" minlength="10" required>
      <input class="input" type="password" name="pw2" placeholder="Repeat new master password" autocomplete="new-password" required>
      <p class="hint">After changing it, your other device asks for the new password once, on its next sync.</p>
      <button class="btn primary" type="submit">Change master password</button>
    </form>
    <div class="card"><h3>${icon('folder')} Folders</h3>
      ${vault.folders.map((f) => `<div class="folder-row">${icon('folder')}<span>${esc(f.name)}</span><button class="btn small" data-act="renameFolder" data-id="${f.id}">Rename</button><button class="btn small danger" data-act="deleteFolder" data-id="${f.id}">Delete</button></div>`).join('') || '<p class="muted">No folders yet.</p>'}
      <button class="btn" data-act="newFolder">${icon('plus')} New folder</button>
    </div>
    <div class="card"><h3>${icon('upload')} Import &amp; export</h3>
      <p class="muted">Import from NordPass, Chrome, Safari, Bitwarden, 1Password, LastPass or any CSV file. In NordPass: Settings → Export items.</p>
      <div class="row-btns wrap">
        <button class="btn" data-act="importCSV">${icon('upload')} Import CSV</button>
        <button class="btn" data-act="exportBackup">${icon('download')} Encrypted backup</button>
        <button class="btn danger-outline" data-act="exportCSV">${icon('download')} Export unencrypted CSV</button>
      </div>
    </div>
    <div class="card danger-zone"><h3>${icon('alert')} Danger zone</h3>
      <p class="muted">Permanently erase the vault on this device. Your other device is not affected.</p>
      <button class="btn danger" data-act="deleteVault">Erase vault on this device</button>
    </div>
    <p class="meta">SafePass ${VERSION} · ${isExtension ? 'Chrome extension' : 'Web app'} · AES-256-GCM, PBKDF2-SHA256 ${vault.meta?.iterations?.toLocaleString()} rounds · ${vault.items.length} items</p>`;
}

// ---------------------------------------------------------------- live updates
async function tickTotp() {
  const els = root.querySelectorAll('[data-totp]');
  for (const el of els) {
    const it = vault.get(el.dataset.totp);
    const c = it && (await codeFor(it.fields.totp));
    el.textContent = c ? c.code.replace(/^(\d{3})(\d{3})$/, '$1 $2') : 'invalid key';
    const ring = root.querySelector(`[data-ring="${el.dataset.totp}"]`);
    if (ring && c) { ring.style.setProperty('--p', (c.remaining / c.period) * 100); ring.textContent = c.remaining; ring.classList.toggle('low', c.remaining <= 5); }
  }
}

function updateGenOutput() {
  S.genValue = generate(S.gen);
  const out = root.querySelector('#genOut');
  if (out) out.textContent = S.genValue;
  const m = root.querySelector('#genMeter');
  if (m) m.innerHTML = meter(strength(S.genValue));
}

// ---------------------------------------------------------------- actions
function valueFor(k) {
  const it = vault.get(S.sel);
  if (!it) return '';
  const [kind, name] = k.split(':');
  if (kind === 'f') return it.fields[name];
  if (kind === 'c') return it.custom[+name]?.value;
  if (kind === 'h') return it.passwordHistory[+name]?.password;
  return '';
}

const clipSecs = () => vault.settings.clipboardSeconds;

async function readFileB64(file) { return b64(new Uint8Array(await file.arrayBuffer())); }

async function addImported(rows) {
  await vault.mutate((d) => {
    const byName = new Map(d.folders.map((f) => [f.name.toLowerCase(), f]));
    const t = Date.now();
    for (const r of rows) {
      let folder = '';
      if (r.folderName) {
        let f = byName.get(r.folderName.toLowerCase());
        if (!f) { f = { id: uid(), name: r.folderName, updatedAt: t }; d.folders.push(f); byName.set(r.folderName.toLowerCase(), f); }
        folder = f.id;
      }
      const it = newItem(r.type);
      Object.assign(it.fields, r.fields);
      Object.assign(it, { title: r.title, notes: r.notes || '', folder, createdAt: t, updatedAt: t, passwordChangedAt: t });
      d.items.push(it);
    }
  });
}

const A = {
  openMenu() { S.menu = true; render(); },
  closeMenu() { S.menu = false; render(); },
  filter(d) { Object.assign(S, { view: 'vault', filter: d.f, sel: null, edit: null, menu: false, q: '' }); render(); },
  go(d) { Object.assign(S, { view: d.view, menu: false, edit: null, syncNote: d.view === 'sync' ? S.syncNote : null }); if (d.view === 'generator' && !S.genValue) S.genValue = generate(S.gen); render(); },
  select(d) { S.sel = d.id; S.edit = null; S.reveal.clear(); render(); },
  openItem(d) { Object.assign(S, { view: 'vault', filter: 'all', sel: d.id, edit: null, q: '' }); render(); },
  back() { if (S.edit && vault.get(S.edit.id)) S.edit = null; else { S.edit = null; S.sel = null; } render(); },

  async newItem() {
    const type = await modal({
      title: 'What do you want to add?',
      actions: [...Object.entries(SCHEMA).map(([k, s]) => ({ label: s.label, value: k })), { label: 'Cancel', value: null }],
    });
    if (!type) return;
    Object.assign(S, { view: 'vault', sel: null, edit: newItem(type) });
    if (S.filter === 'trash' || S.filter === 'fav' || (SCHEMA[S.filter] && S.filter !== type)) S.filter = 'all';
    if (S.filter.startsWith('folder:')) S.edit.folder = S.filter.slice(7);
    if (type === 'login') S.edit.fields.password = generate({ ...S.gen, mode: 'password' });
    render();
  },
  edit() { S.edit = structuredClone(vault.get(S.sel)); S.edit.custom ||= []; S.edit.attachments ||= []; render(); },
  cancelEdit() { S.edit = null; render(); },
  async saveEdit() {
    captureEdit();
    const it = S.edit;
    if (!it.title.trim()) it.title = (it.type === 'login' && hostOf(it.fields.url)) || SCHEMA[it.type].label;
    it.custom = it.custom.filter((c) => c.label || c.value);
    S.edit = null;
    await vault.saveItem(it);
    S.sel = it.id;
    toast('Saved');
    render();
  },
  reveal(d) { S.reveal.has(d.k) ? S.reveal.delete(d.k) : S.reveal.add(d.k); render(); },
  copy(d) { copyText(valueFor(d.k), d.label || 'Value', clipSecs()); },
  async copyTotp(d) { const it = vault.get(d.id); const c = await codeFor(it?.fields.totp); if (c) copyText(c.code, 'Code', clipSecs()); else toast('This authenticator key is not valid', 'err'); },
  async fav() { const it = vault.get(S.sel); await vault.patchItem(it.id, { favorite: !it.favorite }); },
  async trash() { await vault.trash(S.sel); S.sel = null; toast('Moved to Trash'); render(); },
  async restore() { await vault.restore(S.sel); toast('Restored'); },
  async purge() {
    if (!(await confirmDlg('Delete forever?', 'This item will be permanently deleted on this device, and on your other device after the next sync. This cannot be undone.', 'Delete forever', true))) return;
    await vault.purge(S.sel); S.sel = null; render();
  },
  async emptyTrash() {
    const ids = vault.items.filter((i) => i.deletedAt).map((i) => i.id);
    if (!(await confirmDlg('Empty trash?', `Permanently delete ${ids.length} item(s)? This cannot be undone.`, 'Delete forever', true))) return;
    await vault.purge(ids); S.sel = null; render();
  },

  toggleInput(d, el) {
    const inp = el.parentElement.querySelector('input');
    inp.type = inp.type === 'password' ? 'text' : 'password';
    el.innerHTML = icon(inp.type === 'password' ? 'eye' : 'eyeOff');
  },
  genFill(d, el) {
    const inp = el.parentElement.querySelector('input');
    inp.value = generate(S.gen.mode === 'passphrase' ? S.gen : { ...S.gen, mode: 'password' });
    inp.type = 'text';
    root.querySelector('#editMeter').innerHTML = meter(strength(inp.value));
  },
  addCustom() { captureEdit(); S.edit.custom.push({ label: '', value: '', hidden: false }); render(); },
  removeCustom(d) { captureEdit(); S.edit.custom.splice(+d.i, 1); render(); },
  async addFile() {
    const files = await pickFiles({ multiple: true });
    captureEdit();
    for (const f of files) {
      if (f.size > MAX_FILE) { toast(`${f.name} is larger than 5 MB`, 'err'); continue; }
      S.edit.attachments.push({ id: uid(), name: f.name, type: f.type || 'application/octet-stream', size: f.size, data: await readFileB64(f) });
    }
    render();
  },
  removeFile(d) { captureEdit(); S.edit.attachments.splice(+d.i, 1); render(); },
  openFile(d) {
    const a = vault.get(S.sel)?.attachments.find((x) => x.id === d.id);
    if (a) downloadFile(a.name, new Blob([unb64(a.data)], { type: a.type }));
  },

  async newFolder() {
    const name = await promptDlg('New folder', '', { placeholder: 'Folder name', label: 'Create' });
    if (!name?.trim()) return;
    const f = await vault.addFolder(name);
    Object.assign(S, { view: 'vault', filter: 'folder:' + f.id, sel: null, menu: false });
    render();
  },
  async renameFolder(d) {
    const name = await promptDlg('Rename folder', '', { placeholder: vault.folders.find((f) => f.id === d.id)?.name, label: 'Rename' });
    if (name?.trim()) await vault.renameFolder(d.id, name);
  },
  async deleteFolder(d) {
    if (await confirmDlg('Delete folder?', 'The items inside are kept. They just move out of the folder.', 'Delete folder', true)) await vault.deleteFolder(d.id);
  },

  genMode(d) { S.gen.mode = d.mode; saveGen(); S.genValue = generate(S.gen); render(); },
  regen() { updateGenOutput(); },
  copyGen() { copyText(S.genValue, 'Password', clipSecs()); },

  async checkBreaches() {
    const logins = vault.items.filter((i) => i.type === 'login' && !i.deletedAt && i.fields.password);
    const unique = [...new Set(logins.map((i) => i.fields.password))];
    S.breach = { running: true, done: 0, total: unique.length };
    render();
    const results = new Map();
    try {
      for (const pw of unique) {
        results.set(pw, await pwnedCount(pw));
        S.breach.done++;
        const bar = root.querySelector('.progress i');
        if (bar) bar.style.width = Math.round((S.breach.done / S.breach.total) * 100) + '%';
      }
    } catch (e) {
      S.breach = null; render();
      return toast('Breach check failed: ' + e.message + '. Are you online?', 'err');
    }
    const t = Date.now();
    await vault.mutate((d) => {
      for (const it of d.items) if (it.type === 'login' && results.has(it.fields.password)) it.breach = { count: results.get(it.fields.password), checkedAt: t };
    });
    S.breach = null;
    const bad = [...results.values()].filter((n) => n > 0).length;
    toast(bad ? `${bad} password(s) found in breaches` : 'No breached passwords found 🎉', bad ? 'err' : 'ok');
    render();
  },

  async syncSend() {
    const file = await vault.exportSyncFile();
    const res = await shareOrDownload('SafePass-Sync-' + stamp(), JSON.stringify(file));
    if (res === 'cancelled') return;
    await vault.setMeta({ lastSent: Date.now() });
    S.syncNote = { ok: true, text: res === 'shared'
      ? `Sent. On your ${onMac ? 'iPhone' : 'Mac'}, open SafePass → Sync → Receive.`
      : onMac ? 'Saved to your Downloads folder. In Finder, right-click it → Share → AirDrop → your iPhone.'
        : 'Saved. Send the file to your Mac with AirDrop.' };
    render();
  },
  async syncReceive() {
    const [file] = await pickFiles();
    if (!file) return;
    let sf, stats;
    try { sf = Vault.parseSyncFile(await file.text()); } catch (e) { S.syncNote = { ok: false, text: e.message }; return render(); }
    try { stats = await vault.importSync(sf); } catch (e) {
      if (!e.needPassword) throw e;
      const pw = await promptDlg('Different master password', 'This file comes from a vault with a different master password. Enter that password to open it.', { type: 'password', label: 'Open' });
      if (!pw) return;
      try { stats = await vault.importSync(sf, pw); } catch (e2) { S.syncNote = { ok: false, text: e2.message }; return render(); }
    }
    S.syncNote = { ok: true, text: `Synced: ${stats.added} added, ${stats.updated} updated, ${stats.removed} removed.` };
    render();
  },

  async importCSV() {
    const [file] = await pickFiles({ accept: '.csv,text/csv,text/plain' });
    if (!file) return;
    const rows = csvToItems(await file.text());
    if (!rows.length) return toast('No items found in that file', 'err');
    const kinds = Object.keys(SCHEMA).map((t) => [t, rows.filter((r) => r.type === t).length]).filter(([, n]) => n).map(([t, n]) => `${n} ${SCHEMA[t].plural.toLowerCase()}`).join(', ');
    if (!(await confirmDlg(`Import ${rows.length} items?`, `Found ${kinds}. Afterwards, delete the CSV file: it contains your passwords unencrypted.`, 'Import'))) return;
    await addImported(rows);
    toast(`Imported ${rows.length} items`);
    Object.assign(S, { view: 'vault', filter: 'all' });
    render();
  },
  async exportBackup() {
    const res = await shareOrDownload('SafePass-Backup-' + stamp(), JSON.stringify(await vault.exportSyncFile()));
    if (res !== 'cancelled') toast('Encrypted backup created. Restore it with your master password.');
  },
  async exportCSV() {
    const pw = await promptDlg('Export unencrypted passwords?', 'Anyone who gets this CSV file can read all your passwords. Enter your master password to continue.', { type: 'password', label: 'Export', danger: true });
    if (!pw) return;
    if (!(await vault.verifyPassword(pw))) return toast('Wrong master password', 'err');
    downloadFile('SafePass-Export-' + stamp() + '.csv', itemsToCSV(vault.items, vault.folders), 'text/csv');
  },
  async deleteVault() {
    const typed = await promptDlg('Erase vault on this device?', 'All items on this device will be permanently erased. This cannot be undone. Type ERASE to confirm.', { placeholder: 'ERASE', label: 'Erase', danger: true });
    if (typed?.trim().toUpperCase() !== 'ERASE') return;
    await vault.destroy();
    Object.assign(S, { view: 'vault', filter: 'all', sel: null, edit: null });
    render();
  },
  async eraseFromLock() {
    const typed = await promptDlg('Forgot your master password?', 'SafePass has no way to recover it: that is what keeps your data safe. If your other device is still unlocked, you can set this one up again from a sync file. To erase this vault and start over, type ERASE.', { placeholder: 'ERASE', label: 'Erase', danger: true });
    if (typed?.trim().toUpperCase() !== 'ERASE') return;
    await vault.destroy();
    render();
  },
  async setupFromFile() {
    const [file] = await pickFiles();
    if (!file) return;
    let sf;
    try { sf = Vault.parseSyncFile(await file.text()); } catch (e) { return toast(e.message, 'err'); }
    const pw = await promptDlg('Master password', 'Enter the master password used on your other device. It becomes this device\'s master password too.', { type: 'password', label: 'Set up' });
    if (!pw) return;
    try {
      const n = await vault.createFromSyncFile(sf, pw);
      toast(`Vault ready: ${n} items`);
      render();
    } catch (e) { toast(e.message, 'err'); }
  },
  lock() { vault.lock(); },
};

const FORMS = {
  async setup(fd) {
    const pw = fd.get('pw');
    if (pw !== fd.get('pw2')) return toast('The two passwords do not match', 'err');
    if (strength(pw).score < 2 && !(await confirmDlg('That master password is weak', 'Your whole vault depends on it. Use it anyway?', 'Use anyway', true))) return;
    await vault.create(pw);
    render();
  },
  async unlock(fd, form) {
    const btn = form.querySelector('button[type=submit]');
    btn.disabled = true; btn.textContent = 'Unlocking…';
    try { await vault.unlock(fd.get('pw')); render(); } catch (e) {
      btn.disabled = false; btn.innerHTML = icon('lock') + ' Unlock';
      const err = root.querySelector('#unlockErr'); err.hidden = false; err.textContent = e.message;
      form.pw.select();
    }
  },
  async chpw(fd, form) {
    if (fd.get('pw') !== fd.get('pw2')) return toast('The new passwords do not match', 'err');
    try { await vault.changePassword(fd.get('cur'), fd.get('pw')); form.reset(); toast('Master password changed'); } catch (e) { toast(e.message, 'err'); }
  },
  item() { return A.saveEdit(); },
};

// ---------------------------------------------------------------- event wiring
async function guard(fn) {
  try { await fn(); } catch (e) { console.error(e); toast(e.message || 'Something went wrong', 'err'); }
}

root.addEventListener('click', (e) => {
  const el = e.target.closest('[data-act]');
  if (!el || !root.contains(el)) return;
  const fn = A[el.dataset.act];
  if (!fn) return;
  e.preventDefault();
  guard(() => fn(el.dataset, el));
});

root.addEventListener('submit', (e) => {
  const form = e.target.closest('form[data-form]');
  if (!form) return;
  e.preventDefault();
  guard(() => FORMS[form.dataset.form](new FormData(form), form));
});

root.addEventListener('input', (e) => {
  const t = e.target;
  if (t.dataset.on === 'search') { S.q = t.value; root.querySelector('#list').innerHTML = listView(); }
  if (t.dataset.on === 'setupMeter') root.querySelector('#setupMeter').innerHTML = meter(strength(t.value));
  if (t.dataset.on === 'editMeter') root.querySelector('#editMeter').innerHTML = meter(strength(t.value));
  if (t.dataset.gen && t.type === 'range') {
    const [grp, key] = t.dataset.gen.split('.');
    S.gen[grp][key] = +t.value; saveGen();
    root.querySelector('#lenVal').textContent = t.value;
    updateGenOutput();
  }
});

root.addEventListener('change', (e) => {
  const t = e.target;
  if (t.dataset.gen && t.type !== 'range') {
    const [grp, key] = t.dataset.gen.split('.');
    S.gen[grp][key] = t.type === 'checkbox' ? t.checked : t.value;
    if (grp === 'password' && !['lower', 'upper', 'digits', 'symbols'].some((k) => S.gen.password[k])) { S.gen.password[key] = true; t.checked = true; }
    saveGen(); updateGenOutput();
  }
  if (t.dataset.setting) {
    const v = t.type === 'checkbox' ? t.checked : +t.value;
    guard(async () => { await vault.updateSettings({ [t.dataset.setting]: v }); toast('Saved'); });
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !document.querySelector('.modal-back')) {
    if (S.menu) A.closeMenu();
    else if (S.edit) A.cancelEdit();
  }
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f' && vault.unlocked && S.view === 'vault') {
    e.preventDefault(); root.querySelector('.search')?.focus();
  }
});

// ---------------------------------------------------------------- auto-lock
let lastActivity = Date.now();
let lastTouch = 0;
for (const ev of ['pointerdown', 'keydown', 'touchstart', 'wheel']) {
  addEventListener(ev, () => {
    lastActivity = Date.now();
    if (vault.unlocked && lastActivity - lastTouch > 10000) { lastTouch = lastActivity; vault.touch(); }
  }, { passive: true, capture: true });
}

async function checkAutoLock() {
  if (!vault.unlocked) return;
  const mins = vault.settings.autoLockMinutes;
  if (!mins) return;
  const last = isExtension ? Math.max(lastActivity, (await session.get('sp_active')) || 0) : lastActivity;
  if (Date.now() - last > mins * 60000) vault.lock();
}
setInterval(checkAutoLock, 10000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden && vault.unlocked && vault.settings.lockOnHide) vault.lock();
  if (!document.hidden) checkAutoLock();
});
setInterval(() => { if (vault.unlocked) tickTotp(); }, 1000);

// ---------------------------------------------------------------- start
async function start() {
  await vault.load();
  if (vault.exists) await vault.resume();
  vault.on(render);
  const h = decodeURIComponent(location.hash.slice(1));
  if (h === 'sync') S.view = 'sync';
  if (h.startsWith('new:') && vault.unlocked) {
    S.edit = newItem('login');
    S.edit.fields.url = h.slice(4);
    S.edit.title = hostOf(h.slice(4));
    S.edit.fields.password = generate({ ...S.gen, mode: 'password' });
  }
  if (h) history.replaceState(null, '', location.pathname);
  S.genValue = generate(S.gen);
  render();
  navigator.storage?.persist?.().catch(() => {});
  const local = ['localhost', '127.0.0.1'].includes(location.hostname);
  if (!isExtension && 'serviceWorker' in navigator && (location.protocol === 'https:' || local)) navigator.serviceWorker.register('sw.js').catch(() => {});
}
start();
