// UI helpers shared by the vault app and the extension popup.
import { scheduleClipboardClear, isExtension } from './platform.js';
import { hostOf } from './csv.js';

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function toast(text, kind = 'ok') {
  let box = document.querySelector('.toasts');
  if (!box) { box = document.createElement('div'); box.className = 'toasts'; box.setAttribute('role', 'status'); document.body.append(box); }
  const t = document.createElement('div');
  t.className = 'toast ' + kind;
  t.textContent = text;
  box.append(t);
  setTimeout(() => t.classList.add('out'), 2600);
  setTimeout(() => t.remove(), 3000);
}

let clipTimer;
export async function copyText(text, label = 'Copied', clearSeconds = 30) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = Object.assign(document.createElement('textarea'), { value: text });
    ta.style.cssText = 'position:fixed;opacity:0';
    document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove();
  }
  toast(clearSeconds ? `${label} copied · clears in ${clearSeconds}s` : `${label} copied`);
  if (!clearSeconds) return;
  if (scheduleClipboardClear(clearSeconds)) return;
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => { if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {}); }, clearSeconds * 1000);
}

function hue(s) { let h = 0; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) % 360; return h; }

export function avatar(item) {
  const name = item.title || hostOf(item.fields?.url) || '?';
  return `<span class="avatar t-${item.type}" style="--h:${hue(name)}">${esc(name.trim()[0]?.toUpperCase() || '?')}</span>`;
}

export function subtitle(it) {
  const f = it.fields || {};
  if (it.type === 'login') return f.username || hostOf(f.url);
  if (it.type === 'card') return [f.holder, f.number ? '•••• ' + f.number.replace(/\D/g, '').slice(-4) : ''].filter(Boolean).join(' · ');
  if (it.type === 'identity') return f.fullName || f.email;
  return (it.notes || '').split('\n')[0].slice(0, 60);
}

export function meter(pwStrength) {
  return `<span class="meter s${pwStrength.score}"><i></i><i></i><i></i><i></i></span><small class="meter-label">${esc(pwStrength.label)}</small>`;
}

// Promise-based dialog. Buttons with value 'input' return the text field's content; backdrop/Cancel returns null.
export function modal({ title, body = '', input = null, actions = [{ label: 'OK', value: true, primary: true }] }) {
  return new Promise((resolve) => {
    const back = document.createElement('div');
    back.className = 'modal-back';
    back.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <h3>${esc(title)}</h3>${body ? `<div class="modal-body">${body}</div>` : ''}
      ${input ? `<input class="input" type="${input.type || 'text'}" placeholder="${esc(input.placeholder || '')}" autocomplete="${input.autocomplete || 'off'}" autocapitalize="off" spellcheck="false">` : ''}
      <div class="modal-actions">${actions.map((a, i) => `<button type="button" class="btn ${a.primary ? 'primary' : ''} ${a.danger ? 'danger' : ''}" data-i="${i}">${esc(a.label)}</button>`).join('')}</div>
    </div>`;
    document.body.append(back);
    const inp = back.querySelector('input');
    (inp || back.querySelector('.btn.primary, .btn.danger'))?.focus();
    const done = (v) => { back.remove(); resolve(v); };
    const valueOf = (a) => (a.value === 'input' ? inp.value : a.value);
    back.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-i]');
      if (b) done(valueOf(actions[+b.dataset.i]));
      else if (e.target === back) done(null);
    });
    back.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') done(null);
      if (e.key === 'Enter' && inp) { e.preventDefault(); const p = actions.find((a) => a.primary || a.danger); done(p ? valueOf(p) : inp.value); }
    });
  });
}

export const confirmDlg = (title, body, label = 'OK', danger = false) =>
  modal({ title, body: esc(body), actions: [{ label: 'Cancel', value: null }, { label, value: true, primary: !danger, danger }] });

export const promptDlg = (title, body, { type = 'text', placeholder = '', label = 'OK', danger = false } = {}) =>
  modal({ title, body: esc(body), input: { type, placeholder, autocomplete: type === 'password' ? 'current-password' : 'off' }, actions: [{ label: 'Cancel', value: null }, { label, value: 'input', primary: !danger, danger }] });

export function downloadFile(name, data, type = 'application/octet-stream') {
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
}

// iPhone: opens the share sheet (pick AirDrop). Mac/Chrome: share sheet if available, else Downloads.
export async function shareOrDownload(baseName, text) {
  if (navigator.canShare) {
    for (const [ext, type] of [['.safepass', 'application/octet-stream'], ['.txt', 'text/plain']]) {
      const file = new File([text], baseName + ext, { type });
      if (!navigator.canShare({ files: [file] })) continue;
      try { await navigator.share({ files: [file], title: baseName }); return 'shared'; } catch (e) {
        if (e.name === 'AbortError') return 'cancelled';
        break;
      }
    }
  }
  downloadFile(baseName + '.safepass', text);
  return 'downloaded';
}

export function pickFiles({ accept = '', multiple = false } = {}) {
  return new Promise((resolve) => {
    const inp = Object.assign(document.createElement('input'), { type: 'file', multiple });
    if (accept) inp.accept = accept;
    inp.style.display = 'none';
    inp.addEventListener('change', () => { resolve([...inp.files]); inp.remove(); });
    inp.addEventListener('cancel', () => { resolve([]); inp.remove(); });
    document.body.append(inp);
    inp.click();
  });
}

export const stamp = () => new Date().toISOString().slice(0, 16).replace('T', '_').replace(':', '-');
export const fmtDate = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
export const fmtSize = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(0) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
export const onMac = isExtension || /Macintosh/.test(navigator.userAgent) && !('ontouchend' in document);
