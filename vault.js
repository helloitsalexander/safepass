// The vault: one encrypted blob in IndexedDB, decrypted only in memory after unlock.
import { KDF_ITERATIONS, b64, unb64, deriveKey, encryptJSON, decryptJSON, exportKey, importKey, randomBytes, uid } from './crypto.js';
import { kv } from './store.js';
import { session, channel } from './platform.js';

const now = () => Date.now();
export const SYNC_APP = 'SafePass';

export const SCHEMA = {
  login: {
    label: 'Password', plural: 'Passwords', icon: 'key',
    fields: [
      ['username', 'Username or email', 'text'],
      ['password', 'Password', 'password'],
      ['url', 'Website', 'url'],
      ['totp', 'Authenticator key (2FA)', 'secret'],
    ],
  },
  card: {
    label: 'Credit card', plural: 'Credit cards', icon: 'card',
    fields: [
      ['holder', 'Cardholder name', 'text'],
      ['number', 'Card number', 'secret'],
      ['expiry', 'Expiry (MM/YY)', 'text'],
      ['cvc', 'Security code (CVC)', 'secret'],
      ['pin', 'PIN', 'secret'],
      ['zip', 'ZIP / postal code', 'text'],
    ],
  },
  note: { label: 'Secure note', plural: 'Secure notes', icon: 'note', fields: [] },
  identity: {
    label: 'Personal info', plural: 'Personal info', icon: 'person',
    fields: [
      ['fullName', 'Full name', 'text'],
      ['email', 'Email', 'email'],
      ['phone', 'Phone', 'tel'],
      ['address1', 'Address', 'text'],
      ['address2', 'Address line 2', 'text'],
      ['city', 'City', 'text'],
      ['zip', 'ZIP / postal code', 'text'],
      ['state', 'State / region', 'text'],
      ['country', 'Country', 'text'],
      ['birthday', 'Birthday', 'date'],
      ['idNumber', 'Passport / ID number', 'secret'],
    ],
  },
};

export function newItem(type = 'login') {
  const fields = {};
  for (const [k] of SCHEMA[type].fields) fields[k] = '';
  return { id: uid(), type, title: '', folder: '', favorite: false, fields, notes: '', custom: [], attachments: [], passwordHistory: [] };
}

function emptyData() {
  return {
    items: [], folders: [], tombstones: {},
    settings: { autoLockMinutes: 5, clipboardSeconds: 30, lockOnHide: false },
    createdAt: now(),
  };
}

// Merge two vault copies. Newest edit of each item wins; permanent deletions win over older edits.
export function mergeData(local, remote) {
  const tomb = { ...(local.tombstones || {}) };
  for (const [id, t] of Object.entries(remote.tombstones || {})) tomb[id] = Math.max(tomb[id] || 0, t);
  const mergeList = (a, b) => {
    const m = new Map();
    for (const x of [...(a || []), ...(b || [])]) {
      const cur = m.get(x.id);
      if (!cur || (x.updatedAt || 0) > (cur.updatedAt || 0)) m.set(x.id, x);
    }
    return [...m.values()].filter((x) => !(tomb[x.id] >= (x.updatedAt || 0)));
  };
  return { ...local, items: mergeList(local.items, remote.items), folders: mergeList(local.folders, remote.folders), tombstones: tomb };
}

export function diffStats(before, after) {
  const old = new Map(before.items.map((i) => [i.id, i]));
  const next = new Set(after.items.map((i) => i.id));
  let added = 0, updated = 0, removed = 0;
  for (const i of after.items) {
    const o = old.get(i.id);
    if (!o) added++;
    else if (o.updatedAt !== i.updatedAt) updated++;
  }
  for (const id of old.keys()) if (!next.has(id)) removed++;
  return { added, updated, removed };
}

export class Vault {
  constructor() {
    this.meta = null;
    this.key = null;
    this.data = null;
    this.listeners = new Set();
    channel?.addEventListener('message', (e) => {
      if (e.data === 'changed' && this.key) this.refresh().catch(() => {});
      if (e.data === 'locked' && this.key) this.lock(false);
    });
  }

  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit() { for (const fn of this.listeners) fn(); }

  async load() { this.meta = (await kv.get('vault')) || null; return !!this.meta; }
  get exists() { return !!this.meta; }
  get unlocked() { return !!this.key; }
  get settings() { return this.data?.settings || emptyData().settings; }
  get items() { return this.data?.items || []; }
  get folders() { return (this.data?.folders || []).slice().sort((a, b) => a.name.localeCompare(b.name)); }

  async create(password, initialData = null, salt = null, iterations = KDF_ITERATIONS) {
    const s = salt ? unb64(salt) : randomBytes(16);
    this.key = await deriveKey(password, s, iterations);
    this.meta = { v: 1, salt: b64(s), iterations };
    this.data = initialData || emptyData();
    this.data.settings ||= emptyData().settings;
    await this.persist();
    await this.remember();
  }

  async unlock(password) {
    const key = await deriveKey(password, unb64(this.meta.salt), this.meta.iterations);
    try { this.data = await decryptJSON(key, this.meta.box); } catch { throw new Error('Wrong master password'); }
    this.key = key;
    await this.remember();
    this.emit();
  }

  async remember() {
    await session.set('sp_key', await exportKey(this.key));
    await session.set('sp_autolock', this.settings.autoLockMinutes);
    await this.touch();
  }

  async touch() { if (this.key) await session.set('sp_active', now()); }

  // Re-open an already unlocked session (extension popup <-> vault tab).
  async resume() {
    if (!this.meta) return false;
    const raw = await session.get('sp_key');
    if (!raw) return false;
    try {
      const key = await importKey(raw);
      this.data = await decryptJSON(key, this.meta.box);
      this.key = key;
    } catch {
      await session.del('sp_key');
      return false;
    }
    const mins = this.settings.autoLockMinutes;
    const last = (await session.get('sp_active')) || 0;
    if (mins > 0 && now() - last > mins * 60000) { await this.lock(); return false; }
    await this.touch();
    return true;
  }

  async lock(broadcast = true) {
    this.key = null;
    this.data = null;
    await session.del('sp_key');
    if (broadcast) channel?.postMessage('locked');
    this.emit();
  }

  async persist() {
    this.meta.box = await encryptJSON(this.key, this.data);
    this.meta.updatedAt = now();
    await kv.set('vault', this.meta);
    channel?.postMessage('changed');
    this.emit();
  }

  async refresh() {
    const meta = await kv.get('vault');
    if (!meta) return;
    this.meta = meta;
    this.data = await decryptJSON(this.key, meta.box);
    this.emit();
  }

  // Always apply a change to the latest copy on disk, so two open SafePass pages never overwrite each other.
  async mutate(fn) {
    const meta = await kv.get('vault');
    if (meta?.box && meta.salt === this.meta.salt) {
      this.meta = meta;
      this.data = await decryptJSON(this.key, meta.box);
    }
    const result = fn(this.data);
    await this.persist();
    await this.touch();
    return result;
  }

  // Unencrypted bookkeeping (sync times) stored next to the encrypted vault.
  async setMeta(patch) {
    const meta = (await kv.get('vault')) || this.meta;
    Object.assign(meta, patch);
    this.meta = meta;
    await kv.set('vault', meta);
    this.emit();
  }

  get(id) { return this.items.find((i) => i.id === id); }

  async saveItem(item) {
    return this.mutate((d) => {
      const t = now();
      const idx = d.items.findIndex((x) => x.id === item.id);
      item.updatedAt = t;
      if (idx < 0) {
        item.createdAt ||= t;
        item.passwordChangedAt ||= t;
        d.items.push(item);
      } else {
        const old = d.items[idx];
        const oldPw = old.fields?.password;
        if (old.type === 'login' && oldPw && oldPw !== item.fields.password) {
          item.passwordHistory = [{ password: oldPw, changedAt: t }, ...(old.passwordHistory || [])].slice(0, 15);
          item.passwordChangedAt = t;
          delete item.breach;
        }
        d.items[idx] = item;
      }
    });
  }

  async patchItem(id, patch) {
    return this.mutate((d) => {
      const it = d.items.find((x) => x.id === id);
      if (it) Object.assign(it, patch, { updatedAt: now() });
    });
  }

  trash(id) { return this.patchItem(id, { deletedAt: now() }); }
  restore(id) { return this.patchItem(id, { deletedAt: null }); }

  async purge(ids) {
    const set = new Set(Array.isArray(ids) ? ids : [ids]);
    return this.mutate((d) => {
      d.items = d.items.filter((x) => !set.has(x.id));
      for (const id of set) d.tombstones[id] = now();
    });
  }

  async addFolder(name) {
    const f = { id: uid(), name: name.trim(), updatedAt: now() };
    await this.mutate((d) => d.folders.push(f));
    return f;
  }

  renameFolder(id, name) {
    return this.mutate((d) => {
      const f = d.folders.find((x) => x.id === id);
      if (f) Object.assign(f, { name: name.trim(), updatedAt: now() });
    });
  }

  deleteFolder(id) {
    return this.mutate((d) => {
      d.folders = d.folders.filter((x) => x.id !== id);
      d.tombstones[id] = now();
      for (const it of d.items) if (it.folder === id) Object.assign(it, { folder: '', updatedAt: now() });
    });
  }

  async updateSettings(patch) {
    await this.mutate((d) => Object.assign(d.settings, patch));
    await session.set('sp_autolock', this.settings.autoLockMinutes);
  }

  async changePassword(current, next) {
    const check = await deriveKey(current, unb64(this.meta.salt), this.meta.iterations);
    try { await decryptJSON(check, this.meta.box); } catch { throw new Error('Current master password is wrong'); }
    const salt = randomBytes(16);
    this.key = await deriveKey(next, salt, KDF_ITERATIONS);
    this.meta = { ...this.meta, salt: b64(salt), iterations: KDF_ITERATIONS };
    await this.persist();
    await this.remember();
  }

  async verifyPassword(password) {
    const k = await deriveKey(password, unb64(this.meta.salt), this.meta.iterations);
    try { await decryptJSON(k, this.meta.box); return true; } catch { return false; }
  }

  // ---------- Sync files (sent with AirDrop) ----------
  async exportSyncFile() {
    const box = await encryptJSON(this.key, this.data);
    return { app: SYNC_APP, kind: 'sync', v: 1, salt: this.meta.salt, iterations: this.meta.iterations, createdAt: now(), box };
  }

  static parseSyncFile(text) {
    let f;
    try { f = JSON.parse(text); } catch { throw new Error('This is not a SafePass sync file'); }
    if (f?.app !== SYNC_APP || !f.box || !f.salt) throw new Error('This is not a SafePass sync file');
    return f;
  }

  // Returns the decrypted contents. Needs a password only if the file came from a vault with a different master password.
  async openSyncFile(file, password = null) {
    let key;
    if (!password && this.key && file.salt === this.meta.salt && file.iterations === this.meta.iterations) key = this.key;
    else if (!password) throw Object.assign(new Error('Enter the master password of the device that made this file'), { needPassword: true });
    else key = await deriveKey(password, unb64(file.salt), file.iterations);
    try { return await decryptJSON(key, file.box); } catch {
      throw Object.assign(new Error(password ? 'That password does not open this sync file' : 'Enter the master password of the device that made this file'), { needPassword: true });
    }
  }

  async importSync(file, password = null) {
    const remote = await this.openSyncFile(file, password);
    let stats;
    await this.mutate((d) => {
      const merged = mergeData(d, remote);
      stats = diffStats(d, merged);
      d.items = merged.items; d.folders = merged.folders; d.tombstones = merged.tombstones;
    });
    await this.setMeta({ lastSync: now() });
    return stats;
  }

  async createFromSyncFile(file, password) {
    const key = await deriveKey(password, unb64(file.salt), file.iterations);
    let data;
    try { data = await decryptJSON(key, file.box); } catch { throw new Error('That password does not open this sync file'); }
    this.key = key;
    this.meta = { v: 1, salt: file.salt, iterations: file.iterations, lastSync: now() };
    this.data = data;
    await this.persist();
    await this.remember();
    return data.items.length;
  }

  async destroy() {
    await kv.del('vault');
    this.meta = null;
    await this.lock();
  }
}
