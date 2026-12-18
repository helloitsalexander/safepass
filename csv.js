// CSV import (NordPass, Chrome, Bitwarden, 1Password, LastPass, generic) and export.
export function parseCSV(text) {
  text = text.replace(/^﻿/, '');
  const delim = (text.split('\n')[0].match(/;/g) || []).length > (text.split('\n')[0].match(/,/g) || []).length ? ';' : ',';
  const rows = [];
  let row = [], field = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false; }
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === delim) { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim()));
}

const pick = (o, ...keys) => { for (const k of keys) if (o[k]) return o[k]; return ''; };

// Returns plain objects: { type, title, fields, notes, folderName }
export function csvToItems(text) {
  const rows = parseCSV(text);
  if (rows.length < 2) return [];
  const head = rows.shift().map((h) => h.trim().toLowerCase().replace(/\s+/g, '_'));
  return rows.map((r) => {
    const o = {};
    head.forEach((h, i) => { o[h] = (r[i] ?? '').trim(); });
    const type = (o.type || '').toLowerCase();
    const title = pick(o, 'name', 'title', 'login_name');
    const notes = pick(o, 'note', 'notes', 'extra', 'comments', 'comment');
    const folderName = pick(o, 'folder', 'grouping', 'group', 'vault');
    if (o.cardnumber || o.card_number || type.includes('card')) {
      return { type: 'card', title: title || 'Credit card', folderName, notes, fields: {
        holder: pick(o, 'cardholdername', 'cardholder', 'card_holder', 'name_on_card'),
        number: pick(o, 'cardnumber', 'card_number', 'number'),
        expiry: pick(o, 'expirydate', 'expiry', 'expiration', 'expiration_date'),
        cvc: pick(o, 'cvc', 'cvv', 'security_code'), pin: pick(o, 'pin'), zip: pick(o, 'zipcode', 'zip'),
      } };
    }
    if (type.includes('identity') || type.includes('personal') || (o.full_name && !o.password)) {
      return { type: 'identity', title: title || o.full_name || 'Personal info', folderName, notes, fields: {
        fullName: pick(o, 'full_name', 'fullname'), email: pick(o, 'email'), phone: pick(o, 'phone_number', 'phone'),
        address1: pick(o, 'address1', 'address'), address2: pick(o, 'address2'), city: pick(o, 'city'),
        zip: pick(o, 'zipcode', 'zip'), state: pick(o, 'state'), country: pick(o, 'country'), birthday: '', idNumber: '',
      } };
    }
    const username = pick(o, 'username', 'login_username', 'user', 'email', 'login');
    const password = pick(o, 'password', 'login_password', 'pass');
    const url = pick(o, 'url', 'login_uri', 'website', 'uri', 'urls');
    if (type.includes('note') || (!password && !username && !url)) {
      return { type: 'note', title: title || 'Note', folderName, notes, fields: {} };
    }
    return { type: 'login', title: title || hostOf(url) || username || 'Login', folderName, notes, fields: {
      username, password, url, totp: pick(o, 'totp', 'login_totp', 'otpauth', 'otp', 'one-time_password'),
    } };
  });
}

const esc = (v) => { v = String(v ?? ''); return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };

export function itemsToCSV(items, folders) {
  const fname = (id) => folders.find((f) => f.id === id)?.name || '';
  const head = ['name', 'url', 'username', 'password', 'totp', 'note', 'folder', 'type', 'cardholdername', 'cardnumber', 'cvc', 'expirydate', 'full_name', 'email', 'phone_number', 'address1', 'city', 'zipcode', 'country'];
  const lines = [head.join(',')];
  for (const i of items.filter((x) => !x.deletedAt)) {
    const f = i.fields || {};
    const row = {
      name: i.title, url: f.url, username: f.username, password: f.password, totp: f.totp, note: i.notes, folder: fname(i.folder),
      type: i.type === 'login' ? 'password' : i.type, cardholdername: f.holder, cardnumber: i.type === 'card' ? f.number : '', cvc: f.cvc, expirydate: f.expiry,
      full_name: f.fullName, email: f.email, phone_number: f.phone, address1: f.address1, city: f.city, zipcode: f.zip, country: f.country,
    };
    lines.push(head.map((h) => esc(row[h])).join(','));
  }
  return lines.join('\n');
}

export function hostOf(url) {
  if (!url) return '';
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch { return ''; }
}

// Does a saved website belong to the page we are on? (example.com matches login.example.com)
export function sameSite(savedUrl, pageHost) {
  const a = hostOf(savedUrl), b = (pageHost || '').replace(/^www\./, '');
  if (!a || !b) return false;
  return a === b || b.endsWith('.' + a) || a.endsWith('.' + b);
}
